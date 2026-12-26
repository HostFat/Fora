//! Local Time Machine for Imageboards: automatic IndexedDB snapshots + sudden
//! mass-deletion detection & freeze + JSON export + 1-Click Fork from healthy snapshot.
//!
//! Protects anonymous imageboard communities against a rogue owner or stolen owner
//! key wiping threads without notice, while NEVER storing raw 20 MiB media blobs
//! locally and NEVER resurrecting SHA-256 media hashes blocked for illegal content.

use crate::components::app::imageboard_contract::{
    ib_instance_bytes, now_ms, resolve_board_record_readonly, IB_THREADS,
};
use dioxus::prelude::*;
use fora_imageboard_core::{
    IbBoardStateV1, IbPostV1, IbThreadSummaryV1, ImageboardParamsV1, PROTOCOL_VERSION,
};
use freenet_stdlib::prelude::serde_json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

const SNAPSHOT_VERSION: u16 = 1;
const MIN_REFRESH_SPACING_MS: u64 = 15_000;
const MAX_SNAPSHOT_FULL_REPLY_THREADS: usize = 16;
const MAX_SNAPSHOT_REPLIES_PER_THREAD: usize = 60;
const MAX_PERSISTED_BOARDS: usize = 20;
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

static IB_TIME_MACHINE_LOADED: AtomicBool = AtomicBool::new(false);
static IB_DELEGATE_PERSIST_GEN: AtomicU64 = AtomicU64::new(0);
static IB_DELEGATE_PERSIST_PENDING: AtomicBool = AtomicBool::new(false);

pub fn is_ib_time_machine_loaded() -> bool {
    IB_TIME_MACHINE_LOADED.load(Ordering::SeqCst)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedIbTimeMachineV1 {
    #[serde(default)]
    records: BTreeMap<String, IbTimeMachineRecord>,
}

/// Apply Imageboard Time Machine snapshots persisted in `chat_delegate` (survives
/// Freenet's opaque-origin sandboxed iframe where IndexedDB is blocked).
/// Accepts both compact `FTM1` (CBOR+LZ4) blobs and legacy JSON blobs.
pub fn apply_persisted_ib_time_machine(raw: Option<Vec<u8>>) {
    IB_TIME_MACHINE_LOADED.store(true, Ordering::SeqCst);
    let Some(bytes) = raw else {
        return;
    };
    let Ok(loaded) =
        crate::util::compact_codec::decode_compact_or_json::<PersistedIbTimeMachineV1>(&bytes)
    else {
        return;
    };
    IB_TIME_MACHINE_RECORDS.with_mut(|map| {
        for (b58, rec) in loaded.records {
            if let Ok(raw_id) = bs58::decode(&b58).into_vec() {
                if let Ok(inst) = <[u8; 32]>::try_from(raw_id) {
                    if let Ok(mut h) = HYDRATED_IB_BOARDS.lock() {
                        h.insert(inst);
                    }
                    // Keep any active frozen alert or newer snapshot already in memory.
                    let should_insert = match map.get(&inst) {
                        None => true,
                        Some(existing) => {
                            if rec.alert.is_some() && existing.alert.is_none() {
                                true
                            } else if existing.alert.is_some() {
                                false
                            } else {
                                rec.healthy.captured_at_ms > existing.healthy.captured_at_ms
                            }
                        }
                    };
                    if should_insert {
                        map.insert(inst, rec);
                    }
                }
            }
        }
    });
}

fn cap_full_replies_to_recent_threads(
    threads: &BTreeMap<[u8; 32], IbThreadSummaryV1>,
    full_replies: &mut BTreeMap<[u8; 32], Vec<IbPostV1>>,
) {
    full_replies.retain(|tid, _| threads.contains_key(tid));
    for reps in full_replies.values_mut() {
        if reps.len() > MAX_SNAPSHOT_REPLIES_PER_THREAD {
            let skip = reps.len() - MAX_SNAPSHOT_REPLIES_PER_THREAD;
            reps.drain(0..skip);
        }
    }
    if full_replies.len() <= MAX_SNAPSHOT_FULL_REPLY_THREADS {
        return;
    }
    let mut ranked: Vec<([u8; 32], u64)> = full_replies
        .keys()
        .map(|tid| {
            let bump = threads.get(tid).map(|t| t.last_bump_ms).unwrap_or(0);
            (*tid, bump)
        })
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let keep: HashSet<[u8; 32]> = ranked
        .into_iter()
        .take(MAX_SNAPSHOT_FULL_REPLY_THREADS)
        .map(|(tid, _)| tid)
        .collect();
    full_replies.retain(|tid, _| keep.contains(tid));
}

fn encode_persisted_ib_time_machine_budgeted(
    mut entries: Vec<(String, IbTimeMachineRecord)>,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    entries.sort_by(|a, b| {
        b.1.alert
            .is_some()
            .cmp(&a.1.alert.is_some())
            .then_with(|| b.1.healthy.captured_at_ms.cmp(&a.1.healthy.captured_at_ms))
    });
    entries.truncate(MAX_PERSISTED_BOARDS);
    // Strip `previous` before delegate persistence to halve storage size while keeping
    // the frozen `healthy` baseline and any active `alert` intact.
    for (_, rec) in &mut entries {
        rec.previous = None;
    }

    let try_encode = |list: &[(String, IbTimeMachineRecord)]| -> Option<Vec<u8>> {
        let payload = PersistedIbTimeMachineV1 {
            records: list.iter().cloned().collect(),
        };
        crate::util::compact_codec::encode_compact(&payload).ok()
    };

    let mut bytes = try_encode(&entries)?;
    if bytes.len() <= max_bytes {
        return Some(bytes);
    }

    // Step 1: drop optional `full_replies` on non-alerted boards (keeps all thread OPs & preview replies).
    for (_, rec) in &mut entries {
        if rec.alert.is_none() {
            rec.healthy.full_replies.clear();
        }
    }
    bytes = try_encode(&entries)?;
    if bytes.len() <= max_bytes {
        return Some(bytes);
    }

    // Step 2: drop oldest non-alerted boards one by one (never evicting alerted boards).
    while entries.len() > 1 && entries.last().is_some_and(|(_, r)| r.alert.is_none()) {
        entries.pop();
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }

    // Step 3: extreme fallback if alerted boards alone exceed budget — trim their `full_replies`
    // progressively, then trim oldest thread summaries only if still above `max_bytes`.
    for cap in [16usize, 0usize] {
        for (_, rec) in &mut entries {
            if cap == 0 {
                rec.healthy.full_replies.clear();
            } else {
                for reps in rec.healthy.full_replies.values_mut() {
                    if reps.len() > cap {
                        let skip = reps.len() - cap;
                        reps.drain(0..skip);
                    }
                }
            }
        }
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }
    for keep_threads in [50usize, 20usize, 10usize] {
        for (_, rec) in &mut entries {
            if rec.healthy.threads.len() > keep_threads {
                let mut ranked: Vec<([u8; 32], u64)> = rec
                    .healthy
                    .threads
                    .iter()
                    .map(|(tid, t)| (*tid, t.last_bump_ms))
                    .collect();
                ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let keep: HashSet<[u8; 32]> = ranked
                    .into_iter()
                    .take(keep_threads)
                    .map(|(tid, _)| tid)
                    .collect();
                rec.healthy.threads.retain(|tid, _| keep.contains(tid));
            }
        }
        bytes = try_encode(&entries)?;
        if bytes.len() <= max_bytes {
            return Some(bytes);
        }
    }

    Some(bytes)
}

fn flush_ib_time_machine_to_delegate_now() {
    #[cfg(not(feature = "no-sync"))]
    {
        let entries: Vec<(String, IbTimeMachineRecord)> = IB_TIME_MACHINE_RECORDS
            .peek()
            .iter()
            .map(|(inst, rec)| (bs58::encode(inst).into_string(), rec.clone()))
            .collect();
        let budget = effective_delegate_payload_budget(crate::util::is_running_on_remote_gateway());
        if let Some(bytes) = encode_persisted_ib_time_machine_budgeted(entries, budget) {
            crate::util::safe_spawn_local(async move {
                crate::components::app::chat_delegate::store_auxiliary_key(
                    crate::components::app::chat_delegate::IB_TIME_MACHINE_STORAGE_KEY,
                    bytes,
                )
                .await;
            });
        }
    }
}

/// Schedule a delegate write for Imageboard Time Machine snapshots.
/// - `urgent == true` (first snapshot, alert triggered/cleared, dismiss, forget): flush immediately.
/// - `urgent == false` (routine snapshot refresh): coalesce writes over `DELEGATE_PERSIST_DEBOUNCE_MS`.
fn persist_ib_time_machine_to_delegate(urgent: bool) {
    #[cfg(not(feature = "no-sync"))]
    {
        if urgent {
            IB_DELEGATE_PERSIST_GEN.fetch_add(1, Ordering::SeqCst);
            IB_DELEGATE_PERSIST_PENDING.store(false, Ordering::SeqCst);
            flush_ib_time_machine_to_delegate_now();
            return;
        }
        if IB_DELEGATE_PERSIST_PENDING.swap(true, Ordering::SeqCst) {
            return;
        }
        let gen = IB_DELEGATE_PERSIST_GEN.load(Ordering::SeqCst);
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(std::time::Duration::from_millis(DELEGATE_PERSIST_DEBOUNCE_MS))
                .await;
            if IB_DELEGATE_PERSIST_GEN.load(Ordering::SeqCst) != gen {
                return;
            }
            IB_DELEGATE_PERSIST_PENDING.store(false, Ordering::SeqCst);
            flush_ib_time_machine_to_delegate_now();
        });
    }
    #[cfg(feature = "no-sync")]
    {
        let _ = urgent;
    }
}

#[cfg(target_arch = "wasm32")]
const IDB_NAME: &str = "fora_ib_time_machine_v1";
#[cfg(target_arch = "wasm32")]
const IDB_STORE: &str = "snapshots";

pub static IB_TIME_MACHINE_RECORDS: GlobalSignal<HashMap<[u8; 32], IbTimeMachineRecord>> =
    Global::new(HashMap::new);

static HYDRATED_IB_BOARDS: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static HYDRATING_IB_BOARDS: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbTimeMachineSnapshotV1 {
    pub version: u16,
    pub board_instance: [u8; 32],
    pub slug: String,
    pub title: String,
    pub description: String,
    pub captured_at_ms: u64,
    pub thread_count: usize,
    pub reply_count: u32,
    pub removed_threads_count: usize,
    /// Original signed thread summaries (cryptographically verifiable under `fork_origin_scope`).
    #[serde(default)]
    pub threads: BTreeMap<[u8; 32], IbThreadSummaryV1>,
    /// Any full thread replies already fetched in `IB_THREADS` on this device.
    #[serde(default)]
    pub full_replies: BTreeMap<[u8; 32], Vec<IbPostV1>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbMassDeletionAlert {
    pub detected_at_ms: u64,
    pub prev_threads: usize,
    pub cur_threads: usize,
    pub newly_removed_threads: usize,
    pub snapshot_captured_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbTimeMachineRecord {
    pub healthy: IbTimeMachineSnapshotV1,
    #[serde(default)]
    pub previous: Option<IbTimeMachineSnapshotV1>,
    #[serde(default)]
    pub alert: Option<IbMassDeletionAlert>,
}

/// Detect whether a live board update represents a sudden mass wipe rather than
/// normal 1-thread illegal-content moderation or `max_threads` auto-rotation.
pub fn detect_mass_deletion(
    prev: &IbTimeMachineSnapshotV1,
    cur: &IbTimeMachineSnapshotV1,
) -> Option<IbMassDeletionAlert> {
    if cur.thread_count >= prev.thread_count {
        return None;
    }
    let lost = prev.thread_count.saturating_sub(cur.thread_count);
    let newly_removed = cur
        .removed_threads_count
        .saturating_sub(prev.removed_threads_count);

    // Require at least 2 explicit thread removals so single-thread safety moderation
    // and natural `max_threads` rotation never trigger a false alarm.
    let wiped_to_zero = prev.thread_count >= 2 && cur.thread_count == 0 && newly_removed >= 2;
    let half_wiped = prev.thread_count >= 3 && newly_removed >= 2 && lost * 2 >= prev.thread_count;

    if wiped_to_zero || half_wiped {
        Some(IbMassDeletionAlert {
            detected_at_ms: cur.captured_at_ms,
            prev_threads: prev.thread_count,
            cur_threads: cur.thread_count,
            newly_removed_threads: newly_removed,
            snapshot_captured_at_ms: prev.captured_at_ms,
        })
    } else {
        None
    }
}

pub fn capture_live_snapshot(
    board_instance: [u8; 32],
    board: &IbBoardStateV1,
    captured_at_ms: u64,
) -> IbTimeMachineSnapshotV1 {
    let owner_founding =
        resolve_board_record_readonly(board_instance).map(|r| r.owner_founding);

    let mut full_replies: BTreeMap<[u8; 32], Vec<IbPostV1>> = BTreeMap::new();
    if let Some(owner_f) = owner_founding {
        let cached_threads = IB_THREADS.peek();
        let mut ranked_tids: Vec<([u8; 32], u64)> = board
            .threads
            .iter()
            .map(|(tid, t)| (*tid, t.last_bump_ms))
            .collect();
        ranked_tids.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (tid, _) in ranked_tids {
            if full_replies.len() >= MAX_SNAPSHOT_FULL_REPLY_THREADS {
                break;
            }
            let t_inst = ib_instance_bytes(&ImageboardParamsV1::Thread {
                protocol_version: PROTOCOL_VERSION,
                board_instance,
                owner_founding: owner_f,
                thread_id: tid,
            });
            if let Some(ts) = cached_threads.get(&t_inst) {
                if !ts.replies.is_empty() {
                    let mut list: Vec<IbPostV1> = ts.replies.values().cloned().collect();
                    list.sort_by_key(|r| (r.created_at_ms, r.post_id));
                    if list.len() > MAX_SNAPSHOT_REPLIES_PER_THREAD {
                        let skip = list.len() - MAX_SNAPSHOT_REPLIES_PER_THREAD;
                        list.drain(0..skip);
                    }
                    full_replies.insert(tid, list);
                }
            }
        }
    }

    let reply_count: u32 = board.threads.values().map(|t| t.reply_count).sum();
    IbTimeMachineSnapshotV1 {
        version: SNAPSHOT_VERSION,
        board_instance,
        slug: board.config.slug.clone(),
        title: board.config.title.clone(),
        description: board.config.description.clone(),
        captured_at_ms,
        thread_count: board.threads.len(),
        reply_count,
        removed_threads_count: board.presidio.removed_threads.len(),
        threads: board.threads.clone(),
        full_replies,
    }
}

fn apply_observation_to_record(
    existing: Option<IbTimeMachineRecord>,
    live: IbTimeMachineSnapshotV1,
) -> Option<IbTimeMachineRecord> {
    match existing {
        None => Some(IbTimeMachineRecord {
            healthy: live,
            previous: None,
            alert: None,
        }),
        Some(mut rec) => {
            // If already frozen on an active mass-deletion alert, keep the healthy
            // snapshot protected unless the board has organically recovered.
            if rec.alert.is_some() {
                if live.thread_count >= rec.healthy.thread_count {
                    rec.previous = Some(rec.healthy);
                    rec.healthy = live;
                    rec.alert = None;
                    return Some(rec);
                }
                return None;
            }

            if let Some(alert) = detect_mass_deletion(&rec.healthy, &live) {
                rec.alert = Some(alert);
                return Some(rec);
            }

            let changed = live.thread_count != rec.healthy.thread_count
                || live.reply_count != rec.healthy.reply_count
                || live.full_replies.len() != rec.healthy.full_replies.len()
                || live.slug != rec.healthy.slug
                || live.title != rec.healthy.title;
            let elapsed = live.captured_at_ms.saturating_sub(rec.healthy.captured_at_ms);

            if !changed && elapsed < MIN_REFRESH_SPACING_MS {
                return None;
            }

            // Preserve any cached full replies from the previous healthy snapshot for
            // threads that are still alive in the new snapshot, capped to the most recent threads.
            let mut merged_live = live;
            for (tid, prev_reps) in &rec.healthy.full_replies {
                if merged_live.threads.contains_key(tid) {
                    let entry = merged_live.full_replies.entry(*tid).or_default();
                    if entry.len() < prev_reps.len() {
                        *entry = prev_reps.clone();
                    }
                }
            }
            cap_full_replies_to_recent_threads(&merged_live.threads, &mut merged_live.full_replies);

            if changed {
                rec.previous = Some(rec.healthy);
            }
            rec.healthy = merged_live;
            Some(rec)
        }
    }
}

/// Observe a live Imageboard state: hydrate IndexedDB record once, detect mass
/// deletions, and update or freeze the local healthy snapshot automatically.
pub fn record_board_observation(board_instance: [u8; 32], board: &IbBoardStateV1) {
    let hydrated = HYDRATED_IB_BOARDS
        .lock()
        .ok()
        .is_some_and(|s| s.contains(&board_instance));

    if !hydrated {
        let should_hydrate = HYDRATING_IB_BOARDS
            .lock()
            .ok()
            .is_some_and(|mut s| s.insert(board_instance));
        if should_hydrate {
            let live_snap = capture_live_snapshot(board_instance, board, now_ms());
            let key_str = bs58::encode(board_instance).into_string();
            crate::util::safe_spawn_local(async move {
                let stored = IB_TIME_MACHINE_RECORDS
                    .peek()
                    .get(&board_instance)
                    .cloned()
                    .or(idb_load_record(&key_str).await);
                if let Ok(mut h) = HYDRATED_IB_BOARDS.lock() {
                    h.insert(board_instance);
                }
                if let Ok(mut hg) = HYDRATING_IB_BOARDS.lock() {
                    hg.remove(&board_instance);
                }
                let had_stored = stored.is_some();
                let prev_had_alert = stored.as_ref().is_some_and(|r| r.alert.is_some());
                let updated = apply_observation_to_record(stored.clone(), live_snap);
                let final_rec = updated.clone().or(stored);
                if let Some(rec) = final_rec {
                    IB_TIME_MACHINE_RECORDS.with_mut(|m| {
                        m.insert(board_instance, rec.clone());
                    });
                    if updated.is_some() {
                        let urgent = !had_stored || prev_had_alert != rec.alert.is_some();
                        persist_ib_time_machine_to_delegate(urgent);
                        idb_save_record(&key_str, &rec).await;
                    }
                }
            });
        }
        return;
    }

    let live_snap = capture_live_snapshot(board_instance, board, now_ms());
    let existing = IB_TIME_MACHINE_RECORDS.peek().get(&board_instance).cloned();
    let had_existing = existing.is_some();
    let prev_had_alert = existing.as_ref().is_some_and(|r| r.alert.is_some());
    if let Some(next_rec) = apply_observation_to_record(existing, live_snap) {
        let urgent = !had_existing || prev_had_alert != next_rec.alert.is_some();
        IB_TIME_MACHINE_RECORDS.with_mut(|m| {
            m.insert(board_instance, next_rec.clone());
        });
        persist_ib_time_machine_to_delegate(urgent);
        let key_str = bs58::encode(board_instance).into_string();
        crate::util::safe_spawn_local(async move {
            idb_save_record(&key_str, &next_rec).await;
        });
    }
}

/// Dismiss an active mass-deletion alert and accept the current live board state
/// as the new healthy baseline (e.g. after a community-agreed cleanup).
pub fn dismiss_alert_and_accept_current(board_instance: [u8; 32], board: &IbBoardStateV1) {
    let live_snap = capture_live_snapshot(board_instance, board, now_ms());
    let rec = IbTimeMachineRecord {
        healthy: live_snap,
        previous: None,
        alert: None,
    };
    IB_TIME_MACHINE_RECORDS.with_mut(|m| {
        m.insert(board_instance, rec.clone());
    });
    persist_ib_time_machine_to_delegate(true);
    let key_str = bs58::encode(board_instance).into_string();
    crate::util::safe_spawn_local(async move {
        idb_save_record(&key_str, &rec).await;
    });
}

/// Permanently remove all local Time Machine snapshots for a board (used when
/// stepping down and destroying ownership keys or forgetting an abandoned board).
pub fn forget_board_time_machine(board_instance: [u8; 32]) {
    let removed = IB_TIME_MACHINE_RECORDS
        .with_mut(|m| m.remove(&board_instance).is_some());
    if let Ok(mut hydrated) = HYDRATED_IB_BOARDS.lock() {
        hydrated.remove(&board_instance);
    }
    if removed {
        persist_ib_time_machine_to_delegate(true);
    }
    let key_str = bs58::encode(board_instance).into_string();
    crate::util::safe_spawn_local(async move {
        idb_delete_record(&key_str).await;
    });
}

/// Extract threads & cached full replies from a Time Machine healthy snapshot for
/// a 1-Click Fork, ALWAYS filtering out any media hashes blocked on `live_board`
/// so illegal content retired by Safety Mods is never resurrected.
pub fn rescue_threads_for_fork(
    snapshot: &IbTimeMachineSnapshotV1,
    blocked_media_hashes: &std::collections::BTreeSet<[u8; 32]>,
) -> (
    BTreeMap<[u8; 32], IbThreadSummaryV1>,
    BTreeMap<[u8; 32], Vec<IbPostV1>>,
) {
    let mut threads = BTreeMap::new();
    let mut full_replies = BTreeMap::new();

    for (tid, summary) in &snapshot.threads {
        if summary
            .op
            .media
            .as_ref()
            .is_some_and(|m| blocked_media_hashes.contains(&m.sha256))
        {
            continue;
        }
        let mut clean_summary = summary.clone();
        clean_summary.last_replies.retain(|r| {
            r.media
                .as_ref()
                .is_none_or(|m| !blocked_media_hashes.contains(&m.sha256))
        });
        threads.insert(*tid, clean_summary);

        if let Some(reps) = snapshot.full_replies.get(tid) {
            let clean_reps: Vec<IbPostV1> = reps
                .iter()
                .filter(|r| {
                    r.media
                        .as_ref()
                        .is_none_or(|m| !blocked_media_hashes.contains(&m.sha256))
                })
                .cloned()
                .collect();
            if !clean_reps.is_empty() {
                full_replies.insert(*tid, clean_reps);
            }
        }
    }

    (threads, full_replies)
}

/// Download the local healthy snapshot for `board_instance` as a portable `.json` file.
pub fn export_snapshot_json(
    board_instance: [u8; 32],
    fallback_board: Option<&IbBoardStateV1>,
) -> Result<(), String> {
    let snap = IB_TIME_MACHINE_RECORDS
        .peek()
        .get(&board_instance)
        .map(|r| r.healthy.clone())
        .or_else(|| fallback_board.map(|b| capture_live_snapshot(board_instance, b, now_ms())))
        .ok_or_else(|| "No local snapshot available yet for this imageboard.".to_string())?;

    let json = serde_json::to_string_pretty(&snap)
        .map_err(|e| format!("Failed to serialize snapshot: {e}"))?;

    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        let parts = js_sys::Array::new();
        parts.push(&wasm_bindgen::JsValue::from_str(&json));
        let opts = web_sys::BlobPropertyBag::new();
        opts.set_type("application/json");
        let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &opts)
            .map_err(|e| format!("Could not create snapshot blob: {e:?}"))?;
        let url = web_sys::Url::create_object_url_with_blob(&blob)
            .map_err(|e| format!("Could not create download URL: {e:?}"))?;
        if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
            if let Ok(el) = doc.create_element("a") {
                if let Ok(a) = el.dyn_into::<web_sys::HtmlAnchorElement>() {
                    let safe_slug: String = snap
                        .slug
                        .chars()
                        .map(|c| {
                            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                c
                            } else {
                                '-'
                            }
                        })
                        .collect();
                    let filename = format!(
                        "{}-ib-snapshot-{}.json",
                        safe_slug.trim_matches('-'),
                        snap.captured_at_ms / 1000
                    );
                    a.set_href(&url);
                    a.set_download(&filename);
                    a.click();
                }
            }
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
async fn idb_load_record(board_key: &str) -> Option<IbTimeMachineRecord> {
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
    json.and_then(|s| serde_json::from_str::<IbTimeMachineRecord>(&s).ok())
}

#[cfg(target_arch = "wasm32")]
async fn idb_save_record(board_key: &str, record: &IbTimeMachineRecord) {
    use futures::channel::oneshot;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::{JsCast, JsValue};

    let Ok(json) = serde_json::to_string(record) else {
        return;
    };
    let Some(db) = idb_open().await else {
        return;
    };
    let Ok(tx_idb) =
        db.transaction_with_str_and_mode(IDB_STORE, web_sys::IdbTransactionMode::Readwrite)
    else {
        db.close();
        return;
    };
    let Ok(store) = tx_idb.object_store(IDB_STORE) else {
        db.close();
        return;
    };
    let Ok(req) = store.put_with_key(&JsValue::from_str(&json), &JsValue::from_str(board_key))
    else {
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

#[cfg(target_arch = "wasm32")]
async fn idb_delete_record(board_key: &str) {
    use futures::channel::oneshot;
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::{JsCast, JsValue};

    let Some(db) = idb_open().await else {
        return;
    };
    let Ok(tx_idb) =
        db.transaction_with_str_and_mode(IDB_STORE, web_sys::IdbTransactionMode::Readwrite)
    else {
        db.close();
        return;
    };
    let Ok(store) = tx_idb.object_store(IDB_STORE) else {
        db.close();
        return;
    };
    let Ok(req) = store.delete(&JsValue::from_str(board_key)) else {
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
async fn idb_load_record(_board_key: &str) -> Option<IbTimeMachineRecord> {
    None
}

#[cfg(not(target_arch = "wasm32"))]
async fn idb_save_record(_board_key: &str, _record: &IbTimeMachineRecord) {}

#[cfg(not(target_arch = "wasm32"))]
async fn idb_delete_record(_board_key: &str) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_snap(threads: usize, removed: usize, ts: u64) -> IbTimeMachineSnapshotV1 {
        IbTimeMachineSnapshotV1 {
            version: SNAPSHOT_VERSION,
            board_instance: [7u8; 32],
            slug: "tech".to_string(),
            title: "Tech".to_string(),
            description: String::new(),
            captured_at_ms: ts,
            thread_count: threads,
            reply_count: 0,
            removed_threads_count: removed,
            threads: BTreeMap::new(),
            full_replies: BTreeMap::new(),
        }
    }

    #[test]
    fn single_thread_removal_does_not_trigger_mass_deletion() {
        let prev = mk_snap(4, 0, 1000);
        let cur = mk_snap(3, 1, 2000);
        assert!(detect_mass_deletion(&prev, &cur).is_none());
    }

    #[test]
    fn natural_rotation_without_removed_tombstones_does_not_trigger() {
        let prev = mk_snap(10, 0, 1000);
        let cur = mk_snap(4, 0, 2000);
        assert!(detect_mass_deletion(&prev, &cur).is_none());
    }

    #[test]
    fn mass_deletion_triggers_and_freezes_healthy_snapshot() {
        let healthy = mk_snap(6, 0, 1000);
        let wiped = mk_snap(1, 5, 20_000);
        let rec = apply_observation_to_record(
            Some(IbTimeMachineRecord {
                healthy: healthy.clone(),
                previous: None,
                alert: None,
            }),
            wiped,
        )
        .expect("mass wipe should update record with alert");
        assert!(rec.alert.is_some());
        assert_eq!(rec.healthy.thread_count, 6);
        let alert = rec.alert.unwrap();
        assert_eq!(alert.prev_threads, 6);
        assert_eq!(alert.cur_threads, 1);
        assert_eq!(alert.newly_removed_threads, 5);
    }

    #[test]
    fn persisted_ib_time_machine_strips_previous_caps_budget_and_keeps_alerts() {
        let sk = fora_core::crypto::SigningKeySet::from_seed(
            &[0x42u8; 32],
            fora_core::crypto::HYBRID_DEFAULT,
        )
        .unwrap();
        let mk_post = |seed: u8, idx: u8| {
            IbPostV1::sign_and_mine(
                [seed; 32],
                [seed; 32],
                idx == 0,
                None,
                String::new(),
                format!(
                    "IB post {seed}-{idx} unique content {}",
                    (seed as usize * 313 + idx as usize * 97)
                ),
                None,
                0,
                false,
                1_000 + idx as u64,
                0,
                &sk,
            )
            .unwrap()
        };

        let mk_heavy_board = |seed: u8, ts: u64| -> IbTimeMachineSnapshotV1 {
            let mut snap = mk_snap(6, 0, ts);
            snap.board_instance = [seed; 32];
            snap.slug = format!("b{seed}");
            for t in 1u8..=6u8 {
                let tid = [seed.wrapping_add(t); 32];
                snap.threads.insert(
                    tid,
                    IbThreadSummaryV1 {
                        thread_id: tid,
                        op: mk_post(seed, 0),
                        reply_count: 8,
                        media_count: 0,
                        last_bump_ms: ts + t as u64,
                        locked: false,
                        last_replies: vec![mk_post(seed, 1), mk_post(seed, 2)],
                    },
                );
                snap.full_replies
                    .insert(tid, (1u8..=8u8).map(|r| mk_post(seed, r)).collect());
            }
            snap
        };

        let alerted_key = "alerted_ib_key".to_string();
        let alerted_rec = IbTimeMachineRecord {
            healthy: mk_heavy_board(1, 1_000),
            previous: Some(mk_heavy_board(1, 500)),
            alert: Some(IbMassDeletionAlert {
                detected_at_ms: 2_000,
                prev_threads: 10,
                cur_threads: 1,
                newly_removed_threads: 9,
                snapshot_captured_at_ms: 1_000,
            }),
        };
        let mut entries = vec![(alerted_key.clone(), alerted_rec)];
        for idx in 2u8..=8u8 {
            entries.push((
                format!("normal_ib_{idx}"),
                IbTimeMachineRecord {
                    healthy: mk_heavy_board(idx, 10_000 + idx as u64),
                    previous: Some(mk_heavy_board(idx, 5_000)),
                    alert: None,
                },
            ));
        }

        let budget = 64 * 1024;
        let encoded = encode_persisted_ib_time_machine_budgeted(entries, budget)
            .expect("budgeted encoding must succeed");
        assert!(
            encoded.len() <= budget,
            "encoded size {} exceeded budget {}",
            encoded.len(),
            budget
        );
        let decoded: PersistedIbTimeMachineV1 =
            crate::util::compact_codec::decode_compact_or_json(&encoded)
                .expect("compact payload must decode");
        assert!(
            decoded.records.contains_key(&alerted_key),
            "alerted board must never be evicted"
        );
        for rec in decoded.records.values() {
            assert!(
                rec.previous.is_none(),
                "persisted delegate record must strip `previous`"
            );
        }
    }

    #[test]
    fn hosted_gateway_tightens_ib_time_machine_delegate_budget() {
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
