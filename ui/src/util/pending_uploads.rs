//! The pending image uploads of the current board.
//!
//! The records stay in `BoardData` in memory, but their bytes are stored under
//! `pending_uploads_data` instead of the board map: the sandboxed iframe of the
//! Freenet shell denies IndexedDB and localStorage, and a 24 MiB queue inside
//! `boards_data` would make the board list slow to load.

use crate::board_data::PendingUpload;
use crate::components::app::chat_delegate::{send_delegate_request, PENDING_UPLOADS_STORAGE_KEY};
use crate::components::app::{BOARDS, BOARDS_LOADED};
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use fora_core::chat_delegate::{
    ChatDelegateKey, ChatDelegateRequestMsg, ChatDelegateResponseMsg,
};
use fora_core::crypto::KeySetId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

/// Maximum deleted-upload tombstones kept per board (FIFO evicted).
const MAX_TOMBSTONES_PER_BOARD: usize = 256;

/// The stored value of `pending_uploads_data`.
///
/// `removed` are tombstones: the cross-tab merge must not re-add an upload a
/// tab deleted. They are cheap and bounded per board so a tab that still has
/// the record in memory cannot put it back after another tab removed it.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PendingUploadsStoreV1 {
    #[serde(default)]
    pub queues: HashMap<KeySetId, Vec<PendingUpload>>,
    #[serde(default)]
    pub removed: HashMap<KeySetId, Vec<String>>,
}

/// Deleted ids, in memory, in insertion order so oldest tombstones are evicted
/// once `MAX_TOMBSTONES_PER_BOARD` is exceeded.
static REMOVED: LazyLock<Mutex<HashMap<KeySetId, VecDeque<String>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn lock_removed() -> std::sync::MutexGuard<'static, HashMap<KeySetId, VecDeque<String>>> {
    REMOVED.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn record_tombstone(queue: &mut VecDeque<String>, id: String) {
    if queue.iter().any(|existing| existing == &id) {
        return;
    }
    while queue.len() >= MAX_TOMBSTONES_PER_BOARD {
        queue.pop_front();
    }
    queue.push_back(id);
}

fn is_removed(board: &KeySetId, id: &str) -> bool {
    lock_removed()
        .get(board)
        .is_some_and(|ids| ids.iter().any(|existing| existing == id))
}

/// Decode the current envelope, or the raw map written before tombstones.
///
/// Try the old raw map first: a struct decode accepts a map whose fields are
/// missing because both fields default, so the envelope would silently swallow
/// an old value.
pub fn decode_store(bytes: &[u8]) -> Option<PendingUploadsStoreV1> {
    if let Ok(queues) =
        fora_core::cbor_de::decode_slice::<HashMap<KeySetId, Vec<PendingUpload>>>(bytes)
    {
        return Some(PendingUploadsStoreV1 {
            queues,
            removed: HashMap::new(),
        });
    }
    match fora_core::cbor_de::decode_slice::<PendingUploadsStoreV1>(bytes) {
        Ok(store) => Some(store),
        Err(error) => {
            warn!("Could not decode the pending uploads: {error}");
            None
        }
    }
}

/// Total bytes kept in the delegate across ALL boards for pending uploads on
/// local/LAN/Tailscale nodes. Kept at 7 MiB raw (~13–14 MiB CBOR since
/// `Vec<u8>` encodes ~1.9× in CBOR) so the serialized single key
/// `pending_uploads_data` stays well below `freenet-core` v0.2.177's 16 MiB
/// per-value hard ceiling (and combined with `owned_images_data` + overwrite
/// snapshots stays safely inside the 64 MiB per-delegate local quota).
/// Larger uploads stay in memory only and are reported to the composer.
pub const MAX_PENDING_BYTES: usize = 7 * 1024 * 1024;
/// Tighter total pending-upload cap on public/hosted Freenet gateways
/// (512 KiB raw ≈ ≤1 MiB CBOR, under the 4 MiB default hosted delegate quota).
pub const MAX_PENDING_BYTES_HOSTED: usize = 512 * 1024;
/// Hard serialized CBOR ceiling for `pending_uploads_data` on local nodes.
pub const MAX_PENDING_SERIALIZED_BYTES: usize = 15 * 1024 * 1024;
/// Hard serialized CBOR ceiling for `pending_uploads_data` on hosted gateways.
pub const MAX_PENDING_SERIALIZED_BYTES_HOSTED: usize = 1024 * 1024;

/// Effective global pending-upload raw-byte budget based on gateway locality.
pub const fn effective_max_pending_bytes(is_remote_gateway: bool) -> usize {
    if is_remote_gateway {
        MAX_PENDING_BYTES_HOSTED
    } else {
        MAX_PENDING_BYTES
    }
}

/// Effective serialized CBOR byte cap for `pending_uploads_data`.
pub const fn effective_max_pending_serialized_bytes(is_remote_gateway: bool) -> usize {
    if is_remote_gateway {
        MAX_PENDING_SERIALIZED_BYTES_HOSTED
    } else {
        MAX_PENDING_SERIALIZED_BYTES
    }
}

/// Serialize `store` to CBOR while strictly honoring `max_serialized_bytes`
/// by trimming the oldest queued uploads across boards if necessary.
fn encode_pending_store_budgeted(
    store: &mut PendingUploadsStoreV1,
    max_serialized_bytes: usize,
) -> Result<Vec<u8>, String> {
    loop {
        let mut buffer = Vec::new();
        ciborium::ser::into_writer(store, &mut buffer)
            .map_err(|error| format!("Failed to serialize pending uploads: {error}"))?;
        if buffer.len() <= max_serialized_bytes {
            return Ok(buffer);
        }
        // Deterministically pick the board with the largest queued byte total
        // (tie-breaking by KeySetId bytes) and drop its oldest pending upload.
        let victim_key = store
            .queues
            .iter()
            .filter(|(_, entries)| !entries.is_empty())
            .max_by(|(ka, ea), (kb, eb)| {
                let sa: usize = ea.iter().map(|p| p.bytes.len()).sum();
                let sb: usize = eb.iter().map(|p| p.bytes.len()).sum();
                sa.cmp(&sb).then_with(|| ka.as_bytes().cmp(kb.as_bytes()))
            })
            .map(|(k, _)| *k);
        let Some(k) = victim_key else {
            return Ok(buffer);
        };
        if let Some(entries) = store.queues.get_mut(&k) {
            entries.remove(0);
            if entries.is_empty() {
                store.queues.remove(&k);
            }
        }
    }
}

/// The queue changed and `pending_uploads_data` has to be rewritten.
static PENDING_UPLOADS_DIRTY: AtomicBool = AtomicBool::new(false);
/// Serializes overlapping `save_if_dirty()` calls so cross-tab read-modify-writes
/// never race or overwrite newer mutations.
static SAVE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
/// The board map still carried the queue when it was loaded.
static LEGACY_PENDING: AtomicBool = AtomicBool::new(false);

pub fn mark_dirty() {
    PENDING_UPLOADS_DIRTY.store(true, Ordering::SeqCst);
}

fn persist_async() {
    mark_dirty();
    crate::util::safe_spawn_local(async {
        if let Err(err) = save_if_dirty().await {
            warn!("Could not save pending uploads: {err}");
        }
    });
}

/// Return queued pending uploads for `board`.
pub fn list_for(board: KeySetId) -> Vec<PendingUpload> {
    BOARDS
        .read()
        .map
        .get(&board)
        .map(|b| b.pending_uploads.clone())
        .unwrap_or_default()
}

/// Insert or update a pending upload record for `board` and persist it.
pub fn upsert(board: KeySetId, record: PendingUpload) {
    {
        let mut removed = lock_removed();
        if let Some(queue) = removed.get_mut(&board) {
            queue.retain(|existing| existing != &record.id);
        }
    }
    let max_pending = effective_max_pending_bytes(crate::util::is_running_on_remote_gateway());
    BOARDS.with_mut(|boards| {
        let global_total: usize = boards
            .map
            .values()
            .flat_map(|b| b.pending_uploads.iter())
            .map(|p| p.bytes.len())
            .sum();
        if let Some(b) = boards.map.get_mut(&board) {
            if let Some(slot) = b.pending_uploads.iter_mut().find(|p| p.id == record.id) {
                let next_total = global_total
                    .saturating_sub(slot.bytes.len())
                    .saturating_add(record.bytes.len());
                if next_total <= max_pending {
                    *slot = record;
                }
            } else if global_total.saturating_add(record.bytes.len()) <= max_pending {
                b.pending_uploads.push(record);
            }
        }
    });
    persist_async();
}

/// Record the completed `ImageRef` on a queued upload so it survives reloads
/// until the message is sent.
pub fn mark_uploaded(board: KeySetId, id: &str, image: fora_core::board_state::images::ImageRef) {
    BOARDS.with_mut(|boards| {
        if let Some(b) = boards.map.get_mut(&board) {
            if let Some(slot) = b.pending_uploads.iter_mut().find(|p| p.id == id) {
                slot.image = Some(image);
            }
        }
    });
    persist_async();
}

/// Remove a single queued upload and record its tombstone so cross-tab merges
/// do not resurrect it.
pub fn remove(board: KeySetId, id: &str) {
    {
        let mut removed = lock_removed();
        record_tombstone(removed.entry(board).or_default(), id.to_string());
    }
    BOARDS.with_mut(|boards| {
        if let Some(b) = boards.map.get_mut(&board) {
            b.pending_uploads.retain(|p| p.id != id);
        }
    });
    persist_async();
}

/// Remove multiple queued uploads (e.g. after sending a topic or reply).
pub fn remove_many(board: KeySetId, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    {
        let mut removed = lock_removed();
        let queue = removed.entry(board).or_default();
        for id in ids {
            record_tombstone(queue, id.clone());
        }
    }
    BOARDS.with_mut(|boards| {
        if let Some(b) = boards.map.get_mut(&board) {
            b.pending_uploads.retain(|p| !ids.contains(&p.id));
        }
    });
    persist_async();
}

/// Note that the board blob carried a queue (older versions).
pub fn note_legacy(has_entries: bool) {
    if has_entries {
        LEGACY_PENDING.store(true, Ordering::SeqCst);
        mark_dirty();
    }
}

pub fn take_legacy() -> bool {
    LEGACY_PENDING.swap(false, Ordering::SeqCst)
}

/// Merge the stored queues and tombstones into the boards. Existing records
/// win; entries from another tab are added when the cap allows.
pub fn apply_store(store: Option<PendingUploadsStoreV1>) {
    let Some(store) = store else { return };
    let entry_count: usize = store.queues.values().map(Vec::len).sum();
    info!(
        "Loading {entry_count} pending upload(s) for {} board(s)",
        store.queues.len()
    );
    // Remember the tombstones first, then use them to drop records that are
    // still in this tab's memory.
    {
        let mut removed = lock_removed();
        for (key, ids) in &store.removed {
            let queue = removed.entry(*key).or_default();
            for id in ids {
                record_tombstone(queue, id.clone());
            }
        }
    }
    let max_pending = effective_max_pending_bytes(crate::util::is_running_on_remote_gateway());
    BOARDS.with_mut(|boards| {
        for (key, board) in boards.map.iter_mut() {
            board
                .pending_uploads
                .retain(|pending| !is_removed(key, &pending.id));
        }
        let mut global_total: usize = boards
            .map
            .values()
            .flat_map(|b| b.pending_uploads.iter())
            .map(|p| p.bytes.len())
            .sum();
        for (key, entries) in &store.queues {
            let Some(board) = boards.map.get_mut(key) else {
                continue;
            };
            for entry in entries {
                if board
                    .pending_uploads
                    .iter()
                    .any(|pending| pending.id == entry.id)
                {
                    continue;
                }
                if is_removed(key, &entry.id) {
                    continue;
                }
                if global_total.saturating_add(entry.bytes.len()) <= max_pending {
                    global_total = global_total.saturating_add(entry.bytes.len());
                    board.pending_uploads.push(entry.clone());
                }
            }
        }
    });
    let total: usize = BOARDS
        .peek()
        .map
        .values()
        .map(|board| board.pending_uploads.len())
        .sum();
    info!("Pending upload queue now holds {total} record(s)");
}

/// Write the composer queues to their own key when they changed. The caller
/// saves the board map separately.
pub async fn save_if_dirty() -> Result<(), String> {
    if !*BOARDS_LOADED.peek() || crate::components::app::chat_delegate::is_local_reset() {
        return Ok(());
    }
    if SAVE_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        // Another save is already in progress; it will loop while dirty.
        return Ok(());
    }
    struct SaveInFlightGuard;
    impl Drop for SaveInFlightGuard {
        fn drop(&mut self) {
            SAVE_IN_FLIGHT.store(false, Ordering::SeqCst);
        }
    }
    let _guard = SaveInFlightGuard;

    while PENDING_UPLOADS_DIRTY.swap(false, Ordering::SeqCst) {
        if crate::components::app::chat_delegate::is_local_reset() {
            return Ok(());
        }
        // Another tab may have queued an image since this one loaded the store.
        let stored = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
            key: ChatDelegateKey::new(PENDING_UPLOADS_STORAGE_KEY.to_vec()),
        })
        .await
        {
            Ok(ChatDelegateResponseMsg::GetResponse {
                value: Some(bytes), ..
            }) => decode_store(&bytes),
            _ => None,
        };
        if stored.is_some() {
            apply_store(stored);
        }

        let value = {
            let removed: HashMap<KeySetId, Vec<String>> = lock_removed()
                .iter()
                .filter(|(_, ids)| !ids.is_empty())
                .map(|(key, ids)| (*key, ids.iter().cloned().collect()))
                .collect();
            let queues: HashMap<KeySetId, Vec<PendingUpload>> = BOARDS
                .peek()
                .map
                .iter()
                .filter_map(|(key, board)| {
                    let gone = removed.get(key);
                    let entries: Vec<PendingUpload> = board
                        .pending_uploads
                        .iter()
                        .filter(|pending| gone.is_none_or(|ids| !ids.contains(&pending.id)))
                        .cloned()
                        .collect();
                    if entries.is_empty() {
                        None
                    } else {
                        Some((*key, entries))
                    }
                })
                .collect();
            let mut store = PendingUploadsStoreV1 { queues, removed };
            let max_serialized = effective_max_pending_serialized_bytes(
                crate::util::is_running_on_remote_gateway(),
            );
            match encode_pending_store_budgeted(&mut store, max_serialized) {
                Ok(buffer) => buffer,
                Err(err) => {
                    mark_dirty();
                    return Err(err);
                }
            }
        };
        let request = ChatDelegateRequestMsg::StoreRequest {
            key: ChatDelegateKey::new(PENDING_UPLOADS_STORAGE_KEY.to_vec()),
            value,
        };
        match send_delegate_request(request).await {
            Ok(ChatDelegateResponseMsg::StoreResponse { result, .. }) => {
                if result.is_err() {
                    mark_dirty();
                    return result;
                }
            }
            Ok(other) => {
                mark_dirty();
                return Err(format!("Unexpected response: {other:?}"));
            }
            Err(error) => {
                mark_dirty();
                return Err(error);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::crypto::ForaSigningKey;

    fn entry(id: &str) -> PendingUpload {
        PendingUpload {
            id: id.to_string(),
            name: "photo.png".to_string(),
            alt: "photo".to_string(),
            nsfw: false,
            mime: "image/png".to_string(),
            width: 2,
            height: 2,
            animated: false,
            bytes: vec![1, 2, 3],
            secret: None,
            image: None,
        }
    }

    #[test]
    fn decode_reads_the_envelope_and_the_old_map() {
        let board = ForaSigningKey::from_bytes(&[7u8; 32]).key_set_id();
        let envelope = PendingUploadsStoreV1 {
            queues: HashMap::from([(board, vec![entry("queued")])]),
            removed: HashMap::from([(board, vec!["gone".to_string()])]),
        };
        let mut buffer = Vec::new();
        ciborium::ser::into_writer(&envelope, &mut buffer).unwrap();
        let decoded = decode_store(&buffer).expect("envelope decodes");
        assert_eq!(decoded.queues[&board].len(), 1);
        assert_eq!(decoded.removed[&board], vec!["gone".to_string()]);

        // Before tombstones the value was a raw board -> queue map.
        let raw: HashMap<KeySetId, Vec<PendingUpload>> =
            HashMap::from([(board, vec![entry("old")])]);
        let mut raw_buffer = Vec::new();
        ciborium::ser::into_writer(&raw, &mut raw_buffer).unwrap();
        let decoded = decode_store(&raw_buffer).expect("old map decodes");
        assert_eq!(decoded.queues[&board].len(), 1);
        assert!(decoded.removed.is_empty());
    }

    #[test]
    fn tombstone_list_caps_at_max_tombstones_per_board_fifo() {
        let mut queue = VecDeque::new();
        for i in 0..(MAX_TOMBSTONES_PER_BOARD + 10) {
            record_tombstone(&mut queue, format!("id-{i}"));
        }
        // Duplicate insert must not evict an existing entry.
        record_tombstone(&mut queue, "id-10".to_string());
        assert_eq!(queue.len(), MAX_TOMBSTONES_PER_BOARD);
        assert_eq!(queue.front().map(String::as_str), Some("id-10"));
        assert_eq!(
            queue.back().map(String::as_str),
            Some(format!("id-{}", MAX_TOMBSTONES_PER_BOARD + 9).as_str())
        );
    }

    #[test]
    fn pending_upload_budgets_respect_local_and_hosted_delegate_limits() {
        assert_eq!(effective_max_pending_bytes(false), MAX_PENDING_BYTES);
        assert_eq!(MAX_PENDING_BYTES, 7 * 1024 * 1024);
        assert_eq!(effective_max_pending_bytes(true), MAX_PENDING_BYTES_HOSTED);
        assert_eq!(MAX_PENDING_BYTES_HOSTED, 512 * 1024);
        assert!(MAX_PENDING_SERIALIZED_BYTES < 16 * 1024 * 1024);
        assert_eq!(MAX_PENDING_SERIALIZED_BYTES_HOSTED, 1024 * 1024);

        let board_a = ForaSigningKey::from_bytes(&[1u8; 32]).key_set_id();
        let board_b = ForaSigningKey::from_bytes(&[2u8; 32]).key_set_id();
        // Each 4096-byte 0xAB Vec<u8> encodes as ~8192+ bytes in CBOR (2 bytes per int >= 24).
        let mk_sized = |id: &str, len: usize| {
            let mut p = entry(id);
            p.bytes = vec![0xAB; len];
            p
        };
        let mut store = PendingUploadsStoreV1 {
            queues: HashMap::from([
                (board_a, vec![mk_sized("a1", 4096), mk_sized("a2", 4096)]),
                (board_b, vec![mk_sized("b1", 4096)]),
            ]),
            removed: HashMap::new(),
        };
        // 3 entries ≈ ~25 KB serialized; 2 entries ≈ ~17 KB serialized -> 18_500 budget drops exactly 1.
        let encoded = encode_pending_store_budgeted(&mut store, 18_500).unwrap();
        assert!(encoded.len() <= 18_500);
        // Trimmed oldest from the largest board (board_a) while keeping the rest.
        assert_eq!(store.queues[&board_a].len(), 1);
        assert_eq!(store.queues[&board_a][0].id, "a2");
        assert_eq!(store.queues[&board_b].len(), 1);
    }
}
