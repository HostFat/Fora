//! The images this device uploaded: renewal and reuse.

use fora_core::sort::CompactSort;
use crate::board_data::{OwnedChunkCopy, OwnedImage};
use crate::components::app::chat_delegate::{
    save_boards_to_delegate, send_delegate_request, OWNED_IMAGES_STORAGE_KEY,
};
use crate::components::app::{BOARDS, BOARDS_LOADED};
use crate::util::images::{put_raw_blob, BlobCopy};
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::ReadableExt;
use fora_core::board_state::images::ImageRef;
use fora_core::chat_delegate::{
    ChatDelegateKey, ChatDelegateRequestMsg, ChatDelegateResponseMsg,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use crate::util::safe_spawn_local as spawn_local;

/// Bytes of raw blob state kept for renewal on local/LAN/Tailscale nodes.
/// Kept at 7 MiB raw (~13–14 MiB CBOR since `Vec<u8>` encodes ~1.9× in CBOR)
/// so the serialized `owned_images_data` key stays safely under `freenet-core`
/// v0.2.177's 16 MiB per-value hard ceiling (and within the 64 MiB per-delegate
/// local quota even with overwrite snapshots).
pub const MAX_OWNED_BYTES: usize = 7 * 1024 * 1024;
/// Tighter renewal-cache cap when running on a public/hosted Freenet gateway
/// (512 KiB raw ≈ ≤1 MiB CBOR), where hosted delegate secret storage defaults
/// to 4 MiB total across all keys and delegate generations.
pub const MAX_OWNED_BYTES_HOSTED: usize = 512 * 1024;
/// Hard serialized CBOR ceiling for `owned_images_data` on local nodes (safety
/// margin below `freenet-core` v0.2.177's 16 MiB single-value refusal limit).
pub const MAX_OWNED_SERIALIZED_BYTES: usize = 15 * 1024 * 1024;
/// Hard serialized CBOR ceiling for `owned_images_data` on hosted gateways.
pub const MAX_OWNED_SERIALIZED_BYTES_HOSTED: usize = 1024 * 1024;

/// Effective raw-byte budget for `owned_images_data` based on gateway locality.
pub const fn effective_max_owned_bytes(is_remote_gateway: bool) -> usize {
    if is_remote_gateway {
        MAX_OWNED_BYTES_HOSTED
    } else {
        MAX_OWNED_BYTES
    }
}

/// Effective serialized CBOR byte cap for `owned_images_data`.
pub const fn effective_max_owned_serialized_bytes(is_remote_gateway: bool) -> usize {
    if is_remote_gateway {
        MAX_OWNED_SERIALIZED_BYTES_HOSTED
    } else {
        MAX_OWNED_SERIALIZED_BYTES
    }
}

fn entry_byte_size(entry: &OwnedImage) -> usize {
    entry.state.len() + entry.chunks.iter().map(|chunk| chunk.state.len()).sum::<usize>()
}
/// A blob untouched for this long is put back on the network.
const RENEW_AFTER_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// The automatic pass runs at most once a day.
const AUTO_RENEW_INTERVAL_MS: i64 = 24 * 60 * 60 * 1000;
/// And renews at most this many images per pass.
const MAX_AUTO_RENEWALS: usize = 10;
/// The image index changed and its own delegate key has to be rewritten.
static OWNED_IMAGES_DIRTY: AtomicBool = AtomicBool::new(false);
/// The boards blob still carried the index when it was loaded.
static LEGACY_OWNED_IMAGES: AtomicBool = AtomicBool::new(false);
/// Tombstones for locally forgotten/retired image instances so merging a stale
/// delegate copy during `save_if_dirty()` or `apply_loaded()` never resurrects
/// deleted images.
static FORGOTTEN_INSTANCES: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static AVATAR_REPUT_COOLDOWN: LazyLock<Mutex<std::collections::HashMap<[u8; 32], i64>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

fn record_tombstones(ids: impl IntoIterator<Item = [u8; 32]>) {
    if let Ok(mut set) = FORGOTTEN_INSTANCES.lock() {
        set.extend(ids);
    }
}

fn clear_tombstones(ids: impl IntoIterator<Item = [u8; 32]>) {
    if let Ok(mut set) = FORGOTTEN_INSTANCES.lock() {
        for id in ids {
            set.remove(&id);
        }
    }
}

fn forgotten_snapshot() -> HashSet<[u8; 32]> {
    FORGOTTEN_INSTANCES
        .lock()
        .map(|set| set.clone())
        .unwrap_or_default()
}

pub fn clear_all_tombstones() {
    if let Ok(mut set) = FORGOTTEN_INSTANCES.lock() {
        set.clear();
    }
}

fn is_tombstoned(entry: &OwnedImage, tombstones: &HashSet<[u8; 32]>) -> bool {
    tombstones.contains(&entry.image.instance)
        || entry
            .image
            .thumb
            .as_ref()
            .is_some_and(|thumb| tombstones.contains(&thumb.instance))
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn persist() {
    spawn_local(async {
        if let Err(error) = save_boards_to_delegate().await {
            warn!("Could not persist the owned images: {error}");
        }
    });
}

/// Note that the board blob carried the image index (older versions).
pub fn note_legacy(has_entries: bool) {
    if has_entries {
        LEGACY_OWNED_IMAGES.store(true, Ordering::SeqCst);
        // Write the entries under the new key before the board map is saved
        // without them.
        OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
    }
}

/// Take the legacy flag, for the load response.
pub fn take_legacy() -> bool {
    LEGACY_OWNED_IMAGES.swap(false, Ordering::SeqCst)
}

/// Mark the index for the next save.
pub fn mark_dirty() {
    OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
}

/// Merge the index loaded from its own key. The freshest copy of an instance
/// wins, so a tab that renewed an image while this one loaded is not undone.
pub fn apply_loaded(loaded: Option<Vec<OwnedImage>>) {
    let Some(loaded) = loaded else { return };
    let tombstones = forgotten_snapshot();
    BOARDS.with_mut(|boards| {
        merge_entries_with_tombstones(&mut boards.owned_images, loaded, &tombstones)
    });
    renew_if_due();
}

/// Pure merge used by the load path and its test.
pub fn merge_entries(current: &mut Vec<OwnedImage>, loaded: Vec<OwnedImage>) {
    merge_entries_with_tombstones(current, loaded, &HashSet::new());
}

/// Pure merge respecting locally forgotten/retired tombstones and preserving
/// strictly fresher `renewed_at` timestamps.
pub fn merge_entries_with_tombstones(
    current: &mut Vec<OwnedImage>,
    loaded: Vec<OwnedImage>,
    tombstones: &HashSet<[u8; 32]>,
) {
    if !tombstones.is_empty() {
        current.retain(|existing| !is_tombstoned(existing, tombstones));
    }
    for entry in loaded {
        if !tombstones.is_empty() && is_tombstoned(&entry, tombstones) {
            continue;
        }
        match current
            .iter_mut()
            .find(|existing| existing.image.instance == entry.image.instance)
        {
            Some(existing) => {
                let was_published = existing.published || entry.published;
                if entry.renewed_at > existing.renewed_at
                    || (entry.renewed_at == existing.renewed_at
                        && entry.uploaded_at > existing.uploaded_at)
                {
                    *existing = entry;
                }
                existing.published = was_published;
            }
            None => current.push(entry),
        }
    }
    enforce_budget(current);
}

fn enforce_budget(entries: &mut Vec<OwnedImage>) {
    let is_remote = crate::util::is_running_on_remote_gateway();
    enforce_budget_with_limit(entries, effective_max_owned_bytes(is_remote), false);
}

fn enforce_budget_with_limit(
    entries: &mut Vec<OwnedImage>,
    max_bytes: usize,
    allow_oversized_single: bool,
) {
    if !allow_oversized_single {
        entries.retain(|entry| entry_byte_size(entry) <= max_bytes);
    }
    loop {
        let total: usize = entries.iter().map(entry_byte_size).sum();
        if total <= max_bytes || (allow_oversized_single && entries.len() <= 1) || entries.is_empty()
        {
            break;
        }
        entries.remove(0);
    }
}

/// Serialize `entries` to CBOR while strictly honoring `max_serialized_bytes`
/// so a delegate `StoreRequest` never hits `freenet-core`'s 16 MiB per-value cap.
fn encode_owned_images_budgeted(
    entries: &mut Vec<OwnedImage>,
    max_serialized_bytes: usize,
) -> Result<Vec<u8>, String> {
    loop {
        let mut buffer = Vec::new();
        ciborium::ser::into_writer(entries, &mut buffer)
            .map_err(|error| format!("Failed to serialize owned images: {error}"))?;
        if buffer.len() <= max_serialized_bytes || entries.is_empty() {
            return Ok(buffer);
        }
        entries.remove(0);
    }
}

/// Write the index to its own key when it changed. The caller saves the board
/// map separately.
pub async fn save_if_dirty() -> Result<(), String> {
    if !*BOARDS_LOADED.read() {
        return Ok(());
    }
    if !OWNED_IMAGES_DIRTY.swap(false, Ordering::SeqCst) {
        return Ok(());
    }
    // Another tab may have recorded an image since this one loaded the index.
    // Merge before writing so its entry is not replaced.
    let stored = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(OWNED_IMAGES_STORAGE_KEY.to_vec()),
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::GetResponse {
            value: Some(bytes), ..
        }) => fora_core::cbor_de::decode_slice::<Vec<OwnedImage>>(&bytes[..]).ok(),
        _ => None,
    };
    if let Some(stored) = stored {
        let tombstones = forgotten_snapshot();
        BOARDS.with_mut(|boards| {
            merge_entries_with_tombstones(&mut boards.owned_images, stored, &tombstones)
        });
    }
    let is_remote = crate::util::is_running_on_remote_gateway();
    let max_serialized = effective_max_owned_serialized_bytes(is_remote);
    let value = {
        let mut owned = BOARDS.read().owned_images.clone();
        let before_len = owned.len();
        let buffer = match encode_owned_images_budgeted(&mut owned, max_serialized) {
            Ok(buf) => buf,
            Err(err) => {
                OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
                return Err(err);
            }
        };
        if owned.len() != before_len {
            BOARDS.with_mut(|boards| {
                boards.owned_images = owned;
            });
        }
        buffer
    };
    let request = ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(OWNED_IMAGES_STORAGE_KEY.to_vec()),
        value,
    };
    match send_delegate_request(request).await {
        Ok(ChatDelegateResponseMsg::StoreResponse { result, .. }) => {
            if result.is_err() {
                OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
            }
            result
        }
        Ok(other) => {
            OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
            Err(format!("Unexpected response: {other:?}"))
        }
        Err(error) => {
            OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
            Err(error)
        }
    }
}

/// Keep the raw state of a fresh upload so it can be renewed and reused.
pub fn record(image: &ImageRef, copy: BlobCopy) {
    if copy.state.is_empty() {
        return;
    }
    let entry = OwnedImage {
        image: image.clone(),
        parameters: copy.parameters,
        state: copy.state,
        chunks: copy
            .chunks
            .into_iter()
            .map(|chunk| OwnedChunkCopy {
                parameters: chunk.parameters,
                state: chunk.state,
            })
            .collect(),
        uploaded_at: now_ms(),
        renewed_at: now_ms(),
        published: false,
    };
    let max_owned = effective_max_owned_bytes(crate::util::is_running_on_remote_gateway());
    if entry_byte_size(&entry) > max_owned {
        return;
    }
    let mut unforgotten = vec![image.instance];
    if let Some(thumb) = &image.thumb {
        unforgotten.push(thumb.instance);
    }
    clear_tombstones(unforgotten);
    BOARDS.with_mut(|boards| {
        boards
            .owned_images
            .retain(|existing| existing.image.instance != image.instance);
        boards.owned_images.push(entry);
        // Keep the newest entries inside the byte budget.
        enforce_budget(&mut boards.owned_images);
    });
    OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
    persist();
}

/// Mark uploaded images as published in a topic post so they are never treated
/// as unreferenced drafts.
pub fn mark_published(images: &[ImageRef]) {
    if images.is_empty() {
        return;
    }
    let mut published_ids = std::collections::HashSet::new();
    for image in images {
        published_ids.insert(image.instance);
        if let Some(thumb) = &image.thumb {
            published_ids.insert(thumb.instance);
        }
    }
    let mut changed = false;
    BOARDS.with_mut(|boards| {
        for entry in &mut boards.owned_images {
            if !entry.published
                && (published_ids.contains(&entry.image.instance)
                    || entry
                        .image
                        .thumb
                        .as_ref()
                        .is_some_and(|thumb| published_ids.contains(&thumb.instance)))
            {
                entry.published = true;
                changed = true;
            }
        }
    });
    if changed {
        OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
        persist();
    }
}

/// Newest first.
pub fn list() -> Vec<OwnedImage> {
    let mut owned = BOARDS.read().owned_images.clone();
    owned.compact_sort_by_key(|entry| std::cmp::Reverse(entry.uploaded_at));
    owned
}

/// Plain bytes of a single-contract upload this device made, for editing a
/// reused image. Sealed payloads are decrypted with any board/secret key the
/// client holds. Manifests return `None` (their chunks are not kept locally).
pub fn plaintext_for(instance: &[u8; 32]) -> Option<(Vec<u8>, String)> {
    let owned = BOARDS
        .read()
        .owned_images
        .iter()
        .find(|entry| entry.image.instance == *instance)?
        .clone();
    let state: fora_blob_core::BlobStateV1 =
        fora_core::cbor_de::decode_slice(&owned.state[..]).ok()?;
    if !state.chunks.is_empty() || state.data.is_empty() {
        return None;
    }
    let mut data = state.data.clone();
    if let Some(nonce) = state.nonce {
        let mut candidates = Vec::new();
        for board in BOARDS.read().map.values() {
            candidates.extend(board.image_secret_candidates());
        }
        data = crate::util::images::unlock_with_candidates(
            &data,
            &nonce,
            state.secret_version,
            &candidates,
        )
        .ok()?;
    }
    Some((data, owned.image.mime.clone()))
}

/// Own unpublished uploads no board refers to anymore, older than `min_age_ms`.
pub fn unreferenced(min_age_ms: i64) -> Vec<OwnedImage> {
    let mut referenced = std::collections::HashSet::new();
    for board in BOARDS.read().map.values() {
        for pending in &board.pending_uploads {
            if let Some(image) = pending.image.as_ref() {
                referenced.insert(image.instance);
                if let Some(thumb) = &image.thumb {
                    referenced.insert(thumb.instance);
                }
            }
        }
    }
    let now = now_ms();
    BOARDS
        .read()
        .owned_images
        .iter()
        .filter(|entry| {
            !entry.published
                && !referenced.contains(&entry.image.instance)
                && now - entry.uploaded_at >= min_age_ms
        })
        .cloned()
        .collect()
}

/// Drop one entry from the index, for example after its contract was retired.
pub fn forget(instance: [u8; 32]) {
    let mut tombstones = vec![instance];
    BOARDS.with_mut(|boards| {
        for entry in &boards.owned_images {
            let matches_thumb = entry
                .image
                .thumb
                .as_ref()
                .is_some_and(|thumb| thumb.instance == instance);
            if entry.image.instance == instance || matches_thumb {
                tombstones.push(entry.image.instance);
                if let Some(thumb) = &entry.image.thumb {
                    tombstones.push(thumb.instance);
                }
            }
        }
        boards.owned_images.retain(|entry| {
            entry.image.instance != instance
                && entry
                    .image
                    .thumb
                    .as_ref()
                    .is_none_or(|thumb| thumb.instance != instance)
        });
    });
    record_tombstones(tombstones);
    OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
    persist();
}

/// Test hook: make the newest owned image look two hours old, so the
/// "Retire unused" path can be exercised without waiting an hour.
pub fn backdate_newest_image() -> bool {
    let mut changed = false;
    BOARDS.with_mut(|boards| {
        if let Some(entry) = boards.owned_images.last_mut() {
            entry.uploaded_at = now_ms() - 2 * 60 * 60 * 1000;
            changed = true;
        }
    });
    if changed {
        OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
        persist();
        info!("Backdated the newest owned image for a test");
    }
    changed
}

/// Retire own uploads no board refers to and drop them from the index.
///
/// `announce` is set for the manual action; the automatic pass after a page
/// load only reports failures and the "nothing to do" case.
pub fn retire_unused(announce: bool) {
    let entries = unreferenced(60 * 60 * 1000);
    if entries.is_empty() {
        if announce {
            crate::components::app::toasts::show("No unused images to retire.");
        }
        return;
    }
    spawn_local(async move {
        let mut retired = 0usize;
        let mut failed = 0usize;
        for entry in entries {
            match crate::util::images::retire_in_contract(entry.image.instance).await {
                Ok(()) => {
                    let mut thumb_failed = false;
                    if let Some(thumb) = &entry.image.thumb {
                        if let Err(error) =
                            crate::util::images::retire_in_contract(thumb.instance).await
                        {
                            warn!(
                                "Could not retire unused image thumbnail {:?}: {error}",
                                thumb.instance
                            );
                            if error != "not found" {
                                thumb_failed = true;
                            }
                        }
                    }
                    if thumb_failed {
                        failed += 1;
                    } else {
                        retired += 1;
                        let mut tombstones = vec![entry.image.instance];
                        if let Some(thumb) = &entry.image.thumb {
                            tombstones.push(thumb.instance);
                        }
                        record_tombstones(tombstones);
                        BOARDS.with_mut(|boards| {
                            boards
                                .owned_images
                                .retain(|owned| owned.image.instance != entry.image.instance);
                        });
                        OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
                    }
                }
                Err(error) => {
                    failed += 1;
                    warn!(
                        "Could not retire unused image {:?}: {error}",
                        entry.image.instance
                    );
                }
            }
        }
        persist();
        if failed > 0 {
            crate::components::app::toasts::show_error(format!(
                "Retired {retired} unused image(s); {failed} could not be retired."
            ));
        } else if announce && retired > 0 {
            crate::components::app::toasts::show(format!(
                "Retired {retired} unused image(s)."
            ));
        }
    });
}

/// Renew a small batch of old uploads when the user enabled the automatic
/// pass. Off by default; at most once a day and at most 10 images per pass.
pub fn renew_if_due() {
    let (enabled, last) = {
        let boards = BOARDS.read();
        (boards.auto_renew_images, boards.last_auto_renew_at)
    };
    if !enabled {
        return;
    }
    let now = now_ms();
    if last > 0 && now - last < AUTO_RENEW_INTERVAL_MS {
        return;
    }
    BOARDS.with_mut(|boards| boards.last_auto_renew_at = now);
    spawn_local(async {
        if let Err(error) = save_boards_to_delegate().await {
            warn!("Could not save the automatic renewal time: {error}");
        }
    });
    renew_due_entries(MAX_AUTO_RENEWALS);
}

fn renew_due_entries(limit: usize) {
    let now = now_ms();
    let due: Vec<OwnedImage> = BOARDS
        .read()
        .owned_images
        .iter()
        .filter(|entry| now - entry.renewed_at >= RENEW_AFTER_MS)
        .take(limit)
        .cloned()
        .collect();
    for entry in due {
        spawn_local(async move {
            renew_one(entry, false).await;
        });
    }
}

/// Renew one upload now, for the manual action.
pub fn renew_now(instance: [u8; 32]) {
    let entry = BOARDS
        .read()
        .owned_images
        .iter()
        .find(|entry| entry.image.instance == instance)
        .cloned();
    if let Some(entry) = entry {
        spawn_local(async move {
            renew_one(entry, true).await;
        });
    }
}

/// Immediately self-heal an owned avatar blob when a network GET fails/NotFound:
/// hydrates the in-memory `IMAGES` cache from the local copy right away and
/// silently re-PUTs the blob contract on Freenet (throttled per-instance to 60s).
pub fn reput_if_owned_avatar(instance: [u8; 32], expected_sha256: [u8; 32]) -> bool {
    let entry = BOARDS
        .peek()
        .owned_images
        .iter()
        .find(|entry| entry.image.instance == instance)
        .cloned();
    let Some(entry) = entry else {
        return false;
    };
    let now = now_ms();
    if let Ok(mut cd) = AVATAR_REPUT_COOLDOWN.lock() {
        if cd.get(&instance).is_some_and(|&t| now - t < 60_000) {
            return true;
        }
        cd.insert(instance, now);
    }
    if let Some((bytes, _mime)) = plaintext_for(&instance) {
        crate::util::images::IMAGES.with_mut(|images| {
            images.insert(
                instance,
                crate::util::images::ImageFetch {
                    expected: expected_sha256,
                    status: crate::util::images::ImageStatus::Ready(bytes),
                },
            );
        });
    }
    spawn_local(async move {
        for chunk in &entry.chunks {
            if let Err(error) = put_raw_blob(&chunk.parameters, &chunk.state).await {
                warn!("Avatar chunk self-heal PUT failed for {:?}: {error}", entry.image.instance);
                return;
            }
            crate::util::sleep(Duration::from_millis(200)).await;
        }
        if let Err(error) = put_raw_blob(&entry.parameters, &entry.state).await {
            warn!("Avatar blob self-heal PUT failed for {:?}: {error}", entry.image.instance);
            return;
        }
        BOARDS.with_mut(|boards| {
            if let Some(existing) = boards
                .owned_images
                .iter_mut()
                .find(|owned| owned.image.instance == entry.image.instance)
            {
                existing.renewed_at = now_ms();
            }
        });
        OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
        persist();
        info!("Self-healed avatar blob {:?} back onto Freenet", entry.image.instance);
    });
    true
}

/// Renew one upload. `announce` is set for the manual action; the automatic
/// pass only reports failures, so a page load does not fill the screen with
/// one toast per image.
async fn renew_one(entry: OwnedImage, announce: bool) {
    for chunk in &entry.chunks {
        if let Err(error) = put_raw_blob(&chunk.parameters, &chunk.state).await {
            warn!("Could not renew a chunk of {:?}: {error}", entry.image.instance);
            crate::components::app::toasts::show_error(format!(
                "Could not renew the image: {error}"
            ));
            return;
        }
        // Give the node a moment between contracts.
        crate::util::sleep(Duration::from_millis(200)).await;
    }
    if let Err(error) = put_raw_blob(&entry.parameters, &entry.state).await {
        warn!("Could not renew image {:?}: {error}", entry.image.instance);
        crate::components::app::toasts::show_error(format!(
            "Could not renew the image: {error}"
        ));
        return;
    }
    BOARDS.with_mut(|boards| {
        if let Some(existing) = boards
            .owned_images
            .iter_mut()
            .find(|owned| owned.image.instance == entry.image.instance)
        {
            existing.renewed_at = now_ms();
        }
    });
    OWNED_IMAGES_DIRTY.store(true, Ordering::SeqCst);
    persist();
    info!("Renewed image {:?}", entry.image.instance);
    if announce {
        crate::components::app::toasts::show("Image renewed on the network.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(instance: u8, uploaded_at: i64, state_len: usize) -> OwnedImage {
        OwnedImage {
            image: ImageRef {
                instance: [instance; 32],
                sha256: [0u8; 32],
                mime: "image/png".to_string(),
                width: 1,
                height: 1,
                bytes: 1,
                alt: String::new(),
                display: 0,
                sealed: false,
                animated: false,
                nsfw: false,
                thumb: None,
                placement: Default::default(),
                align: Default::default(),
            },
            parameters: Vec::new(),
            state: vec![0; state_len],
            chunks: Vec::new(),
            uploaded_at,
            renewed_at: uploaded_at,
            published: false,
        }
    }

    #[test]
    fn merging_keeps_one_fresh_copy_per_image() {
        let mut current = vec![entry(1, 10, 4)];
        merge_entries(&mut current, vec![entry(1, 20, 4), entry(2, 5, 4)]);

        assert_eq!(current.len(), 2);
        assert_eq!(current[0].uploaded_at, 20);
        assert_eq!(current[1].image.instance, [2u8; 32]);
    }

    #[test]
    fn merging_preserves_published_flag_monotonically() {
        let mut published = entry(1, 10, 4);
        published.published = true;
        let mut current = vec![published];
        merge_entries(&mut current, vec![entry(1, 20, 4)]);
        assert_eq!(current.len(), 1);
        assert!(current[0].published);

        let mut legacy_entry = entry(2, 10, 4);
        legacy_entry.published = true;
        let mut current2 = vec![entry(2, 20, 4)];
        merge_entries(&mut current2, vec![legacy_entry]);
        assert!(current2[0].published);
    }

    #[test]
    fn the_byte_budget_drops_the_oldest_entries() {
        let half = MAX_OWNED_BYTES / 2;
        let mut current = vec![entry(1, 1, half), entry(2, 2, half)];
        merge_entries(&mut current, vec![entry(3, 3, half)]);

        assert_eq!(current.len(), 2);
        assert_eq!(current[0].image.instance, [2u8; 32]);
        assert_eq!(current[1].image.instance, [3u8; 32]);
    }

    #[test]
    fn merging_keeps_fresher_renewed_at_against_stale_delegate_copy() {
        let mut renewed = entry(1, 100, 4);
        renewed.renewed_at = 500;
        let stale_stored = entry(1, 100, 4); // uploaded_at == 100, renewed_at == 100

        let mut current = vec![renewed];
        merge_entries(&mut current, vec![stale_stored]);
        assert_eq!(current.len(), 1);
        assert_eq!(
            current[0].renewed_at, 500,
            "stale delegate entry with equal uploaded_at must not clobber renewed_at"
        );

        let mut fresher_remote = entry(1, 100, 4);
        fresher_remote.renewed_at = 900;
        merge_entries(&mut current, vec![fresher_remote]);
        assert_eq!(current[0].renewed_at, 900);
    }

    #[test]
    fn tombstones_prevent_forgotten_or_retired_images_from_resurrecting() {
        let mut current = vec![entry(1, 10, 4)];
        let stored = vec![entry(1, 10, 4), entry(2, 20, 4)];
        let mut tombstones = HashSet::new();
        tombstones.insert([2u8; 32]);

        merge_entries_with_tombstones(&mut current, stored, &tombstones);
        assert_eq!(current.len(), 1);
        assert_eq!(
            current[0].image.instance, [1u8; 32],
            "tombstoned image must not be resurrected from delegate storage"
        );

        // Even if the tombstoned image was still in `current`, merging prunes it.
        tombstones.insert([1u8; 32]);
        merge_entries_with_tombstones(&mut current, vec![entry(1, 10, 4)], &tombstones);
        assert!(current.is_empty());
    }

    #[test]
    fn hosted_gateway_budget_caps_owned_images_and_skips_oversized_entries() {
        assert_eq!(effective_max_owned_bytes(false), MAX_OWNED_BYTES);
        assert_eq!(MAX_OWNED_BYTES, 7 * 1024 * 1024);
        assert_eq!(effective_max_owned_bytes(true), MAX_OWNED_BYTES_HOSTED);
        assert_eq!(MAX_OWNED_BYTES_HOSTED, 512 * 1024);
        assert!(MAX_OWNED_SERIALIZED_BYTES < 16 * 1024 * 1024);
        assert_eq!(MAX_OWNED_SERIALIZED_BYTES_HOSTED, 1024 * 1024);

        let small_a = entry(1, 10, 200 * 1024);
        let small_b = entry(2, 20, 200 * 1024);
        let oversized = entry(3, 30, 800 * 1024);
        let mut entries = vec![small_a, small_b, oversized];
        enforce_budget_with_limit(&mut entries, effective_max_owned_bytes(true), false);

        // Oversized > 512 KiB blob is dropped without evicting smaller cached avatars/images.
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].image.instance, [1u8; 32]);
        assert_eq!(entries[1].image.instance, [2u8; 32]);

        // Pushing another 200 KiB image trims the oldest so total stays <= 512 KiB.
        entries.push(entry(4, 40, 200 * 1024));
        enforce_budget_with_limit(&mut entries, effective_max_owned_bytes(true), false);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].image.instance, [2u8; 32]);
        assert_eq!(entries[1].image.instance, [4u8; 32]);

        // Serialized CBOR cap drops oldest entries so delegate StoreRequest stays under ceiling.
        let mut big = vec![entry(10, 10, 4096), entry(11, 20, 4096)];
        let encoded = encode_owned_images_budgeted(&mut big, 5000).unwrap();
        assert!(encoded.len() <= 5000);
        assert_eq!(big.len(), 1);
        assert_eq!(big[0].image.instance, [11u8; 32]);
    }
}
