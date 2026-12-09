use base64::{engine::general_purpose::STANDARD, Engine};
use dioxus::prelude::ReadableExt;
use fora_core::board_state::member::MemberId;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{LazyLock, Mutex};

const MAX_AVATAR_CACHE_ENTRIES: usize = 512;
const MAX_CUSTOM_AVATAR_CACHE_ENTRIES: usize = 256;

static AVATAR_CACHE: LazyLock<Mutex<HashMap<MemberId, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static CUSTOM_AVATAR_URL_CACHE: LazyLock<Mutex<HashMap<[u8; 32], String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Tracks per-instance avatar retry `(last_attempt_ms, attempts)` so transient
/// boot/network failures recover cleanly instead of getting stuck on identicon.
static AVATAR_RETRY_STATE: LazyLock<Mutex<HashMap<[u8; 32], (i64, u32)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Clear transient avatar failure entries when the Freenet WebSocket connects so
/// avatars requested during startup immediately re-fetch.
pub fn retry_failed_avatars_on_connect() {
    if let Ok(mut retries) = AVATAR_RETRY_STATE.lock() {
        retries.clear();
    }
    crate::util::defer(|| {
        crate::util::images::IMAGES.with_mut(|images| {
            images.retain(|_, fetch| match &fetch.status {
                crate::util::images::ImageStatus::Failed(reason) => {
                    reason == "retired" || reason == "blocked on this device"
                }
                _ => true,
            });
        });
    });
}

/// Resolve the display avatar URL for `member_id` on `board`:
/// - Returns the custom `fora-blob` avatar (cached on demand as a safe data URL)
///   when the forum owner has enabled `avatars_enabled` and the member has a
///   published avatar in `profile-contract`.
/// - Falls back instantly to the deterministic identicon while the small blob
///   loads, when the blob fails/is retired, or when `avatars_enabled` is false.
pub fn member_avatar_url(board: &crate::board_data::BoardData, member_id: MemberId) -> String {
    if !board.board_state.configuration.configuration.avatars_enabled {
        return get_avatar(&member_id);
    }
    let Some(img_ref) =
        crate::components::app::profile_contract::avatar_ref_for(board.owner_vk, member_id)
    else {
        return get_avatar(&member_id);
    };
    if let Ok(cache) = CUSTOM_AVATAR_URL_CACHE.lock() {
        if let Some(url) = cache.get(&img_ref.instance) {
            return url.clone();
        }
    }
    let fetch_state = crate::util::images::IMAGES
        .read()
        .get(&img_ref.instance)
        .cloned();
    match fetch_state {
        Some(fetch) => match fetch.status {
            crate::util::images::ImageStatus::Ready(bytes) => {
                if bytes.len() <= fora_core::board_state::profiles::MAX_AVATAR_BYTES as usize {
                    if let Some(safe_mime) = crate::util::images::safe_raster_mime(&img_ref.mime) {
                        let url = format!("data:{safe_mime};base64,{}", STANDARD.encode(&bytes));
                        if let Ok(mut cache) = CUSTOM_AVATAR_URL_CACHE.lock() {
                            if cache.len() >= MAX_CUSTOM_AVATAR_CACHE_ENTRIES {
                                cache.clear();
                            }
                            cache.insert(img_ref.instance, url.clone());
                        }
                        return url;
                    }
                }
                get_avatar(&member_id)
            }
            crate::util::images::ImageStatus::Loading => get_avatar(&member_id),
            crate::util::images::ImageStatus::Failed(reason) => {
                if reason != "retired" && reason != "blocked on this device" {
                    let instance = img_ref.instance;
                    let sha256 = img_ref.sha256;
                    if !crate::util::owned_images::reput_if_owned_avatar(instance, sha256) {
                        let now_ms = chrono::Utc::now().timestamp_millis();
                        let should_retry = AVATAR_RETRY_STATE
                            .lock()
                            .ok()
                            .is_some_and(|mut map| {
                                let entry = map.entry(instance).or_insert((0, 0));
                                let backoff_ms = (5_000i64 << entry.1.min(3)).min(60_000);
                                if entry.1 < 5 && now_ms.saturating_sub(entry.0) >= backoff_ms {
                                    entry.0 = now_ms;
                                    entry.1 += 1;
                                    true
                                } else {
                                    false
                                }
                            });
                        if should_retry {
                            crate::util::defer(move || {
                                crate::util::images::request_image(instance, sha256);
                            });
                        }
                    }
                }
                get_avatar(&member_id)
            }
        },
        None => {
            let instance = img_ref.instance;
            let sha256 = img_ref.sha256;
            crate::util::defer(move || {
                // If this device owns the avatar blob, immediately serve it from local
                // cache and ensure it stays live on Freenet while also issuing a GET if not owned.
                if !crate::util::owned_images::reput_if_owned_avatar(instance, sha256) {
                    crate::util::images::request_image(instance, sha256);
                }
            });
            get_avatar(&member_id)
        }
    }
}

/// Generate a crisp deterministic 5×5 symmetric SVG identicon data URL from a
/// `MemberId`, cached in memory so list renders stay O(1) without pulling the
/// `image` / `png` / `moxcms` crates into the UI WASM bundle.
pub fn get_avatar(member_id: &MemberId) -> String {
    if let Ok(cache) = AVATAR_CACHE.lock() {
        if let Some(cached) = cache.get(member_id) {
            return cached.clone();
        }
    }

    let hash = *blake3::hash(member_id.as_bytes()).as_bytes();
    // Derive a vivid, legible foreground hue and soft tinted background.
    // Use u32 so `255 * 360 = 91_800` never overflows in debug or release builds.
    let hue = ((hash[0] as u32) * 360) / 256;
    let sat = 58 + (hash[1] % 22);
    let light = 42 + (hash[2] % 16);

    let mut svg = String::with_capacity(512);
    let _ = write!(
        svg,
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 7 7' shape-rendering='crispEdges'>\
         <rect width='7' height='7' fill='hsl({hue},{sat}%,93%)'/>\
         <g fill='hsl({hue},{sat}%,{light}%)'>"
    );

    // 5×5 vertically symmetric pixel grid inside a 1-unit margin (viewBox 0..7).
    let mut bit_idx = 0usize;
    let mut filled = 0usize;
    for row in 0..5usize {
        for col in 0..3usize {
            let byte = hash[3 + (bit_idx / 8)];
            let on = ((byte >> (bit_idx % 8)) & 1) == 1;
            bit_idx += 1;
            if on {
                filled += 1;
                let x = col + 1;
                let y = row + 1;
                let _ = write!(svg, "<rect x='{x}' y='{y}' width='1' height='1'/>");
                if col < 2 {
                    let mirror_x = (4 - col) + 1;
                    let _ = write!(svg, "<rect x='{mirror_x}' y='{y}' width='1' height='1'/>");
                }
            }
        }
    }
    if filled == 0 {
        svg.push_str("<rect x='3' y='3' width='1' height='1'/>");
    }
    svg.push_str("</g></svg>");

    let data_url = format!("data:image/svg+xml;base64,{}", STANDARD.encode(svg.as_bytes()));

    if let Ok(mut cache) = AVATAR_CACHE.lock() {
        if cache.len() >= MAX_AVATAR_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(*member_id, data_url.clone());
    }
    data_url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_svg_across_full_hash_byte_range() {
        let mut saw_high_hue_byte = false;
        for i in 0u16..600 {
            let mut bytes = [0u8; 32];
            bytes[0..2].copy_from_slice(&i.to_le_bytes());
            let id = MemberId::from_bytes(bytes);
            let h = *blake3::hash(id.as_bytes()).as_bytes();
            if h[0] >= 183 {
                saw_high_hue_byte = true;
            }
            let url = get_avatar(&id);
            let encoded = url
                .strip_prefix("data:image/svg+xml;base64,")
                .expect("avatar data URL prefix");
            let svg = String::from_utf8(STANDARD.decode(encoded).expect("valid base64"))
                .expect("valid UTF-8 SVG");
            assert!(svg.starts_with("<svg ") && svg.ends_with("</g></svg>"));
            assert!(svg.contains("<rect x="));
            // Deterministic on repeat lookup (including across cache eviction).
            assert_eq!(url, get_avatar(&id));
        }
        assert!(saw_high_hue_byte);
    }
}
