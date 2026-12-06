use base64::{engine::general_purpose::STANDARD, Engine};
use fora_core::board_state::member::MemberId;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{LazyLock, Mutex};

const MAX_AVATAR_CACHE_ENTRIES: usize = 512;

static AVATAR_CACHE: LazyLock<Mutex<HashMap<MemberId, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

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
    let hue = ((hash[0] as u16) * 360) / 256;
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
