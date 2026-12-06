use base64::{engine::general_purpose::STANDARD, Engine};
use fora_core::board_state::member::MemberId;
use identicon_rs::Identicon;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

const MAX_AVATAR_CACHE_ENTRIES: usize = 512;

static AVATAR_CACHE: LazyLock<Mutex<HashMap<MemberId, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Generate an avatar as a base64-encoded PNG data URL from a MemberId.
/// The avatar is generated using the identicon-rs crate based on the member's ID bytes
/// and cached in memory so list renders stay O(1).
pub fn get_avatar(member_id: &MemberId) -> String {
    if let Ok(cache) = AVATAR_CACHE.lock() {
        if let Some(cached) = cache.get(member_id) {
            return cached.clone();
        }
    }

    // Identicon input: the full BLAKE3 member id.
    let id_bytes = member_id.as_bytes();

    // Create a string representation for the identicon
    let id_string = bs58::encode(id_bytes).into_string();

    // Generate identicon
    let identicon = Identicon::new(&id_string);

    // Export as base64 PNG and create data URI
    let data_url = match identicon.export_png_data() {
        Ok(png_data) => {
            let base64_data = STANDARD.encode(&png_data);
            format!("data:image/png;base64,{}", base64_data)
        }
        Err(_) => {
            // Fallback to a simple colored placeholder
            String::from("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='40' height='40'%3E%3Crect fill='%23888' width='40' height='40'/%3E%3C/svg%3E")
        }
    };

    if let Ok(mut cache) = AVATAR_CACHE.lock() {
        if cache.len() >= MAX_AVATAR_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(*member_id, data_url.clone());
    }
    data_url
}
