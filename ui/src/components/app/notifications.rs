//! Browser notification permission helpers and initial-sync tracking.

use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use ed25519_dalek::VerifyingKey;
use plaza_core::board_state::member::MemberId;
use std::collections::HashSet;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Notification, NotificationOptions, NotificationPermission};

/// Test function to verify browser notifications work at all.
/// Can be called from browser console via: river_test_notification()
#[wasm_bindgen]
pub fn river_test_notification() {
    web_sys::console::log_1(&wasm_bindgen::JsValue::from_str(
        "[Plaza] Testing notification system...",
    ));

    let permission = get_permission();
    web_sys::console::log_1(&wasm_bindgen::JsValue::from_str(&format!(
        "[Plaza] Current permission: {:?}",
        permission
    )));

    if permission == NotificationPermission::Granted {
        let options = NotificationOptions::new();
        options.set_body("If you see this, notifications are working!");

        match Notification::new_with_options("FreeTalk Plaza Test Notification", &options) {
            Ok(_notification) => {
                web_sys::console::log_1(&wasm_bindgen::JsValue::from_str(
                    "[Plaza] Test notification created successfully! You should see it now.",
                ));
            }
            Err(e) => {
                web_sys::console::error_1(&wasm_bindgen::JsValue::from_str(&format!(
                    "[Plaza] Failed to create test notification: {:?}",
                    e
                )));
            }
        }
    } else if permission == NotificationPermission::Default {
        web_sys::console::log_1(&wasm_bindgen::JsValue::from_str(
            "[Plaza] Permission not yet granted. Requesting permission...",
        ));
        wasm_bindgen_futures::spawn_local(async {
            let granted = request_permission().await;
            if granted {
                web_sys::console::log_1(&wasm_bindgen::JsValue::from_str(
                    "[Plaza] Permission granted! Run riverTestNotification() again to test.",
                ));
            } else {
                web_sys::console::log_1(&wasm_bindgen::JsValue::from_str(
                    "[Plaza] Permission denied or dismissed.",
                ));
            }
        });
    } else {
        web_sys::console::log_1(&wasm_bindgen::JsValue::from_str(
            "[Plaza] Notifications are denied. Please enable them in browser settings.",
        ));
    }
}

/// Tracks which boards have completed initial sync (don't notify for initial message load)
pub static INITIAL_SYNC_COMPLETE: GlobalSignal<HashSet<VerifyingKey>> = Global::new(HashSet::new);

fn has_notification_api() -> bool {
    web_sys::window()
        .and_then(|win| js_sys::Reflect::get(&win, &JsValue::from_str("Notification")).ok())
        .map(|val| !val.is_undefined() && !val.is_null())
        .unwrap_or(false)
}

/// Get current notification permission status
pub fn get_permission() -> NotificationPermission {
    if !has_notification_api() {
        return NotificationPermission::Denied;
    }
    Notification::permission()
}

/// Request notification permission from the user
/// Returns true if permission was granted
pub async fn request_permission() -> bool {
    if !has_notification_api() {
        return false;
    }
    match Notification::request_permission() {
        Ok(promise) => match JsFuture::from(promise).await {
            Ok(result) => {
                let permission_str = result.as_string().unwrap_or_default();
                info!("Notification permission result: {}", permission_str);
                permission_str == "granted"
            }
            Err(e) => {
                warn!("Failed to request notification permission: {:?}", e);
                false
            }
        },
        Err(e) => {
            warn!("Failed to request notification permission: {:?}", e);
            false
        }
    }
}

/// Mark a board as having completed initial sync
/// Should be called after first successful state load
pub fn mark_initial_sync_complete(board_key: &VerifyingKey) {
    INITIAL_SYNC_COMPLETE.write().insert(*board_key);
    info!(
        "Marked initial sync complete for board: {:?}",
        MemberId::from(*board_key)
    );
}
