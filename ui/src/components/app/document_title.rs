//! Document title management for FreeTalk chat application.
//!
//! Handles:
//! - Setting document.title to board name when a board is selected
//! - Setting document.title to "FreeTalk" when no board is selected
//! - Showing unread message count in title when tab is hidden
//! - Tracking document visibility state
//! - Marking messages as read when tab becomes visible

use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::{BOARDS, CURRENT_BOARD, CURRENT_HASH};
use crate::util::ecies::unseal_bytes_with_secrets;
use dioxus::logger::tracing::{debug, info, warn};
use dioxus::prelude::*;
use plaza_core::board_state::member::MemberId;
use std::cell::RefCell;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use web_sys::VisibilityState;

const APP_NAME: &str = "FreeTalk Plaza";

/// Global signal tracking whether the document is currently visible
pub static DOCUMENT_VISIBLE: GlobalSignal<bool> = Global::new(|| true);

/// Tracks whether the document title manager has been initialized
static TITLE_MANAGER_INITIALIZED: GlobalSignal<bool> = Global::new(|| false);

/// Global signal tracking total unread messages across all boards
pub static TOTAL_UNREAD_COUNT: GlobalSignal<usize> = Global::new(|| 0);

thread_local! {
    /// Cache the last title to avoid redundant postMessage calls
    static LAST_TITLE: RefCell<String> = RefCell::new(String::new());
}

/// Get the current document visibility state
fn get_visibility_state() -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .map(|d| d.visibility_state() == VisibilityState::Visible)
        .unwrap_or(true)
}

/// Set the document title, notifying the parent shell via postMessage.
/// Skips the postMessage if the title hasn't changed since the last call.
fn set_document_title(title: &str) {
    if let Some(window) = web_sys::window() {
        if let Some(document) = window.document() {
            document.set_title(title);
        }
        // Only postMessage to parent if the title actually changed
        let changed = LAST_TITLE.with(|last| {
            let mut last = last.borrow_mut();
            if *last == title {
                return false;
            }
            last.clear();
            last.push_str(title);
            true
        });
        if changed {
            // Build the message object via js_sys instead of eval()
            let msg = js_sys::Object::new();
            let _ = js_sys::Reflect::set(
                &msg,
                &JsValue::from_str("__freenet_shell__"),
                &JsValue::TRUE,
            );
            let _ = js_sys::Reflect::set(
                &msg,
                &JsValue::from_str("type"),
                &JsValue::from_str("title"),
            );
            let _ =
                js_sys::Reflect::set(&msg, &JsValue::from_str("title"), &JsValue::from_str(title));
            // Post to parent window (FreeTalk runs inside an iframe)
            let target = window.parent().ok().flatten().unwrap_or(window);
            let target_origin = crate::util::parent_shell_origin();
            let _ = target.post_message(&msg, &target_origin);
        }
    }
}

/// Get the current board name for the browser title.
/// Private board names are never forwarded to the parent shell/browser chrome
/// so they cannot leak across origins or into window titles.
fn get_current_board_name() -> Option<String> {
    let current_board = CURRENT_BOARD.read();
    let owner_key = current_board.owner_key?;

    let boards = BOARDS.read();
    let board_data = boards.map.get(&owner_key)?;

    if board_data.board_state.configuration.configuration.privacy_mode
        == plaza_core::board_state::privacy::PrivacyMode::Private
    {
        return None;
    }

    let sealed_name = &board_data
        .board_state
        .configuration
        .configuration
        .display
        .name;
    match unseal_bytes_with_secrets(sealed_name, &board_data.secrets) {
        Ok(bytes) => Some(String::from_utf8_lossy(&bytes).to_string()),
        Err(_) => Some(sealed_name.to_string_lossy()),
    }
}

/// Count unread topics in a board (0 when muted).
pub fn count_unread_messages_in_board(board_owner: &ed25519_dalek::VerifyingKey) -> usize {
    let boards = BOARDS.read();
    let Some(board_data) = boards.map.get(board_owner) else {
        return 0;
    };
    if board_data.notification_mode == crate::board_data::NotificationMode::Muted {
        return 0;
    }
    let board = board_data.clone().with_merged_topics();
    crate::util::notifications::count_unread_topics(&board)
}

/// Count total unread topics across all boards
pub fn count_total_unread_messages() -> usize {
    let boards = BOARDS.read();
    boards.map.keys().map(count_unread_messages_in_board).sum()
}

/// Update the document title based on current state
pub fn update_document_title() {
    let is_visible = *DOCUMENT_VISIBLE.read();
    let board_name = get_current_board_name();
    let unread_count = count_total_unread_messages();

    // Update the global unread count signal
    *TOTAL_UNREAD_COUNT.write() = unread_count;

    let title = match (board_name, is_visible, unread_count) {
        // Board selected, tab visible (or no unread).
        (Some(name), true, _) => format!("{name} · {APP_NAME}"),
        (Some(name), false, 0) => format!("{name} · {APP_NAME}"),

        // Board selected, tab hidden with unread topics - show count.
        (Some(name), false, count) => format!("({count}) {name} · {APP_NAME}"),

        // No board selected, tab visible (or no unread) - show app name
        (None, true, _) => APP_NAME.to_string(),
        (None, false, 0) => APP_NAME.to_string(),

        // No board selected, tab hidden with unread topics - show count
        (None, false, count) => format!("({}) {}", count, APP_NAME),
    };

    set_document_title(&title);
}

/// Update document title when the tab becomes visible.
/// Per-topic read state is marked when opening each topic or via "Mark all read".
pub fn mark_current_board_as_read() {
    update_document_title();
}

/// Handle visibility change event
fn on_visibility_change() {
    let is_visible = get_visibility_state();
    debug!("Visibility changed: {}", is_visible);

    *DOCUMENT_VISIBLE.write() = is_visible;

    if is_visible {
        // Tab became visible - mark current board as read
        mark_current_board_as_read();
    }

    update_document_title();
}

/// Plaza's logo, embedded so the shell receives a self-contained `data:` URI.
/// The shell rejects `http:` favicons, which is what a page URL becomes on a
/// local node, and accepts `data:` on any scheme.
const PLAZA_LOGO_SVG: &str = include_str!("../../../assets/plaza_logo.svg");

/// Give the in-iframe tab and the parent shell the plaza logo.
fn set_favicon() {
    let encoded = String::from(js_sys::encode_uri_component(PLAZA_LOGO_SVG));
    let href = format!("data:image/svg+xml,{encoded}");
    let Some(window) = web_sys::window() else {
        return;
    };
    let Some(document) = window.document() else {
        return;
    };
    if let Some(head) = document.head() {
        let link = document
            .query_selector("link[rel~='icon']")
            .ok()
            .flatten()
            .or_else(|| {
                let link = document.create_element("link").ok()?;
                let _ = link.set_attribute("rel", "icon");
                let _ = head.append_child(&link);
                Some(link)
            });
        if let Some(link) = link {
            let _ = link.set_attribute("type", "image/svg+xml");
            let _ = link.set_attribute("href", &href);
        }
    }

    let msg = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &msg,
        &JsValue::from_str("__freenet_shell__"),
        &JsValue::TRUE,
    );
    let _ = js_sys::Reflect::set(
        &msg,
        &JsValue::from_str("type"),
        &JsValue::from_str("favicon"),
    );
    let _ = js_sys::Reflect::set(&msg, &JsValue::from_str("href"), &JsValue::from_str(&href));
    let target = window.parent().ok().flatten().unwrap_or(window);
    let target_origin = crate::util::parent_shell_origin();
    let _ = target.post_message(&msg, &target_origin);
}

/// Initialize the document title management system.
/// Should be called once when the app starts.
pub fn init_document_title_manager() {
    // Only initialize once
    if *TITLE_MANAGER_INITIALIZED.read() {
        return;
    }
    *TITLE_MANAGER_INITIALIZED.write() = true;

    // Set initial visibility state
    *DOCUMENT_VISIBLE.write() = get_visibility_state();

    // Set initial title and tab icon
    set_favicon();
    update_document_title();

    // Add visibility change listener
    if let Some(document) = web_sys::window().and_then(|w| w.document()) {
        let callback = Closure::wrap(Box::new(move || {
            on_visibility_change();
        }) as Box<dyn Fn()>);

        document
            .add_event_listener_with_callback("visibilitychange", callback.as_ref().unchecked_ref())
            .expect("Failed to add visibilitychange listener");

        // Leak the closure to keep it alive for the lifetime of the app
        callback.forget();

        info!("Document title manager initialized");
    }

    // Track the active hash so the top-bar tabs can highlight themselves.
    if let Some(window) = web_sys::window() {
        if let Ok(hash) = window.location().hash() {
            *CURRENT_HASH.write() = hash;
        }
        let callback = Closure::wrap(Box::new(move || {
            if let Some(window) = web_sys::window() {
                if let Ok(hash) = window.location().hash() {
                    *CURRENT_HASH.write() = hash;
                }
            }
        }) as Box<dyn Fn()>);
        let _ = window
            .add_event_listener_with_callback("hashchange", callback.as_ref().unchecked_ref());
        callback.forget();
    }
}

/// Hook to use in components that need to track document title updates.
/// Call this in the App component to ensure title updates when board changes.
#[component]
pub fn DocumentTitleUpdater() -> Element {
    // Track current board changes
    let current_board = CURRENT_BOARD.read();
    let _current_board_key = current_board.owner_key;

    // Track board data changes (for message count updates)
    let boards = BOARDS.read();
    let _boards_version = boards.map.len(); // Simple trigger for reactivity

    // Update title on changes
    use_effect(move || {
        update_document_title();

        // If visible and a board is selected, mark as read
        if *DOCUMENT_VISIBLE.read() && CURRENT_BOARD.read().owner_key.is_some() {
            mark_current_board_as_read();
        }
    });

    // Initialize on first render
    use_effect(|| {
        init_document_title_manager();
    });

    rsx! {}
}
