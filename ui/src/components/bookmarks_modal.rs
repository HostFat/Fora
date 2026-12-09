//! Private device-local personal bookmarks for topics and individual replies,
//! with optional personal notes and instant search.

use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{LdBookmark, LdExternalLink, LdSearch, LdTrash2, LdX};
#[cfg(target_arch = "wasm32")]
use freenet_stdlib::prelude::serde_json;
use serde::{Deserialize, Serialize};

const BOOKMARKS_STORAGE_KEY: &str = "fora_bookmarks_v1";
const MAX_BOOKMARKS: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedBookmarkV1 {
    /// Stable key: `"{board_id}:{topic_id}"` for a topic or `"{board_id}:{topic_id}:{post_id}"` for a reply.
    pub id: String,
    pub board_id: String,
    pub board_name: String,
    pub topic_id: String,
    #[serde(default)]
    pub post_id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub saved_at_ms: i64,
}

pub static BOOKMARKS: GlobalSignal<Vec<SavedBookmarkV1>> = Global::new(load_bookmarks_from_storage);
pub static BOOKMARKS_MODAL_OPEN: GlobalSignal<bool> = Global::new(|| false);

pub fn open_bookmarks() {
    *BOOKMARKS_MODAL_OPEN.write() = true;
}

pub fn close_bookmarks() {
    *BOOKMARKS_MODAL_OPEN.write() = false;
}

pub fn bookmark_key(board_id: &str, topic_id: &str, post_id: Option<&str>) -> String {
    match post_id {
        Some(pid) => format!("{board_id}:{topic_id}:{pid}"),
        None => format!("{board_id}:{topic_id}"),
    }
}

pub fn is_bookmarked(id: &str) -> bool {
    BOOKMARKS.read().iter().any(|b| b.id == id)
}

pub fn toggle_bookmark(bm: SavedBookmarkV1) -> bool {
    let mut added = false;
    BOOKMARKS.with_mut(|list| {
        if let Some(pos) = list.iter().position(|existing| existing.id == bm.id) {
            list.remove(pos);
        } else {
            list.insert(0, bm);
            if list.len() > MAX_BOOKMARKS {
                list.truncate(MAX_BOOKMARKS);
            }
            added = true;
        }
        save_bookmarks_to_storage(list);
    });
    added
}

pub fn remove_bookmark(id: &str) {
    BOOKMARKS.with_mut(|list| {
        list.retain(|b| b.id != id);
        save_bookmarks_to_storage(list);
    });
}

pub fn update_bookmark_note(id: &str, note: String) {
    BOOKMARKS.with_mut(|list| {
        if let Some(item) = list.iter_mut().find(|b| b.id == id) {
            item.note = note.chars().take(300).collect();
            save_bookmarks_to_storage(list);
        }
    });
}

#[cfg(target_arch = "wasm32")]
fn load_bookmarks_from_storage() -> Vec<SavedBookmarkV1> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(BOOKMARKS_STORAGE_KEY).ok().flatten())
        .and_then(|raw| serde_json::from_str::<Vec<SavedBookmarkV1>>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn load_bookmarks_from_storage() -> Vec<SavedBookmarkV1> {
    Vec::new()
}

#[cfg(target_arch = "wasm32")]
fn save_bookmarks_to_storage(list: &[SavedBookmarkV1]) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        if let Ok(json) = serde_json::to_string(list) {
            let _ = storage.set_item(BOOKMARKS_STORAGE_KEY, &json);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn save_bookmarks_to_storage(_list: &[SavedBookmarkV1]) {}

#[component]
pub fn BookmarksModal() -> Element {
    let mut query = use_signal(String::new);

    if !*BOOKMARKS_MODAL_OPEN.read() {
        return rsx! {};
    }

    let q = query.read().trim().to_lowercase();
    let all = BOOKMARKS.read().clone();
    let filtered: Vec<SavedBookmarkV1> = all
        .iter()
        .filter(|b| {
            if q.is_empty() {
                return true;
            }
            b.title.to_lowercase().contains(&q)
                || b.excerpt.to_lowercase().contains(&q)
                || b.note.to_lowercase().contains(&q)
                || b.board_name.to_lowercase().contains(&q)
        })
        .cloned()
        .collect();

    rsx! {
        div {
            class: "fixed inset-0 z-[70] flex items-center justify-center bg-black/60 backdrop-blur-xs p-3 sm:p-4",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| close_bookmarks(),
            div {
                class: "w-full max-w-xl rounded-2xl border border-border bg-panel text-text shadow-2xl overflow-hidden flex flex-col max-h-[85vh]",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-center justify-between gap-2 px-5 py-4 border-b border-border bg-surface/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdBookmark, size: 18, class: "text-accent flex-shrink-0" }
                        h2 { class: "text-base font-semibold text-text truncate",
                            {tf("Bookmarks ({count})", &[("count", &all.len().to_string())])}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface-hover transition-colors",
                        aria_label: t("Close"),
                        title: t("Close"),
                        onclick: move |_| close_bookmarks(),
                        Ld { icon: LdX, size: 18 }
                    }
                }

                // Search bar
                div { class: "px-5 pt-3 pb-2 border-b border-border/60",
                    div { class: "relative",
                        span { class: "absolute left-3 top-1/2 -translate-y-1/2 text-text-muted pointer-events-none",
                            Ld { icon: LdSearch, size: 14 }
                        }
                        input {
                            r#type: "text",
                            class: "w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                            placeholder: t("Search saved bookmarks or notes…"),
                            value: "{query}",
                            oninput: move |evt| query.set(evt.value()),
                        }
                    }
                    p { class: "text-[11px] text-text-muted mt-1.5",
                        {t("Stored privately on this device only.")}
                    }
                }

                // List
                div { class: "p-4 space-y-2.5 overflow-y-auto flex-1",
                    if filtered.is_empty() {
                        div { class: "py-10 text-center text-xs text-text-muted space-y-1",
                            p { class: "font-medium text-text",
                                {if all.is_empty() { t("No bookmarks yet") } else { t("No matching bookmarks") }}
                            }
                            if all.is_empty() {
                                p { {t("Click the bookmark icon on any topic or reply to save it here with an optional personal note.")} }
                            }
                        }
                    } else {
                        for bm in filtered {
                            {
                                let id_del = bm.id.clone();
                                let id_note = bm.id.clone();
                                let href = format!("#/forum/{}/topic/{}", bm.board_id, bm.topic_id);
                                let is_reply = bm.post_id.is_some();
                                rsx! {
                                    div {
                                        key: "bm-{bm.id}",
                                        class: "rounded-xl border border-border bg-surface/50 p-3 space-y-2",
                                        div { class: "flex items-start justify-between gap-2",
                                            div { class: "min-w-0 flex-1",
                                                div { class: "flex items-center gap-1.5 flex-wrap text-[11px] text-text-muted",
                                                    span { class: "font-medium text-accent truncate", "{bm.board_name}" }
                                                    if is_reply {
                                                        span { "· " {t("Reply")} }
                                                    }
                                                }
                                                a {
                                                    href: "{href}",
                                                    class: "block text-sm font-semibold text-text hover:text-accent hover:underline line-clamp-2 break-words mt-0.5",
                                                    title: "{bm.title}",
                                                    onclick: move |_| close_bookmarks(),
                                                    "{bm.title}"
                                                }
                                                if !bm.excerpt.is_empty() {
                                                    p { class: "text-xs text-text-muted line-clamp-2 break-words mt-0.5",
                                                        "{bm.excerpt}"
                                                    }
                                                }
                                            }
                                            div { class: "flex items-center gap-1 flex-shrink-0",
                                                a {
                                                    href: "{href}",
                                                    class: "p-1.5 rounded-lg text-text-muted hover:text-accent hover:bg-surface transition-colors",
                                                    title: t("Open"),
                                                    aria_label: t("Open"),
                                                    onclick: move |_| close_bookmarks(),
                                                    Ld { icon: LdExternalLink, size: 14 }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "p-1.5 rounded-lg text-text-muted hover:text-icon-danger hover:bg-error-bg transition-colors",
                                                    title: t("Remove bookmark"),
                                                    aria_label: t("Remove bookmark"),
                                                    onclick: move |_| remove_bookmark(&id_del),
                                                    Ld { icon: LdTrash2, size: 14 }
                                                }
                                            }
                                        }
                                        input {
                                            r#type: "text",
                                            class: "w-full px-2.5 py-1 rounded-lg bg-panel border border-border/70 text-xs text-text placeholder:text-text-muted/70 focus:outline-none focus:border-accent",
                                            placeholder: t("Add a personal note…"),
                                            value: "{bm.note}",
                                            oninput: move |evt| update_bookmark_note(&id_note, evt.value()),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
