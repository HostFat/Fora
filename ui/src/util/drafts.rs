//! Device-local automatic draft persistence for topics and replies.
//!
//! Drafts live strictly in browser `localStorage` (`fora_drafts_v1`) and never
//! touch the Freenet network, so unfinished posts remain private to the user's
//! device while surviving navigation or accidental tab reloads.

#[cfg(target_arch = "wasm32")]
use freenet_stdlib::prelude::serde_json;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const STORAGE_KEY: &str = "fora_drafts_v1";
const MAX_DRAFTS: usize = 40;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicDraft {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub section_id: Option<String>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyDraft {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct DraftStore {
    #[serde(default)]
    topics: HashMap<String, TopicDraft>,
    #[serde(default)]
    replies: HashMap<String, ReplyDraft>,
}

impl DraftStore {
    fn prune(&mut self) {
        while self.topics.len() + self.replies.len() > MAX_DRAFTS {
            let oldest_topic = self
                .topics
                .iter()
                .min_by_key(|(_, d)| d.updated_at_ms)
                .map(|(k, d)| (k.clone(), d.updated_at_ms));
            let oldest_reply = self
                .replies
                .iter()
                .min_by_key(|(_, d)| d.updated_at_ms)
                .map(|(k, d)| (k.clone(), d.updated_at_ms));
            match (oldest_topic, oldest_reply) {
                (Some((tk, tt)), Some((rk, rt))) => {
                    if tt <= rt {
                        self.topics.remove(&tk);
                    } else {
                        self.replies.remove(&rk);
                    }
                }
                (Some((tk, _)), None) => {
                    self.topics.remove(&tk);
                }
                (None, Some((rk, _))) => {
                    self.replies.remove(&rk);
                }
                (None, None) => break,
            }
        }
    }
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

#[cfg(target_arch = "wasm32")]
fn read_store() -> DraftStore {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(STORAGE_KEY).ok().flatten())
        .and_then(|raw| serde_json::from_str::<DraftStore>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn read_store() -> DraftStore {
    DraftStore::default()
}

#[cfg(target_arch = "wasm32")]
fn write_store(store: &DraftStore) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        if let Ok(json) = serde_json::to_string(store) {
            let _ = storage.set_item(STORAGE_KEY, &json);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_store(_store: &DraftStore) {}

pub fn load_topic_draft(board_id: &str) -> Option<TopicDraft> {
    let store = read_store();
    store
        .topics
        .get(board_id)
        .filter(|d| !d.title.trim().is_empty() || !d.body.trim().is_empty())
        .cloned()
}

pub fn save_topic_draft(board_id: &str, title: &str, body: &str, section_id: Option<String>) {
    let mut store = read_store();
    if title.trim().is_empty() && body.trim().is_empty() {
        store.topics.remove(board_id);
    } else {
        store.topics.insert(
            board_id.to_string(),
            TopicDraft {
                title: title.to_string(),
                body: body.to_string(),
                section_id,
                updated_at_ms: now_ms(),
            },
        );
        store.prune();
    }
    write_store(&store);
}

pub fn clear_topic_draft(board_id: &str) {
    let mut store = read_store();
    if store.topics.remove(board_id).is_some() {
        write_store(&store);
    }
}

fn reply_key(board_id: &str, topic_id: &str) -> String {
    format!("{board_id}:{topic_id}")
}

pub fn load_reply_draft(board_id: &str, topic_id: &str) -> String {
    let store = read_store();
    store
        .replies
        .get(&reply_key(board_id, topic_id))
        .map(|d| d.text.clone())
        .unwrap_or_default()
}

pub fn save_reply_draft(board_id: &str, topic_id: &str, text: &str) {
    let mut store = read_store();
    let key = reply_key(board_id, topic_id);
    if text.trim().is_empty() {
        store.replies.remove(&key);
    } else {
        store.replies.insert(
            key,
            ReplyDraft {
                text: text.to_string(),
                updated_at_ms: now_ms(),
            },
        );
        store.prune();
    }
    write_store(&store);
}

pub fn clear_reply_draft(board_id: &str, topic_id: &str) {
    let mut store = read_store();
    if store.replies.remove(&reply_key(board_id, topic_id)).is_some() {
        write_store(&store);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draft_store_prunes_oldest_entries_beyond_cap() {
        let mut store = DraftStore::default();
        for i in 0..(MAX_DRAFTS + 10) {
            store.replies.insert(
                format!("b:t{i}"),
                ReplyDraft {
                    text: format!("draft {i}"),
                    updated_at_ms: i as i64,
                },
            );
        }
        store.prune();
        assert_eq!(store.replies.len(), MAX_DRAFTS);
        assert!(!store.replies.contains_key("b:t0"));
        assert!(store.replies.contains_key(&format!("b:t{}", MAX_DRAFTS + 9)));
    }
}
