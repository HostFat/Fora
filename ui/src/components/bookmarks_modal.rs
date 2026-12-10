//! Private device-local personal bookmarks for topics and individual replies,
//! with optional personal notes and instant search.

use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use crate::util::format_utc_as_local_time;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdBell, LdBookmark, LdExternalLink, LdSearch, LdTrash2, LdX,
};
use fora_core::sort::CompactSort;
#[cfg(target_arch = "wasm32")]
use freenet_stdlib::prelude::serde_json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

static BOOKMARKS_FOLLOWS_LOADED: AtomicBool = AtomicBool::new(false);

pub fn is_bookmarks_follows_loaded() -> bool {
    BOOKMARKS_FOLLOWS_LOADED.load(Ordering::SeqCst)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedBookmarksFollowsV1 {
    #[serde(default)]
    bookmarks: Vec<SavedBookmarkV1>,
    #[serde(default)]
    removed_bookmarks: BTreeMap<String, i64>,
    #[serde(default)]
    following: Vec<SavedFollowV1>,
    #[serde(default)]
    removed_following: BTreeMap<String, i64>,
}

#[cfg(target_arch = "wasm32")]
fn persist_bookmarks_follows_to_delegate() {
    #[cfg(not(feature = "no-sync"))]
    {
        let payload = PersistedBookmarksFollowsV1 {
            bookmarks: BOOKMARKS.peek().clone(),
            removed_bookmarks: REMOVED_BOOKMARKS.peek().clone(),
            following: FOLLOWING.peek().clone(),
            removed_following: REMOVED_FOLLOWING.peek().clone(),
        };
        if let Ok(bytes) = freenet_stdlib::prelude::serde_json::to_vec(&payload) {
            crate::util::safe_spawn_local(async move {
                crate::components::app::chat_delegate::store_auxiliary_key(
                    crate::components::app::chat_delegate::BOOKMARKS_FOLLOWS_STORAGE_KEY,
                    bytes,
                )
                .await;
            });
        }
    }
}

/// Apply bookmarks & follows persisted in `chat_delegate` at startup (survives
/// Freenet's opaque-origin sandboxed iframe where `localStorage` is blocked).
pub fn apply_persisted_bookmarks_follows(raw: Option<Vec<u8>>) {
    BOOKMARKS_FOLLOWS_LOADED.store(true, Ordering::SeqCst);
    let Some(bytes) = raw else {
        return;
    };
    let Ok(loaded) =
        freenet_stdlib::prelude::serde_json::from_slice::<PersistedBookmarksFollowsV1>(&bytes)
    else {
        return;
    };
    let _ = merge_from_vault(&loaded.bookmarks, &loaded.removed_bookmarks);
    let _ = merge_follows_from_vault(&loaded.following, &loaded.removed_following);
}

#[cfg(target_arch = "wasm32")]
const BOOKMARKS_STORAGE_KEY: &str = "fora_bookmarks_v1";
#[cfg(target_arch = "wasm32")]
const REMOVED_BOOKMARKS_STORAGE_KEY: &str = "fora_bookmarks_removed_v1";
#[cfg(target_arch = "wasm32")]
const FOLLOWING_STORAGE_KEY: &str = "fora_following_v1";
#[cfg(target_arch = "wasm32")]
const REMOVED_FOLLOWING_STORAGE_KEY: &str = "fora_following_removed_v1";
const MAX_BOOKMARKS: usize = 200;
const MAX_FOLLOWING: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FollowKindV1 {
    Author,
    Tag,
    Topic,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFollowV1 {
    /// Stable key: `"author:{board_id}:{member_id}"`, `"tag:{tag_lower}"`, or `"topic:{board_id}:{topic_id}"`.
    pub id: String,
    pub kind: FollowKindV1,
    pub target: String,
    #[serde(default)]
    pub board_id: Option<String>,
    #[serde(default)]
    pub board_name: String,
    pub label: String,
    #[serde(default)]
    pub saved_at_ms: i64,
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl SavedFollowV1 {
    pub fn effective_updated_ms(&self) -> i64 {
        self.updated_at_ms.max(self.saved_at_ms)
    }
}

pub static FOLLOWING: GlobalSignal<Vec<SavedFollowV1>> = Global::new(load_following_from_storage);
pub static REMOVED_FOLLOWING: GlobalSignal<BTreeMap<String, i64>> =
    Global::new(load_removed_following_from_storage);

pub fn follow_author_key(board_id: &str, member_id: &str) -> String {
    format!("author:{board_id}:{member_id}")
}

pub fn follow_tag_key(tag: &str) -> String {
    let norm = tag.trim().trim_start_matches('#').to_lowercase();
    format!("tag:{norm}")
}

pub fn follow_topic_key(board_id: &str, topic_id: &str) -> String {
    format!("topic:{board_id}:{topic_id}")
}

pub fn is_followed(id: &str) -> bool {
    FOLLOWING.read().iter().any(|f| f.id == id)
}

pub fn toggle_follow(mut item: SavedFollowV1) -> bool {
    let ts = now_ms();
    let mut added = false;
    let id_clone = item.id.clone();
    FOLLOWING.with_mut(|list| {
        if let Some(pos) = list.iter().position(|existing| existing.id == item.id) {
            list.remove(pos);
        } else {
            if item.saved_at_ms == 0 {
                item.saved_at_ms = ts;
            }
            item.updated_at_ms = ts.max(item.saved_at_ms);
            list.insert(0, item);
            if list.len() > MAX_FOLLOWING {
                list.truncate(MAX_FOLLOWING);
            }
            added = true;
        }
        save_following_to_storage(list);
    });
    REMOVED_FOLLOWING.with_mut(|rem| {
        if added {
            rem.remove(&id_clone);
        } else {
            rem.insert(id_clone, ts);
            if rem.len() > MAX_FOLLOWING * 2 {
                let mut pairs: Vec<(String, i64)> =
                    rem.iter().map(|(k, &v)| (k.clone(), v)).collect();
                pairs.sort_by(|a, b| b.1.cmp(&a.1));
                pairs.truncate(MAX_FOLLOWING);
                *rem = pairs.into_iter().collect();
            }
        }
        save_removed_following_to_storage(rem);
    });
    crate::components::app::vault_contract::schedule_vault_publish();
    added
}

pub fn remove_follow(id: &str) {
    let ts = now_ms();
    FOLLOWING.with_mut(|list| {
        list.retain(|f| f.id != id);
        save_following_to_storage(list);
    });
    REMOVED_FOLLOWING.with_mut(|rem| {
        rem.insert(id.to_string(), ts);
        save_removed_following_to_storage(rem);
    });
    crate::components::app::vault_contract::schedule_vault_publish();
}

pub fn snapshot_follows_for_vault() -> (Vec<SavedFollowV1>, BTreeMap<String, i64>) {
    let mut items = FOLLOWING.peek().clone();
    items.truncate(MAX_FOLLOWING);
    let rem = REMOVED_FOLLOWING.peek().clone();
    (items, rem)
}

pub fn merge_follow_sets(
    local: &[SavedFollowV1],
    local_removed: &BTreeMap<String, i64>,
    incoming: &[SavedFollowV1],
    incoming_removed: &BTreeMap<String, i64>,
) -> (Vec<SavedFollowV1>, BTreeMap<String, i64>) {
    let mut merged_removed = local_removed.clone();
    for (id, &ts) in incoming_removed {
        let entry = merged_removed.entry(id.clone()).or_insert(ts);
        if ts > *entry {
            *entry = ts;
        }
    }
    let mut by_id: BTreeMap<String, SavedFollowV1> = BTreeMap::new();
    for f in local.iter().chain(incoming.iter()) {
        let ts = f.effective_updated_ms();
        if merged_removed.get(&f.id).is_some_and(|&rem_ts| rem_ts >= ts) {
            continue;
        }
        match by_id.get(&f.id) {
            Some(cur) if cur.effective_updated_ms() > ts => {}
            _ => {
                by_id.insert(f.id.clone(), f.clone());
            }
        }
    }
    let mut merged: Vec<SavedFollowV1> = by_id.into_values().collect();
    merged.sort_by(|a, b| {
        b.effective_updated_ms()
            .cmp(&a.effective_updated_ms())
            .then_with(|| a.id.cmp(&b.id))
    });
    merged.truncate(MAX_FOLLOWING);
    for f in &merged {
        if merged_removed
            .get(&f.id)
            .is_some_and(|&rem_ts| f.effective_updated_ms() > rem_ts)
        {
            merged_removed.remove(&f.id);
        }
    }
    (merged, merged_removed)
}

pub fn merge_follows_from_vault(
    incoming: &[SavedFollowV1],
    incoming_removed: &BTreeMap<String, i64>,
) -> bool {
    if incoming.is_empty() && incoming_removed.is_empty() {
        return false;
    }
    let cur = FOLLOWING.peek().clone();
    let cur_rem = REMOVED_FOLLOWING.peek().clone();
    let (next, next_rem) = merge_follow_sets(&cur, &cur_rem, incoming, incoming_removed);
    let changed = next != cur || next_rem != cur_rem;
    if changed {
        save_following_to_storage(&next);
        save_removed_following_to_storage(&next_rem);
        *FOLLOWING.write() = next;
        *REMOVED_FOLLOWING.write() = next_rem;
    }
    changed
}

#[cfg(target_arch = "wasm32")]
fn load_following_from_storage() -> Vec<SavedFollowV1> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(FOLLOWING_STORAGE_KEY).ok().flatten())
        .and_then(|raw| serde_json::from_str::<Vec<SavedFollowV1>>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn load_following_from_storage() -> Vec<SavedFollowV1> {
    Vec::new()
}

#[cfg(target_arch = "wasm32")]
fn save_following_to_storage(list: &[SavedFollowV1]) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        if let Ok(json) = serde_json::to_string(list) {
            let _ = storage.set_item(FOLLOWING_STORAGE_KEY, &json);
        }
    }
    persist_bookmarks_follows_to_delegate();
}

#[cfg(not(target_arch = "wasm32"))]
fn save_following_to_storage(_list: &[SavedFollowV1]) {}

#[cfg(target_arch = "wasm32")]
fn load_removed_following_from_storage() -> BTreeMap<String, i64> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(REMOVED_FOLLOWING_STORAGE_KEY).ok().flatten())
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, i64>>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn load_removed_following_from_storage() -> BTreeMap<String, i64> {
    BTreeMap::new()
}

#[cfg(target_arch = "wasm32")]
fn save_removed_following_to_storage(rem: &BTreeMap<String, i64>) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        if let Ok(json) = serde_json::to_string(rem) {
            let _ = storage.set_item(REMOVED_FOLLOWING_STORAGE_KEY, &json);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn save_removed_following_to_storage(_rem: &BTreeMap<String, i64>) {}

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
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl SavedBookmarkV1 {
    pub fn effective_updated_ms(&self) -> i64 {
        self.updated_at_ms.max(self.saved_at_ms)
    }
}

pub static BOOKMARKS: GlobalSignal<Vec<SavedBookmarkV1>> = Global::new(load_bookmarks_from_storage);
pub static REMOVED_BOOKMARKS: GlobalSignal<BTreeMap<String, i64>> =
    Global::new(load_removed_from_storage);
pub static BOOKMARKS_MODAL_OPEN: GlobalSignal<bool> = Global::new(|| false);

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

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

pub fn toggle_bookmark(mut bm: SavedBookmarkV1) -> bool {
    let ts = now_ms();
    let mut added = false;
    let id_clone = bm.id.clone();
    BOOKMARKS.with_mut(|list| {
        if let Some(pos) = list.iter().position(|existing| existing.id == bm.id) {
            list.remove(pos);
        } else {
            if bm.saved_at_ms == 0 {
                bm.saved_at_ms = ts;
            }
            bm.updated_at_ms = ts.max(bm.saved_at_ms);
            list.insert(0, bm);
            if list.len() > MAX_BOOKMARKS {
                list.truncate(MAX_BOOKMARKS);
            }
            added = true;
        }
        save_bookmarks_to_storage(list);
    });
    REMOVED_BOOKMARKS.with_mut(|rem| {
        if added {
            rem.remove(&id_clone);
        } else {
            rem.insert(id_clone, ts);
            if rem.len() > MAX_BOOKMARKS * 2 {
                // Keep newest removal tombstones only.
                let mut pairs: Vec<(String, i64)> = rem.iter().map(|(k, &v)| (k.clone(), v)).collect();
                pairs.sort_by(|a, b| b.1.cmp(&a.1));
                pairs.truncate(MAX_BOOKMARKS);
                *rem = pairs.into_iter().collect();
            }
        }
        save_removed_to_storage(rem);
    });
    crate::components::app::vault_contract::schedule_vault_publish();
    added
}

pub fn remove_bookmark(id: &str) {
    let ts = now_ms();
    BOOKMARKS.with_mut(|list| {
        list.retain(|b| b.id != id);
        save_bookmarks_to_storage(list);
    });
    REMOVED_BOOKMARKS.with_mut(|rem| {
        rem.insert(id.to_string(), ts);
        save_removed_to_storage(rem);
    });
    crate::components::app::vault_contract::schedule_vault_publish();
}

pub fn update_bookmark_note(id: &str, note: String) {
    let ts = now_ms();
    let mut changed = false;
    BOOKMARKS.with_mut(|list| {
        if let Some(item) = list.iter_mut().find(|b| b.id == id) {
            let trimmed: String = note.chars().take(300).collect();
            if item.note != trimmed {
                item.note = trimmed;
                item.updated_at_ms = ts;
                save_bookmarks_to_storage(list);
                changed = true;
            }
        }
    });
    if changed {
        crate::components::app::vault_contract::schedule_vault_publish();
    }
}

/// Snapshot bookmarks and deletion tombstones for inclusion in the Personal Encrypted Vault.
pub fn snapshot_for_vault() -> (Vec<SavedBookmarkV1>, BTreeMap<String, i64>) {
    let mut bms = BOOKMARKS.peek().clone();
    bms.truncate(MAX_BOOKMARKS);
    let rem = REMOVED_BOOKMARKS.peek().clone();
    (bms, rem)
}

/// Pure deterministic CRDT merge of local and Vault bookmarks + removal tombstones.
pub fn merge_bookmark_sets(
    local: &[SavedBookmarkV1],
    local_removed: &BTreeMap<String, i64>,
    incoming: &[SavedBookmarkV1],
    incoming_removed: &BTreeMap<String, i64>,
) -> (Vec<SavedBookmarkV1>, BTreeMap<String, i64>) {
    let mut merged_removed = local_removed.clone();
    for (id, &ts) in incoming_removed {
        let entry = merged_removed.entry(id.clone()).or_insert(ts);
        if ts > *entry {
            *entry = ts;
        }
    }
    let mut by_id: BTreeMap<String, SavedBookmarkV1> = BTreeMap::new();
    for bm in local.iter().chain(incoming.iter()) {
        let bm_ts = bm.effective_updated_ms();
        if merged_removed.get(&bm.id).is_some_and(|&rem_ts| rem_ts >= bm_ts) {
            continue;
        }
        match by_id.get(&bm.id) {
            Some(cur) if cur.effective_updated_ms() > bm_ts => {}
            _ => {
                by_id.insert(bm.id.clone(), bm.clone());
            }
        }
    }
    let mut merged: Vec<SavedBookmarkV1> = by_id.into_values().collect();
    merged.sort_by(|a, b| {
        b.effective_updated_ms()
            .cmp(&a.effective_updated_ms())
            .then_with(|| a.id.cmp(&b.id))
    });
    merged.truncate(MAX_BOOKMARKS);
    // Drop stale removal tombstones for bookmarks that were re-added later.
    for bm in &merged {
        if merged_removed
            .get(&bm.id)
            .is_some_and(|&rem_ts| bm.effective_updated_ms() > rem_ts)
        {
            merged_removed.remove(&bm.id);
        }
    }
    (merged, merged_removed)
}

/// Merge bookmarks arriving from the Personal Encrypted Vault into local state.
pub fn merge_from_vault(
    incoming: &[SavedBookmarkV1],
    incoming_removed: &BTreeMap<String, i64>,
) -> bool {
    if incoming.is_empty() && incoming_removed.is_empty() {
        return false;
    }
    let cur_bms = BOOKMARKS.peek().clone();
    let cur_rem = REMOVED_BOOKMARKS.peek().clone();
    let (next_bms, next_rem) =
        merge_bookmark_sets(&cur_bms, &cur_rem, incoming, incoming_removed);
    let changed = next_bms != cur_bms || next_rem != cur_rem;
    if changed {
        save_bookmarks_to_storage(&next_bms);
        save_removed_to_storage(&next_rem);
        *BOOKMARKS.write() = next_bms;
        *REMOVED_BOOKMARKS.write() = next_rem;
    }
    changed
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
    persist_bookmarks_follows_to_delegate();
}

#[cfg(not(target_arch = "wasm32"))]
fn save_bookmarks_to_storage(_list: &[SavedBookmarkV1]) {}

#[cfg(target_arch = "wasm32")]
fn load_removed_from_storage() -> BTreeMap<String, i64> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(REMOVED_BOOKMARKS_STORAGE_KEY).ok().flatten())
        .and_then(|raw| serde_json::from_str::<BTreeMap<String, i64>>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn load_removed_from_storage() -> BTreeMap<String, i64> {
    BTreeMap::new()
}

#[cfg(target_arch = "wasm32")]
fn save_removed_to_storage(rem: &BTreeMap<String, i64>) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        if let Ok(json) = serde_json::to_string(rem) {
            let _ = storage.set_item(REMOVED_BOOKMARKS_STORAGE_KEY, &json);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn save_removed_to_storage(_rem: &BTreeMap<String, i64>) {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SavedTab {
    Bookmarks,
    Following,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FollowFilter {
    All,
    Authors,
    Tags,
    Topics,
}

struct FollowingFeedItem {
    board_id: String,
    board_name: String,
    topic_id: String,
    title: String,
    preview: String,
    author_name: String,
    last_at: i64,
    reasons: Vec<String>,
}

#[component]
pub fn BookmarksModal() -> Element {
    let mut active_tab = use_signal(|| SavedTab::Bookmarks);
    let mut query = use_signal(String::new);
    let mut follow_filter = use_signal(|| FollowFilter::All);

    if !*BOOKMARKS_MODAL_OPEN.read() {
        return rsx! {};
    }

    let q = query.read().trim().to_lowercase();
    let all = BOOKMARKS.read().clone();
    let all_follows = FOLLOWING.read().clone();
    let current_tab = *active_tab.read();
    let cur_follow_filter = *follow_filter.read();
    let vault_synced = crate::util::hd_wallet::HD_STORE
        .read()
        .as_ref()
        .is_some_and(|s| s.vault_sync_enabled);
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

    // Build zero-network-overhead chronological Following feed from local boards,
    // search archive, and cached topic metadata.
    let following_feed: Vec<FollowingFeedItem> = if current_tab != SavedTab::Following
        || all_follows.is_empty()
    {
        Vec::new()
    } else {
        let mut followed_authors: HashSet<(String, String)> = HashSet::new();
        let mut followed_tags: HashSet<String> = HashSet::new();
        let mut followed_topics: HashSet<(String, String)> = HashSet::new();
        for f in &all_follows {
            match f.kind {
                FollowKindV1::Author
                    if matches!(cur_follow_filter, FollowFilter::All | FollowFilter::Authors) =>
                {
                    if let Some(ref bid) = f.board_id {
                        followed_authors.insert((bid.clone(), f.target.clone()));
                    }
                }
                FollowKindV1::Tag
                    if matches!(cur_follow_filter, FollowFilter::All | FollowFilter::Tags) =>
                {
                    followed_tags.insert(f.target.to_lowercase());
                }
                FollowKindV1::Topic
                    if matches!(cur_follow_filter, FollowFilter::All | FollowFilter::Topics) =>
                {
                    if let Some(ref bid) = f.board_id {
                        followed_topics.insert((bid.clone(), f.target.clone()));
                    }
                }
                _ => {}
            }
        }
        let mut feed: Vec<FollowingFeedItem> = Vec::new();
        let boards_snapshot: Vec<crate::board_data::BoardData> = crate::components::app::BOARDS
            .read()
            .map
            .values()
            .map(|b| b.clone().with_merged_topics())
            .collect();
        for b in &boards_snapshot {
            let bid = bs58::encode(b.owner_vk.as_bytes()).into_string();
            let bname = b.display_name();
            let mut seen = HashSet::new();

            for entry in b.board_state.topics.entries.iter().filter(|e| {
                !b.board_state.topics.is_hidden(&e.entry.topic_id)
                    && b.board_state.topics.merged_into(&e.entry.topic_id).is_none()
            }) {
                let tid = entry.entry.topic_id;
                seen.insert(tid);
                let tid_b58 = bs58::encode(tid.as_bytes()).into_string();
                let author_str = entry.entry.author.to_string();
                let meta =
                    crate::components::app::topic_meta_contract::effective_topic_meta(b, tid);
                let mut reasons = Vec::new();
                if followed_topics.contains(&(bid.clone(), tid_b58.clone())) {
                    reasons.push(t("Topic"));
                }
                if followed_authors.contains(&(bid.clone(), author_str)) {
                    reasons.push(t("Author"));
                }
                for tg in &meta.tags {
                    if followed_tags.contains(&tg.to_lowercase()) {
                        reasons.push(format!("#{tg}"));
                    }
                }
                if reasons.is_empty() {
                    continue;
                }
                let title = crate::components::app::topic_contract::read_text(b, &entry.entry.title)
                    .unwrap_or_else(|| t("Untitled"));
                let preview =
                    crate::components::app::topic_contract::read_text(b, &entry.entry.preview)
                        .map(|raw| crate::util::mentions::readable_mentions(&raw))
                        .unwrap_or_default();
                let author_name = b
                    .display_nickname(entry.entry.author)
                    .unwrap_or_else(|| entry.entry.author.to_string());
                if !q.is_empty()
                    && !title.to_lowercase().contains(&q)
                    && !preview.to_lowercase().contains(&q)
                    && !author_name.to_lowercase().contains(&q)
                    && !bname.to_lowercase().contains(&q)
                {
                    continue;
                }
                let last_at = b
                    .board_state
                    .topics
                    .activity_for(&tid)
                    .map(|a| a.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                feed.push(FollowingFeedItem {
                    board_id: bid.clone(),
                    board_name: bname.clone(),
                    topic_id: tid_b58,
                    title,
                    preview,
                    author_name,
                    last_at,
                    reasons,
                });
            }

            for arch in crate::components::app::search_index::entries_for(b.owner_vk) {
                if arch.hidden || arch.merged || !seen.insert(arch.topic_id) {
                    continue;
                }
                let tid_b58 = bs58::encode(arch.topic_id.as_bytes()).into_string();
                let author_str = arch.author.to_string();
                let meta = crate::components::app::topic_meta_contract::effective_topic_meta(
                    b,
                    arch.topic_id,
                );
                let mut reasons = Vec::new();
                if followed_topics.contains(&(bid.clone(), tid_b58.clone())) {
                    reasons.push(t("Topic"));
                }
                if followed_authors.contains(&(bid.clone(), author_str)) {
                    reasons.push(t("Author"));
                }
                for tg in &meta.tags {
                    if followed_tags.contains(&tg.to_lowercase()) {
                        reasons.push(format!("#{tg}"));
                    }
                }
                if reasons.is_empty() {
                    continue;
                }
                let author_name = b
                    .display_nickname(arch.author)
                    .unwrap_or_else(|| arch.author.to_string());
                if !q.is_empty()
                    && !arch.title.to_lowercase().contains(&q)
                    && !arch.preview.to_lowercase().contains(&q)
                    && !author_name.to_lowercase().contains(&q)
                    && !bname.to_lowercase().contains(&q)
                {
                    continue;
                }
                feed.push(FollowingFeedItem {
                    board_id: bid.clone(),
                    board_name: bname.clone(),
                    topic_id: tid_b58,
                    title: arch.title,
                    preview: arch.preview,
                    author_name,
                    last_at: arch.last_activity,
                    reasons,
                });
            }
        }
        feed.compact_sort_by_key(|item| std::cmp::Reverse(item.last_at));
        feed.truncate(80);
        feed
    };

    let visible_follows: Vec<SavedFollowV1> = all_follows
        .iter()
        .filter(|f| match cur_follow_filter {
            FollowFilter::All => true,
            FollowFilter::Authors => f.kind == FollowKindV1::Author,
            FollowFilter::Tags => f.kind == FollowKindV1::Tag,
            FollowFilter::Topics => f.kind == FollowKindV1::Topic,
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
                div { class: "flex items-center justify-between gap-2 px-5 py-3.5 border-b border-border bg-surface/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        if current_tab == SavedTab::Following {
                            Ld { icon: LdBell, size: 18, class: "text-accent flex-shrink-0" }
                        } else {
                            Ld { icon: LdBookmark, size: 18, class: "text-accent flex-shrink-0" }
                        }
                        div { class: "min-w-0",
                            h2 { class: "text-base font-semibold text-text truncate",
                                {if current_tab == SavedTab::Following {
                                    tf("Following ({count})", &[("count", &all_follows.len().to_string())])
                                } else {
                                    tf("Bookmarks ({count})", &[("count", &all.len().to_string())])
                                }}
                            }
                            p { class: "text-[11px] text-text-muted truncate",
                                {if vault_synced {
                                    t("Synced across devices via your Encrypted Vault.")
                                } else {
                                    t("Stored privately on this device.")
                                }}
                            }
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

                // Tabs: Bookmarks | Following
                div { class: "flex items-center gap-1.5 px-5 py-2 border-b border-border/70 bg-surface/30 text-xs",
                    button {
                        r#type: "button",
                        class: if current_tab == SavedTab::Bookmarks {
                            "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent text-white font-semibold transition-colors"
                        } else {
                            "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-panel text-text-muted hover:text-text transition-colors"
                        },
                        onclick: move |_| active_tab.set(SavedTab::Bookmarks),
                        Ld { icon: LdBookmark, size: 13 }
                        span { {tf("Bookmarks ({count})", &[("count", &all.len().to_string())])} }
                    }
                    button {
                        r#type: "button",
                        class: if current_tab == SavedTab::Following {
                            "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent text-white font-semibold transition-colors"
                        } else {
                            "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-border bg-panel text-text-muted hover:text-text transition-colors"
                        },
                        onclick: move |_| active_tab.set(SavedTab::Following),
                        Ld { icon: LdBell, size: 13 }
                        span { {tf("Following ({count})", &[("count", &all_follows.len().to_string())])} }
                    }
                }

                // Search bar
                div { class: "px-5 pt-3 pb-2 border-b border-border/60 space-y-2",
                    div { class: "relative",
                        span { class: "absolute left-3 top-1/2 -translate-y-1/2 text-text-muted pointer-events-none",
                            Ld { icon: LdSearch, size: 14 }
                        }
                        input {
                            r#type: "text",
                            class: "w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface border border-border text-xs text-text focus:outline-none focus:border-accent",
                            placeholder: if current_tab == SavedTab::Following {
                                t("Filter your following feed…")
                            } else {
                                t("Search saved bookmarks or notes…")
                            },
                            value: "{query}",
                            oninput: move |evt| query.set(evt.value()),
                        }
                    }
                    if current_tab == SavedTab::Following {
                        div { class: "flex items-center gap-1.5 flex-wrap text-[11px]",
                            for (flt, lbl) in [
                                (FollowFilter::All, t("All")),
                                (FollowFilter::Authors, t("Authors")),
                                (FollowFilter::Tags, t("Tags")),
                                (FollowFilter::Topics, t("Topics")),
                            ] {
                                button {
                                    r#type: "button",
                                    class: if cur_follow_filter == flt {
                                        "px-2.5 py-0.5 rounded-full bg-accent/15 text-accent border border-accent/40 font-medium"
                                    } else {
                                        "px-2.5 py-0.5 rounded-full bg-surface text-text-muted border border-border hover:text-text"
                                    },
                                    onclick: move |_| follow_filter.set(flt),
                                    "{lbl}"
                                }
                            }
                        }
                    }
                }

                // Body
                if current_tab == SavedTab::Following {
                    div { class: "p-4 space-y-3 overflow-y-auto flex-1",
                        if !visible_follows.is_empty() {
                            div { class: "flex flex-wrap gap-1.5 pb-2 border-b border-border/60",
                                for f in visible_follows {
                                    {
                                        let fid = f.id.clone();
                                        let prefix = match f.kind {
                                            FollowKindV1::Author => "@",
                                            FollowKindV1::Tag => "#",
                                            FollowKindV1::Topic => "",
                                        };
                                        rsx! {
                                            span {
                                                key: "fol-{f.id}",
                                                class: "inline-flex items-center gap-1.5 max-w-full px-2.5 py-1 rounded-full border border-border bg-surface/70 text-[11px] text-text",
                                                title: "{f.board_name}",
                                                span { class: "truncate max-w-[180px]", "{prefix}{f.label}" }
                                                button {
                                                    r#type: "button",
                                                    class: "text-text-muted hover:text-icon-danger flex-shrink-0",
                                                    aria_label: t("Unfollow"),
                                                    title: t("Unfollow"),
                                                    onclick: move |_| remove_follow(&fid),
                                                    "×"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if all_follows.is_empty() {
                            div { class: "py-10 text-center text-xs text-text-muted space-y-1.5",
                                p { class: "font-medium text-text", {t("Nothing followed yet")} }
                                p { {t("Follow authors from the Members list, click any #tag chip, or click Follow on a topic to build your personal cross-forum feed.")} }
                            }
                        } else if following_feed.is_empty() {
                            div { class: "py-8 text-center text-xs text-text-muted space-y-1",
                                p { class: "font-medium text-text", {t("No matching activity in local cache")} }
                                p { {t("Open your forums to refresh local topic indexes.")} }
                            }
                        } else {
                            div { class: "space-y-2",
                                for item in following_feed {
                                    {
                                        let href = format!("#/forum/{}/topic/{}", item.board_id, item.topic_id);
                                        let key_str = format!("ff-{}-{}", item.board_id, item.topic_id);
                                        rsx! {
                                            a {
                                                key: "{key_str}",
                                                href: "{href}",
                                                onclick: move |_| close_bookmarks(),
                                                class: "block rounded-xl border border-border bg-surface/50 hover:border-accent/50 p-3 space-y-1 transition-colors",
                                                div { class: "flex items-center gap-1.5 flex-wrap text-[11px] text-text-muted",
                                                    span { class: "font-medium text-accent truncate", "{item.board_name}" }
                                                    span { "·" }
                                                    span { class: "truncate", "{item.author_name}" }
                                                    span { "· {format_utc_as_local_time(item.last_at)}" }
                                                    for r in item.reasons.iter().take(3) {
                                                        span { class: "px-1.5 py-0.5 rounded-full bg-accent/10 text-accent border border-accent/25 text-[10px]",
                                                            "{r}"
                                                        }
                                                    }
                                                }
                                                p {
                                                    class: "text-sm font-semibold text-text line-clamp-2 break-words",
                                                    title: "{item.title}",
                                                    "{item.title}"
                                                }
                                                if !item.preview.is_empty() {
                                                    p { class: "text-xs text-text-muted line-clamp-2 break-words",
                                                        "{item.preview}"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                // Bookmarks List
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_follow_sets_respects_tombstones_and_re_follows() {
        let f1 = SavedFollowV1 {
            id: follow_tag_key("Freenet"),
            kind: FollowKindV1::Tag,
            target: "freenet".to_string(),
            board_id: None,
            board_name: String::new(),
            label: "freenet".to_string(),
            saved_at_ms: 100,
            updated_at_ms: 100,
        };
        let mut rem = BTreeMap::new();
        rem.insert(f1.id.clone(), 200);

        let (merged, merged_rem) = merge_follow_sets(&[f1.clone()], &BTreeMap::new(), &[], &rem);
        assert!(merged.is_empty());
        assert_eq!(merged_rem.get(&f1.id), Some(&200));

        let mut re_followed = f1.clone();
        re_followed.updated_at_ms = 300;
        let (merged2, merged_rem2) =
            merge_follow_sets(&[], &merged_rem, &[re_followed], &BTreeMap::new());
        assert_eq!(merged2.len(), 1);
        assert!(!merged_rem2.contains_key(&f1.id));
    }
}
