//! Local HD Master Seed management, BIP-39 24-word recovery phrase helpers,
//! and E2E-encrypted Personal Vault payload encoding/merging.
//!
//! Security & compartmentalization invariants:
//! - The 32-byte HD Master Seed is persisted in the authenticated chat delegate
//!   store under [`MASTER_SEED_STORAGE_KEY`] (never written to `boards_data`).
//! - Profiles and boards created with `standalone = true` (or `hd_index = None`)
//!   are **strictly excluded** from [`VaultPayloadV1`], so even compromising the
//!   Master Seed reveals nothing about standalone identities or boards.
//! - Vault payloads are CBOR-encoded, length-prefixed, padded to 4 KiB blocks,
//!   and sealed with `ChaCha20-Poly1305` under `derive_vault_enc_key(&master_seed)`.

use fora_core::sort::CompactSort;
use crate::board_data::{BoardData, Boards, IdentityProfile, NotificationMode};
use crate::components::app::sync_info::SYNC_INFO;
use crate::components::app::BOARDS;
use crate::util::mail::MailVisibility;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use dioxus::prelude::*;
use fora_core::board_state::identity_proof::{
    IdentityPowV1, VisoIdentityProofV1, GhostKeyProofV1,
};
use fora_core::board_state::member::AuthorizedMember;
use fora_core::board_state::member_info::AuthorizedMemberInfo;
use fora_core::board_state::message::MessageId;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_core::ChatBoardStateV1;
use fora_vault_core::bip39::{decode_24_words, encode_24_word_list, encode_24_words};
use fora_vault_core::hd::{
    derive_board_owner_seed, derive_profile_seed, derive_vault_enc_key, pad_vault_plaintext,
    unpad_vault_plaintext,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroize;

/// Delegate storage key for the device's HD Master Seed and backup/sync metadata.
pub const MASTER_SEED_STORAGE_KEY: &[u8] = b"hd_master_seed_v1";

pub const HD_STORE_VERSION: u8 = 1;
pub const VAULT_PAYLOAD_VERSION: u16 = 1;
/// Cap optional DM backup bytes embedded inside the Personal Vault so the total
/// encrypted vault stays well below the 256 KiB contract limit.
pub const MAX_VAULT_DM_BACKUP_BYTES: usize = 64 * 1024;
/// Maximum number of per-topic read watermarks synced per forum inside the Vault
/// (newest read timestamps kept; older topics are covered by `read_all_before`).
pub const MAX_VAULT_TOPIC_READ_PER_BOARD: usize = 256;
/// Maximum number of participated topic IDs synced per forum inside the Vault
/// so "Mentions & replies" survives reloads and device switches without overflowing
/// the 256 KiB padded Vault budget.
pub const MAX_VAULT_PARTICIPATED_TOPICS_PER_BOARD: usize = 256;

fn bound_vault_topic_read(
    topic_read: &BTreeMap<MessageId, i64>,
    topic_read_replies: &BTreeMap<MessageId, u32>,
) -> (BTreeMap<MessageId, i64>, BTreeMap<MessageId, u32>) {
    let mut entries: Vec<(MessageId, i64)> = topic_read.iter().map(|(&k, &v)| (k, v)).collect();
    if entries.len() > MAX_VAULT_TOPIC_READ_PER_BOARD {
        entries.compact_sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.as_bytes().cmp(b.0.as_bytes())));
        entries.truncate(MAX_VAULT_TOPIC_READ_PER_BOARD);
    }
    let bounded_read: BTreeMap<MessageId, i64> = entries.into_iter().collect();
    let bounded_replies: BTreeMap<MessageId, u32> = topic_read_replies
        .iter()
        .filter(|(k, _)| bounded_read.contains_key(*k))
        .map(|(&k, &v)| (k, v))
        .collect();
    (bounded_read, bounded_replies)
}

fn bound_vault_participated(
    ids: impl IntoIterator<Item = MessageId>,
    read_map: &BTreeMap<MessageId, i64>,
) -> Vec<MessageId> {
    let mut unique: Vec<MessageId> = Vec::new();
    let mut seen: std::collections::HashSet<MessageId> = std::collections::HashSet::new();
    for id in ids {
        if seen.insert(id) {
            unique.push(id);
        }
    }
    unique.compact_sort_by(|a, b| {
        let ta = read_map.get(a).copied().unwrap_or(0);
        let tb = read_map.get(b).copied().unwrap_or(0);
        tb.cmp(&ta).then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    if unique.len() > MAX_VAULT_PARTICIPATED_TOPICS_PER_BOARD {
        unique.truncate(MAX_VAULT_PARTICIPATED_TOPICS_PER_BOARD);
    }
    unique
}

fn default_true() -> bool {
    true
}

fn default_store_version() -> u8 {
    HD_STORE_VERSION
}

/// Device-local HD Master Seed store persisted inside the chat delegate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterSeedStoreV1 {
    #[serde(default = "default_store_version")]
    pub version: u8,
    pub master_seed: [u8; 32],
    #[serde(default)]
    pub next_profile_index: u32,
    #[serde(default)]
    pub next_board_owner_index: u32,
    #[serde(default = "default_true")]
    pub vault_sync_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_confirmed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_nudge_dismissed_at: Option<i64>,
    #[serde(default)]
    pub last_vault_revision: u64,
}

impl MasterSeedStoreV1 {
    pub fn generate_new() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    pub fn from_seed(master_seed: [u8; 32]) -> Self {
        Self {
            version: HD_STORE_VERSION,
            master_seed,
            next_profile_index: 0,
            next_board_owner_index: 0,
            vault_sync_enabled: true,
            backup_confirmed_at: None,
            backup_nudge_dismissed_at: None,
            last_vault_revision: 0,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(self, &mut out)
            .map_err(|e| format!("Failed to encode HD master seed store: {e}"))?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut store: Self = fora_core::cbor_de::decode_slice(bytes).ok()?;
        if store.master_seed == [0u8; 32] {
            return None;
        }
        if store.version == 0 {
            store.version = HD_STORE_VERSION;
        }
        Some(store)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultSyncStatus {
    Idle,
    Syncing,
    Synced { revision: u64, at_ms: i64 },
    Disabled,
    Error(String),
}

pub static HD_STORE: GlobalSignal<Option<MasterSeedStoreV1>> = Global::new(|| None);
pub static HD_STORE_LOADED: GlobalSignal<bool> = Global::new(|| false);
pub static VAULT_SYNC_STATUS: GlobalSignal<VaultSyncStatus> =
    Global::new(|| VaultSyncStatus::Idle);

/// Runtime-independent mirror of the active 32-byte HD Master Seed so Freenet
/// WebSocket response loops can match and verify Personal Vault frames without
/// ever touching Dioxus `GlobalSignal`s.
static ACTIVE_MASTER_SEED_CACHE: std::sync::LazyLock<std::sync::Mutex<Option<[u8; 32]>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

pub fn cache_active_master_seed(seed: Option<[u8; 32]>) {
    if let Ok(mut guard) = ACTIVE_MASTER_SEED_CACHE.lock() {
        if let Some(ref mut existing) = *guard {
            existing.zeroize();
        }
        *guard = seed;
    }
}

/// Zeroize and clear all in-memory HD Master Seed state (used during local
/// device reset before reload).
pub fn clear_in_memory_hd_seed() {
    cache_active_master_seed(None);
    crate::util::with_runtime(|| {
        HD_STORE.with_mut(|slot| {
            if let Some(ref mut store) = *slot {
                store.master_seed.zeroize();
            }
            *slot = None;
        });
        *HD_STORE_LOADED.write() = false;
        *VAULT_SYNC_STATUS.write() = VaultSyncStatus::Idle;
    });
}

pub fn cached_active_master_seed() -> Option<[u8; 32]> {
    ACTIVE_MASTER_SEED_CACHE.lock().ok().and_then(|g| *g)
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

/// Encode any 32-byte seed into 24 standard English BIP-39 words.
pub fn encode_seed_24_words(seed: &[u8; 32]) -> String {
    encode_24_words(seed)
}

/// Encode any 32-byte seed into a 24-word array.
pub fn encode_seed_24_word_list(seed: &[u8; 32]) -> [String; 24] {
    encode_24_word_list(seed)
}

/// Decode 24 standard English BIP-39 words into the exact 32-byte seed.
pub fn decode_seed_24_words(input: &str) -> Result<[u8; 32], String> {
    decode_24_words(input)
}

/// Generate a completely independent random signing key (for standalone opt-out).
pub fn generate_standalone_signing_key() -> ForaSigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let sk = ForaSigningKey::from_bytes(&seed);
    seed.zeroize();
    sk
}

/// Persist a `MasterSeedStoreV1` snapshot to the chat delegate without ever
/// clobbering a different `hd_master_seed_v1` already stored in the delegate.
/// If the delegate already holds a different valid seed (e.g., an auto-generated
/// seed raced startup loading), hydrate `HD_STORE` from the stored seed instead.
pub fn persist_hd_store_if_absent(store: MasterSeedStoreV1) {
    crate::util::safe_spawn_local(async move {
        match crate::components::app::chat_delegate::store_master_seed_if_absent_to_delegate(&store)
            .await
        {
            Ok(Some(existing)) => {
                let sync_on = existing.vault_sync_enabled;
                cache_active_master_seed(Some(existing.master_seed));
                crate::util::defer(move || {
                    apply_loaded_hd_store(Some(existing));
                    if sync_on {
                        crate::util::safe_spawn_local(async {
                            let _ =
                                crate::components::app::vault_contract::load_and_subscribe_vault()
                                    .await;
                        });
                    }
                });
            }
            Ok(None) => {}
            Err(err) => {
                dioxus::logger::tracing::warn!("Could not persist HD master seed store: {err}");
            }
        }
    });
}

/// Persist a specific `MasterSeedStoreV1` snapshot to the chat delegate in the
/// background using the non-clobber path (explicit 24-word restore calls
/// `chat_delegate::store_master_seed_to_delegate` directly to overwrite).
pub fn persist_hd_store_snapshot(store: MasterSeedStoreV1) {
    persist_hd_store_if_absent(store);
}

/// Persist the current `HD_STORE` to the chat delegate in the background.
pub fn persist_hd_store_async() {
    let Some(store) = crate::util::with_runtime(|| HD_STORE.peek().clone()) else {
        return;
    };
    persist_hd_store_snapshot(store);
}

/// Ensure the device has an initialized HD Master Seed, generating one if missing.
pub fn ensure_master_seed() -> MasterSeedStoreV1 {
    crate::util::with_runtime(|| {
        let existing = HD_STORE.peek().clone();
        if let Some(existing) = existing {
            cache_active_master_seed(Some(existing.master_seed));
            return existing;
        }
        let created = MasterSeedStoreV1::generate_new();
        cache_active_master_seed(Some(created.master_seed));
        *HD_STORE.write() = Some(created.clone());
        *HD_STORE_LOADED.write() = true;
        persist_hd_store_if_absent(created.clone());
        created
    })
}

/// Install a loaded `MasterSeedStoreV1` from delegate storage (preserving higher
/// counters/confirmations if a local store already exists in memory).
pub fn apply_loaded_hd_store(loaded: Option<MasterSeedStoreV1>) {
    if let Some(ref incoming) = loaded {
        cache_active_master_seed(Some(incoming.master_seed));
    }
    crate::util::with_runtime(|| {
        *HD_STORE_LOADED.write() = true;
        let Some(incoming) = loaded else {
            return;
        };
        let current_opt = HD_STORE.peek().clone();
        let merged = match current_opt {
            None => incoming,
            Some(mut current) => {
                if current.master_seed == incoming.master_seed {
                    current.next_profile_index =
                        current.next_profile_index.max(incoming.next_profile_index);
                    current.next_board_owner_index = current
                        .next_board_owner_index
                        .max(incoming.next_board_owner_index);
                    current.last_vault_revision =
                        current.last_vault_revision.max(incoming.last_vault_revision);
                    current.backup_confirmed_at =
                        current.backup_confirmed_at.or(incoming.backup_confirmed_at);
                    current.backup_nudge_dismissed_at = current
                        .backup_nudge_dismissed_at
                        .or(incoming.backup_nudge_dismissed_at);
                    current.vault_sync_enabled = incoming.vault_sync_enabled;
                    current
                } else {
                    // Delegate is authoritative on startup when it already holds a seed.
                    incoming
                }
            }
        };
        cache_active_master_seed(Some(merged.master_seed));
        let enabled = merged.vault_sync_enabled;
        *HD_STORE.write() = Some(merged);
        if !enabled {
            *VAULT_SYNC_STATUS.write() = VaultSyncStatus::Disabled;
        }
    });
}

/// Allocate the next HD identity profile key from the Master Seed.
pub fn derive_next_hd_profile() -> (ForaSigningKey, u32) {
    crate::util::with_runtime(|| {
        let mut store = ensure_master_seed();
        // Never collide with an active or archived HD profile index in BOARDS.
        let max_existing = {
            let boards = BOARDS.peek();
            boards
                .profiles
                .iter()
                .filter_map(|p| p.hd_index)
                .chain(boards.forgotten_hd_profiles.keys().copied())
                .max()
                .map(|m| m.saturating_add(1))
                .unwrap_or(0)
        };
        let idx = store.next_profile_index.max(max_existing);
        store.next_profile_index = idx.saturating_add(1);
        let mut seed = derive_profile_seed(&store.master_seed, idx);
        let sk = ForaSigningKey::from_bytes(&seed);
        seed.zeroize();
        let snapshot = store.clone();
        *HD_STORE.write() = Some(store);
        persist_hd_store_snapshot(snapshot);
        (sk, idx)
    })
}

/// Derive the canonical base58 profile ID for an HD profile index without mutating state.
pub fn derive_hd_profile_id(master_seed: &[u8; 32], hd_index: u32) -> String {
    let mut seed = derive_profile_seed(master_seed, hd_index);
    let sk = ForaSigningKey::from_bytes(&seed);
    seed.zeroize();
    sk.key_set_id().to_base58()
}

/// Restore a previously archived HD identity from the active Master Seed,
/// clearing its tombstone with a fresh `updated_at` timestamp so synced
/// devices un-archive it too. Returns the restored identity's display name.
pub fn restore_archived_hd_profile(hd_index: u32) -> Result<String, String> {
    crate::util::with_runtime(|| {
        let master_seed = HD_STORE
            .peek()
            .as_ref()
            .map(|s| s.master_seed)
            .ok_or_else(|| "No HD Master Seed configured on this device.".to_string())?;
        let mut seed = derive_profile_seed(&master_seed, hd_index);
        let sk = ForaSigningKey::from_bytes(&seed);
        seed.zeroize();
        let mut restored_name = String::new();
        BOARDS.with_mut(|boards| {
            let saved_name = boards
                .archived_hd_profile_names
                .remove(&hd_index)
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| format!("Identity #{}", hd_index + 1));
            restored_name = saved_name.clone();
            let mut prof = IdentityProfile::new_hd(saved_name, sk, hd_index);
            // Guarantee updated_at is strictly greater than any prior archive tombstone
            // even if archived and restored within the same millisecond.
            let min_ts = boards
                .forgotten_hd_profiles
                .get(&hd_index)
                .copied()
                .unwrap_or(0)
                .max(
                    boards
                        .forgotten_profiles
                        .get(&prof.id)
                        .copied()
                        .unwrap_or(0),
                );
            let now = now_ms().max(min_ts.saturating_add(1)) as u64;
            prof.updated_at = prof.updated_at.max(now);
            boards.remember_profile(prof);
        });
        Ok(restored_name)
    })
}

/// Allocate the next HD board owner key from the Master Seed.
pub fn derive_next_hd_board_owner() -> (ForaSigningKey, u32) {
    crate::util::with_runtime(|| {
        let mut store = ensure_master_seed();
        let max_existing = BOARDS
            .peek()
            .map
            .values()
            .filter_map(|b| b.owner_hd_index)
            .max()
            .map(|m| m.saturating_add(1))
            .unwrap_or(0);
        let idx = store.next_board_owner_index.max(max_existing);
        store.next_board_owner_index = idx.saturating_add(1);
        let mut seed = derive_board_owner_seed(&store.master_seed, idx);
        let sk = ForaSigningKey::from_bytes(&seed);
        seed.zeroize();
        let snapshot = store.clone();
        *HD_STORE.write() = Some(store);
        persist_hd_store_snapshot(snapshot);
        (sk, idx)
    })
}

pub fn mark_backup_confirmed() {
    crate::util::with_runtime(|| {
        let mut store = ensure_master_seed();
        store.backup_confirmed_at = Some(now_ms());
        let snapshot = store.clone();
        *HD_STORE.write() = Some(store);
        persist_hd_store_snapshot(snapshot);
        crate::components::app::dismiss_backup_banner();
    });
}

pub fn dismiss_backup_nudge() {
    let mut snapshot = None;
    crate::util::with_runtime(|| {
        HD_STORE.with_mut(|slot| {
            if let Some(store) = slot.as_mut() {
                store.backup_nudge_dismissed_at = Some(now_ms());
                snapshot = Some(store.clone());
            }
        });
    });
    if let Some(store) = snapshot {
        persist_hd_store_snapshot(store);
    }
}

pub fn set_vault_sync_enabled(enabled: bool) {
    crate::util::with_runtime(|| {
        let mut store = ensure_master_seed();
        store.vault_sync_enabled = enabled;
        let snapshot = store.clone();
        *HD_STORE.write() = Some(store);
        persist_hd_store_snapshot(snapshot);
        if enabled {
            *VAULT_SYNC_STATUS.write() = VaultSyncStatus::Idle;
            crate::components::app::vault_contract::schedule_vault_publish();
        } else {
            *VAULT_SYNC_STATUS.write() = VaultSyncStatus::Disabled;
        }
    });
}

pub fn update_last_vault_revision(revision: u64) {
    let mut snapshot = None;
    crate::util::with_runtime(|| {
        HD_STORE.with_mut(|slot| {
            if let Some(store) = slot.as_mut() {
                if revision > store.last_vault_revision {
                    store.last_vault_revision = revision;
                    snapshot = Some(store.clone());
                }
            }
        });
    });
    if let Some(store) = snapshot {
        persist_hd_store_snapshot(store);
    }
}

/// True when the user has an HD Master Seed and has NOT yet confirmed saving their 24 words.
pub fn needs_hd_backup_confirmation() -> bool {
    crate::util::with_runtime(|| {
        HD_STORE
            .peek()
            .as_ref()
            .map(|s| s.backup_confirmed_at.is_none())
            .unwrap_or(false)
    })
}

// =============================================================================
// Encrypted Personal Vault Payload (CBOR + 4 KiB padding + ChaCha20-Poly1305)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultProfileEntry {
    pub hd_index: u32,
    pub name: String,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_pow: Option<IdentityPowV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viso_pk: Option<ed25519_dalek::VerifyingKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viso_proof: Option<VisoIdentityProofV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viso_ante_bits: Option<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub viso_poh_github: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_proof: Option<GhostKeyProofV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_amount_usd: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub directory_ping_ghostkey: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultBoardEntry {
    pub owner_vk: KeySetId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_hd_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_hd_index: Option<u32>,
    #[serde(default)]
    pub derived_identity: bool,
    #[serde(default)]
    pub secrets: BTreeMap<u32, [u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_secret_version: Option<u32>,
    #[serde(default)]
    pub category_secrets: BTreeMap<MessageId, (u32, [u8; 32])>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_authorized_member: Option<AuthorizedMember>,
    #[serde(default)]
    pub invite_chain: Vec<AuthorizedMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_member_info: Option<AuthorizedMemberInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_name: Option<String>,
    #[serde(default)]
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_mode: Option<NotificationMode>,
    #[serde(default)]
    pub notification_mode_updated_at: i64,
    #[serde(default)]
    pub read_all_before: i64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub topic_read: BTreeMap<MessageId, i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub topic_read_replies: BTreeMap<MessageId, u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub participated_topics: Vec<MessageId>,
}

/// Cleartext payload encrypted inside `fora-vault-contract`.
/// Contains ONLY HD-managed profiles and non-standalone HD boards.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultPayloadV1 {
    #[serde(default = "default_payload_version")]
    pub format_version: u16,
    #[serde(default)]
    pub next_profile_index: u32,
    #[serde(default)]
    pub next_board_owner_index: u32,
    #[serde(default)]
    pub profiles: Vec<VaultProfileEntry>,
    /// Epoch-ms timestamp of each forgotten/archived HD profile index so deletions win
    /// over older snapshots across reloads and synced devices.
    #[serde(default)]
    pub removed_profiles: BTreeMap<u32, i64>,
    /// Last-known display label for each archived HD profile index.
    #[serde(default)]
    pub archived_profile_names: BTreeMap<u32, String>,
    #[serde(default)]
    pub boards: Vec<VaultBoardEntry>,
    #[serde(default)]
    pub removed_boards: Vec<KeySetId>,
    /// Epoch-ms timestamp of each board removal so deletions win over older
    /// snapshots while later re-joins cleanly override earlier removals.
    #[serde(default)]
    pub removed_board_timestamps: BTreeMap<KeySetId, i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_backup: Option<Vec<u8>>,
    /// Personal bookmarks & notes synced end-to-end encrypted inside the Vault.
    #[serde(default)]
    pub bookmarks: Vec<crate::components::bookmarks_modal::SavedBookmarkV1>,
    /// Epoch-ms deletion tombstones for removed bookmarks so deletions win across devices.
    #[serde(default)]
    pub removed_bookmarks: BTreeMap<String, i64>,
    /// Followed authors, tags, and topics synced end-to-end encrypted inside the Vault.
    #[serde(default)]
    pub following: Vec<crate::components::bookmarks_modal::SavedFollowV1>,
    /// Epoch-ms deletion tombstones for unfollowed items so unfollows win across devices.
    #[serde(default)]
    pub removed_following: BTreeMap<String, i64>,
    /// Imageboards (Beta) owned board seeds, Safety Mod identity, favorites, aliases & filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ib_prefs: Option<crate::components::app::imageboard_contract::VaultIbPrefsV1>,
    /// Personal standalone media share history (metadata + tombstones, without thumbnails).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_shares: Option<crate::util::media_share::VaultMediaSharesV1>,
}

fn default_payload_version() -> u16 {
    VAULT_PAYLOAD_VERSION
}

impl Default for VaultPayloadV1 {
    fn default() -> Self {
        Self {
            format_version: VAULT_PAYLOAD_VERSION,
            next_profile_index: 0,
            next_board_owner_index: 0,
            profiles: Vec::new(),
            removed_profiles: BTreeMap::new(),
            archived_profile_names: BTreeMap::new(),
            boards: Vec::new(),
            removed_boards: Vec::new(),
            removed_board_timestamps: BTreeMap::new(),
            dm_backup: None,
            bookmarks: Vec::new(),
            removed_bookmarks: BTreeMap::new(),
            following: Vec::new(),
            removed_following: BTreeMap::new(),
            ib_prefs: None,
            media_shares: None,
        }
    }
}

/// Build a [`VaultPayloadV1`] snapshot from local `Boards` and `MasterSeedStoreV1`.
/// Strictly excludes standalone/legacy profiles (`hd_index == None`) and
/// standalone boards (`standalone == true` or no HD key linkage).
pub fn build_vault_payload(
    boards: &Boards,
    store: &MasterSeedStoreV1,
    dm_backup: Option<Vec<u8>>,
) -> VaultPayloadV1 {
    let mut profile_index_by_id: HashMap<String, u32> = HashMap::new();
    let mut profiles = Vec::new();
    for p in &boards.profiles {
        let Some(hd_idx) = p.hd_index else {
            continue; // Exclude standalone / legacy profiles
        };
        profile_index_by_id.insert(p.id.clone(), hd_idx);
        profiles.push(VaultProfileEntry {
            hd_index: hd_idx,
            name: p.name.clone(),
            updated_at: p.updated_at,
            mail_address: p.mail_address.clone(),
            identity_pow: p.identity_pow.clone(),
            viso_pk: p.viso_pk,
            viso_proof: p.viso_proof.clone(),
            viso_ante_bits: p.viso_ante_bits,
            viso_poh_github: p.viso_poh_github,
            ghostkey_proof: p.ghostkey_proof.clone(),
            ghostkey_fingerprint: p.ghostkey_fingerprint.clone(),
            ghostkey_amount_usd: p.ghostkey_amount_usd,
            directory_ping_ghostkey: p.directory_ping_ghostkey,
        });
    }
    profiles.compact_sort_by_key(|p| p.hd_index);

    let ordered = boards.ordered_keys();
    let order_pos: HashMap<KeySetId, u32> = ordered
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, i as u32))
        .collect();

    let mut vault_boards = Vec::new();
    for (&owner_vk, bd) in &boards.map {
        if bd.standalone || bd.spectator {
            continue; // Strict compartmentalization
        }
        let profile_hd_index = bd
            .profile_id
            .as_ref()
            .and_then(|pid| profile_index_by_id.get(pid).copied())
            .or_else(|| {
                bd.owner_profile_id
                    .as_ref()
                    .and_then(|pid| profile_index_by_id.get(pid).copied())
            });
        // Only include boards tied to at least one HD-derivable key.
        if bd.owner_hd_index.is_none() && profile_hd_index.is_none() {
            continue;
        }
        let derived_identity = if let Some(hd_idx) = profile_hd_index {
            let mut root_seed = derive_profile_seed(&store.master_seed, hd_idx);
            let root_sk = ForaSigningKey::from_bytes(&root_seed);
            root_seed.zeroize();
            bd.self_sk.key_set_id() != root_sk.key_set_id()
        } else {
            false
        };
        let secrets: BTreeMap<u32, [u8; 32]> = bd.secrets.iter().map(|(&k, &v)| (k, v)).collect();
        let category_secrets: BTreeMap<MessageId, (u32, [u8; 32])> = bd
            .category_secrets
            .iter()
            .map(|(k, &v)| (*k, v))
            .collect();
        let cached_name = crate::util::ecies::unseal_bytes_with_secrets(
            &bd.board_state.configuration.configuration.display.name,
            &bd.secrets,
        )
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
        .filter(|name| {
            let is_unsynced_default_name = name == "Default Board Name"
                && bd.board_state.configuration.configuration.owner_member_id
                    != fora_core::board_state::member::MemberId::from(&owner_vk)
                && bd.board_state.sections.sections.is_empty()
                && bd.board_state.topics.entries.is_empty();
            !(name.is_empty() || is_unsynced_default_name)
        });
        let updated_at_ms = boards.joined_at.get(&owner_vk).copied().unwrap_or(0);
        let raw_read: BTreeMap<MessageId, i64> =
            bd.topic_read.iter().map(|(&k, &v)| (k, v)).collect();
        let raw_replies: BTreeMap<MessageId, u32> =
            bd.topic_read_replies.iter().map(|(&k, &v)| (k, v)).collect();
        let (topic_read, topic_read_replies) = bound_vault_topic_read(&raw_read, &raw_replies);
        let participated_topics =
            bound_vault_participated(bd.participated_topics.iter().copied(), &raw_read);
        vault_boards.push(VaultBoardEntry {
            owner_vk,
            owner_hd_index: bd.owner_hd_index,
            profile_hd_index,
            derived_identity,
            secrets,
            current_secret_version: bd.current_secret_version,
            category_secrets,
            archived: boards.is_archived(owner_vk),
            order_index: order_pos.get(&owner_vk).copied(),
            self_authorized_member: bd.self_authorized_member.clone(),
            invite_chain: bd.invite_chain.clone(),
            self_member_info: bd.self_member_info.clone(),
            cached_name,
            updated_at_ms,
            notification_mode: Some(bd.notification_mode),
            notification_mode_updated_at: bd.notification_mode_updated_at,
            read_all_before: bd.read_all_before,
            topic_read,
            topic_read_replies,
            participated_topics,
        });
    }
    vault_boards.compact_sort_by(|a, b| a.owner_vk.as_bytes().cmp(b.owner_vk.as_bytes()));

    let fallback_rem_ts = now_ms();
    let mut removed_board_timestamps = BTreeMap::new();
    for vk in &boards.removed {
        if boards.map.contains_key(vk) {
            continue;
        }
        let ts = boards.removed_at.get(vk).copied().unwrap_or(fallback_rem_ts);
        removed_board_timestamps.insert(*vk, ts);
    }

    let active_hd_profile_indices: std::collections::HashSet<u32> =
        profiles.iter().map(|p| p.hd_index).collect();
    let mut removed_profiles = BTreeMap::new();
    let mut archived_profile_names = BTreeMap::new();
    for (&hd_idx, &ts) in &boards.forgotten_hd_profiles {
        if active_hd_profile_indices.contains(&hd_idx) {
            continue;
        }
        removed_profiles.insert(hd_idx, ts);
        if let Some(name) = boards.archived_hd_profile_names.get(&hd_idx) {
            if !name.trim().is_empty() {
                archived_profile_names.insert(hd_idx, name.clone());
            }
        }
    }

    let bounded_dm = dm_backup.filter(|b| b.len() <= MAX_VAULT_DM_BACKUP_BYTES);
    let (bookmarks, removed_bookmarks) = if dioxus::core::Runtime::try_current().is_some()
        || cfg!(target_arch = "wasm32")
    {
        crate::util::with_runtime(crate::components::bookmarks_modal::snapshot_for_vault)
    } else {
        (Vec::new(), BTreeMap::new())
    };
    let (following, removed_following) = if dioxus::core::Runtime::try_current().is_some()
        || cfg!(target_arch = "wasm32")
    {
        crate::util::with_runtime(crate::components::bookmarks_modal::snapshot_follows_for_vault)
    } else {
        (Vec::new(), BTreeMap::new())
    };

    let ib_prefs = if dioxus::core::Runtime::try_current().is_some() || cfg!(target_arch = "wasm32")
    {
        crate::util::with_runtime(
            crate::components::app::imageboard_contract::snapshot_ib_prefs_for_vault,
        )
    } else {
        None
    };

    let media_shares =
        if dioxus::core::Runtime::try_current().is_some() || cfg!(target_arch = "wasm32") {
            crate::util::with_runtime(crate::util::media_share::snapshot_media_shares_for_vault)
        } else {
            None
        };

    VaultPayloadV1 {
        format_version: VAULT_PAYLOAD_VERSION,
        next_profile_index: store.next_profile_index,
        next_board_owner_index: store.next_board_owner_index,
        profiles,
        removed_profiles,
        archived_profile_names,
        boards: vault_boards,
        removed_boards: removed_board_timestamps.keys().copied().collect(),
        removed_board_timestamps,
        dm_backup: bounded_dm,
        bookmarks,
        removed_bookmarks,
        following,
        removed_following,
        ib_prefs,
        media_shares,
    }
}

/// Seal a [`VaultPayloadV1`] with 4 KiB padding + ChaCha20-Poly1305.
pub fn seal_vault_payload(
    master_seed: &[u8; 32],
    payload: &VaultPayloadV1,
) -> Result<([u8; 12], Vec<u8>), String> {
    let mut plain = Vec::new();
    ciborium::ser::into_writer(payload, &mut plain)
        .map_err(|e| format!("Failed to encode vault payload: {e}"))?;
    let mut padded = pad_vault_plaintext(&plain)?;
    plain.zeroize();

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let mut enc_key = derive_vault_enc_key(master_seed);
    let cipher = ChaCha20Poly1305::new((&enc_key).into());
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), padded.as_slice())
        .map_err(|_| "Failed to encrypt personal vault payload".to_string());
    enc_key.zeroize();
    padded.zeroize();
    let ciphertext = encrypted?;
    if ciphertext.len() > fora_vault_core::MAX_VAULT_CIPHERTEXT_BYTES {
        return Err(format!(
            "Personal vault exceeds maximum size ({} > {} bytes)",
            ciphertext.len(),
            fora_vault_core::MAX_VAULT_CIPHERTEXT_BYTES
        ));
    }
    Ok((nonce_bytes, ciphertext))
}

/// Decrypt and unpad a [`VaultPayloadV1`] sealed with [`seal_vault_payload`].
pub fn open_vault_payload(
    master_seed: &[u8; 32],
    nonce_bytes: &[u8; 12],
    ciphertext: &[u8],
) -> Result<VaultPayloadV1, String> {
    let mut enc_key = derive_vault_enc_key(master_seed);
    let cipher = ChaCha20Poly1305::new((&enc_key).into());
    let decrypted = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| "Could not decrypt personal vault (wrong seed or damaged data)".to_string());
    enc_key.zeroize();
    let mut padded = decrypted?;
    let mut plain = unpad_vault_plaintext(&padded)?;
    padded.zeroize();
    let payload: VaultPayloadV1 = fora_core::cbor_de::decode_slice(plain.as_slice())
        .map_err(|e| format!("Could not decode personal vault payload: {e}"))?;
    plain.zeroize();
    Ok(payload)
}

/// Deterministic additive merge between a local and remote [`VaultPayloadV1`]
/// so multi-device usage never drops profiles, boards, secrets, or proofs.
#[cfg_attr(not(test), allow(dead_code))]
pub fn merge_vault_payloads(local: &VaultPayloadV1, remote: &VaultPayloadV1) -> VaultPayloadV1 {
    merge_vault_payloads_with_seed(local, remote, None)
}

/// Same as [`merge_vault_payloads`], optionally using `master_seed` to compare
/// `IdentityPowV1` difficulty bits accurately when both devices hold a PoW nonce.
pub fn merge_vault_payloads_with_seed(
    local: &VaultPayloadV1,
    remote: &VaultPayloadV1,
    master_seed: Option<&[u8; 32]>,
) -> VaultPayloadV1 {
    let mut profiles_by_idx: BTreeMap<u32, VaultProfileEntry> = BTreeMap::new();
    for p in local.profiles.iter().chain(remote.profiles.iter()) {
        profiles_by_idx
            .entry(p.hd_index)
            .and_modify(|ex| {
                let p_is_newer =
                    p.updated_at > ex.updated_at || (p.updated_at == ex.updated_at && p.name > ex.name);
                if p_is_newer {
                    ex.name = p.name.clone();
                    ex.updated_at = p.updated_at;
                    ex.directory_ping_ghostkey = p.directory_ping_ghostkey;
                    // Allow newer edits to clear `mail_address` (`None`).
                    ex.mail_address = p.mail_address.clone();
                } else if ex.mail_address.is_none() && p.mail_address.is_some() && p.updated_at == ex.updated_at {
                    ex.mail_address = p.mail_address.clone();
                }
                if let Some(ref incoming_pow) = p.identity_pow {
                    let upgrade_pow = match &ex.identity_pow {
                        None => true,
                        Some(existing_pow) if existing_pow == incoming_pow => false,
                        Some(existing_pow) => {
                            if let Some(seed) = master_seed {
                                let mut p_seed = derive_profile_seed(seed, p.hd_index);
                                let member_id = ForaSigningKey::from_bytes(&p_seed).member_id();
                                p_seed.zeroize();
                                let in_bits =
                                    fora_core::board_state::identity_proof::identity_pow_bits(
                                        &member_id,
                                        incoming_pow.nonce,
                                    );
                                let ex_bits =
                                    fora_core::board_state::identity_proof::identity_pow_bits(
                                        &member_id,
                                        existing_pow.nonce,
                                    );
                                in_bits > ex_bits
                            } else {
                                p_is_newer
                            }
                        }
                    };
                    if upgrade_pow {
                        ex.identity_pow = Some(incoming_pow.clone());
                    }
                }
                if ex.viso_pk.is_none() && p.viso_pk.is_some() {
                    ex.viso_pk = p.viso_pk;
                }
                if ex.viso_proof.is_none() && p.viso_proof.is_some() {
                    ex.viso_proof = p.viso_proof.clone();
                }
                if let Some(bits) = p.viso_ante_bits {
                    if ex.viso_ante_bits.is_none_or(|cur| bits > cur) {
                        ex.viso_ante_bits = Some(bits);
                    }
                }
                ex.viso_poh_github |= p.viso_poh_github;
                if let Some(ref gk) = p.ghostkey_proof {
                    if ex.ghostkey_proof.is_none()
                        || p.ghostkey_amount_usd.unwrap_or(0) > ex.ghostkey_amount_usd.unwrap_or(0)
                    {
                        ex.ghostkey_proof = Some(gk.clone());
                        ex.ghostkey_fingerprint = p.ghostkey_fingerprint.clone();
                        ex.ghostkey_amount_usd = p.ghostkey_amount_usd;
                    }
                }
            })
            .or_insert_with(|| p.clone());
    }

    let mut boards_by_vk: BTreeMap<[u8; 32], VaultBoardEntry> = BTreeMap::new();
    for b in local.boards.iter().chain(remote.boards.iter()) {
        boards_by_vk
            .entry(*b.owner_vk.as_bytes())
            .and_modify(|ex| {
                if ex.owner_hd_index.is_none() {
                    ex.owner_hd_index = b.owner_hd_index;
                }
                if ex.profile_hd_index.is_none() {
                    ex.profile_hd_index = b.profile_hd_index;
                }
                ex.derived_identity |= b.derived_identity;
                for (&v, &sec) in &b.secrets {
                    ex.secrets.entry(v).or_insert(sec);
                }
                if let Some(v) = b.current_secret_version {
                    if ex.current_secret_version.is_none_or(|cur| v > cur) {
                        ex.current_secret_version = Some(v);
                    }
                }
                for (cid, &(v, sec)) in &b.category_secrets {
                    ex.category_secrets
                        .entry(*cid)
                        .and_modify(|cur| {
                            if v > cur.0 {
                                *cur = (v, sec);
                            }
                        })
                        .or_insert((v, sec));
                }
                let b_is_newer = b.updated_at_ms > ex.updated_at_ms;
                if b_is_newer {
                    ex.archived = b.archived;
                    ex.order_index = b.order_index.or(ex.order_index);
                    ex.updated_at_ms = b.updated_at_ms;
                }
                if ex.self_authorized_member.is_none() {
                    ex.self_authorized_member = b.self_authorized_member.clone();
                }
                if ex.invite_chain.is_empty() && !b.invite_chain.is_empty() {
                    ex.invite_chain = b.invite_chain.clone();
                }
                if ex.self_member_info.is_none() {
                    ex.self_member_info = b.self_member_info.clone();
                }
                if (ex.cached_name.is_none() || (b.cached_name.is_some() && b_is_newer))
                    && b.cached_name.is_some()
                {
                    ex.cached_name = b.cached_name.clone();
                }
                if b.notification_mode.is_some() {
                    if b.notification_mode_updated_at > ex.notification_mode_updated_at {
                        ex.notification_mode = b.notification_mode;
                        ex.notification_mode_updated_at = b.notification_mode_updated_at;
                    } else if ex.notification_mode_updated_at == 0
                        && b.notification_mode_updated_at == 0
                        && (ex.notification_mode.is_none()
                            || (ex.notification_mode == Some(NotificationMode::MentionsAndReplies)
                                && b.notification_mode
                                    != Some(NotificationMode::MentionsAndReplies)))
                    {
                        ex.notification_mode = b.notification_mode;
                    }
                }
                ex.read_all_before = ex.read_all_before.max(b.read_all_before);
                for (&tid, &ts) in &b.topic_read {
                    let cur = ex.topic_read.entry(tid).or_insert(ts);
                    if ts > *cur {
                        *cur = ts;
                    }
                }
                for (&tid, &rep) in &b.topic_read_replies {
                    let cur = ex.topic_read_replies.entry(tid).or_insert(rep);
                    if rep > *cur {
                        *cur = rep;
                    }
                }
                let (bounded_read, bounded_replies) =
                    bound_vault_topic_read(&ex.topic_read, &ex.topic_read_replies);
                ex.participated_topics = bound_vault_participated(
                    ex.participated_topics
                        .iter()
                        .chain(b.participated_topics.iter())
                        .copied(),
                    &ex.topic_read,
                );
                ex.topic_read = bounded_read;
                ex.topic_read_replies = bounded_replies;
            })
            .or_insert_with(|| b.clone());
    }

    // Collect board removal tombstones with their latest timestamps from both
    // sides, ignoring stale tombstones on a side that currently holds the board.
    let local_active: std::collections::HashSet<[u8; 32]> = local
        .boards
        .iter()
        .map(|b| *b.owner_vk.as_bytes())
        .collect();
    let remote_active: std::collections::HashSet<[u8; 32]> = remote
        .boards
        .iter()
        .map(|b| *b.owner_vk.as_bytes())
        .collect();
    let mut removed_ts: BTreeMap<[u8; 32], (KeySetId, i64)> = BTreeMap::new();
    for vk in &local.removed_boards {
        if local_active.contains(vk.as_bytes()) {
            continue;
        }
        let ts = local.removed_board_timestamps.get(vk).copied().unwrap_or(0);
        removed_ts
            .entry(*vk.as_bytes())
            .and_modify(|(_, cur)| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert((*vk, ts));
    }
    for (vk, &ts) in &local.removed_board_timestamps {
        if local_active.contains(vk.as_bytes()) {
            continue;
        }
        removed_ts
            .entry(*vk.as_bytes())
            .and_modify(|(_, cur)| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert((*vk, ts));
    }
    for vk in &remote.removed_boards {
        if remote_active.contains(vk.as_bytes()) {
            continue;
        }
        let ts = remote.removed_board_timestamps.get(vk).copied().unwrap_or(0);
        removed_ts
            .entry(*vk.as_bytes())
            .and_modify(|(_, cur)| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert((*vk, ts));
    }
    for (vk, &ts) in &remote.removed_board_timestamps {
        if remote_active.contains(vk.as_bytes()) {
            continue;
        }
        removed_ts
            .entry(*vk.as_bytes())
            .and_modify(|(_, cur)| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert((*vk, ts));
    }

    // Reconcile removals against active entries:
    // - A removal wins when `rem_ts >= board.updated_at_ms` (or when a legacy
    //   un-timestamped local removal targets a board absent locally).
    // - A genuinely newer re-join (`board.updated_at_ms > rem_ts`) clears the
    //   older removal tombstone.
    let mut surviving_removed_ts: BTreeMap<KeySetId, i64> = BTreeMap::new();
    for (vk_bytes, (vk, rem_ts)) in removed_ts {
        let drop_board = match boards_by_vk.get(&vk_bytes) {
            Some(entry) => rem_ts >= entry.updated_at_ms,
            None => true,
        };
        if drop_board {
            boards_by_vk.remove(&vk_bytes);
            surviving_removed_ts.insert(vk, rem_ts);
        }
    }
    let removed: Vec<KeySetId> = surviving_removed_ts.keys().copied().collect();

    // Reconcile forgotten HD profiles across both sides (newest timestamp wins).
    let local_active_profiles: std::collections::HashSet<u32> =
        local.profiles.iter().map(|p| p.hd_index).collect();
    let remote_active_profiles: std::collections::HashSet<u32> =
        remote.profiles.iter().map(|p| p.hd_index).collect();
    let mut removed_profiles_ts: BTreeMap<u32, i64> = BTreeMap::new();
    for (&idx, &ts) in &local.removed_profiles {
        if local_active_profiles.contains(&idx) {
            continue;
        }
        removed_profiles_ts
            .entry(idx)
            .and_modify(|cur| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert(ts);
    }
    for (&idx, &ts) in &remote.removed_profiles {
        if remote_active_profiles.contains(&idx) {
            continue;
        }
        removed_profiles_ts
            .entry(idx)
            .and_modify(|cur| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert(ts);
    }
    let mut surviving_removed_profiles: BTreeMap<u32, i64> = BTreeMap::new();
    let mut surviving_archived_names: BTreeMap<u32, String> = BTreeMap::new();
    for (idx, rem_ts) in removed_profiles_ts {
        let drop_profile = match profiles_by_idx.get(&idx) {
            Some(entry) => rem_ts >= entry.updated_at as i64,
            None => true,
        };
        if drop_profile {
            let fallback_name = profiles_by_idx.remove(&idx).map(|e| e.name);
            surviving_removed_profiles.insert(idx, rem_ts);
            if let Some(name) = local
                .archived_profile_names
                .get(&idx)
                .or_else(|| remote.archived_profile_names.get(&idx))
                .cloned()
                .or(fallback_name)
                .filter(|n| !n.trim().is_empty())
            {
                surviving_archived_names.insert(idx, name);
            }
        }
    }

    let max_profile_idx = profiles_by_idx
        .keys()
        .chain(surviving_removed_profiles.keys())
        .copied()
        .max()
        .map(|m| m.saturating_add(1))
        .unwrap_or(0);
    let max_board_idx = boards_by_vk
        .values()
        .filter_map(|b| b.owner_hd_index)
        .max()
        .map(|m| m.saturating_add(1))
        .unwrap_or(0);

    let (merged_bookmarks, merged_removed_bookmarks) =
        crate::components::bookmarks_modal::merge_bookmark_sets(
            &local.bookmarks,
            &local.removed_bookmarks,
            &remote.bookmarks,
            &remote.removed_bookmarks,
        );
    let (merged_following, merged_removed_following) =
        crate::components::bookmarks_modal::merge_follow_sets(
            &local.following,
            &local.removed_following,
            &remote.following,
            &remote.removed_following,
        );

    VaultPayloadV1 {
        format_version: VAULT_PAYLOAD_VERSION,
        next_profile_index: local
            .next_profile_index
            .max(remote.next_profile_index)
            .max(max_profile_idx),
        next_board_owner_index: local
            .next_board_owner_index
            .max(remote.next_board_owner_index)
            .max(max_board_idx),
        profiles: profiles_by_idx.into_values().collect(),
        removed_profiles: surviving_removed_profiles,
        archived_profile_names: surviving_archived_names,
        boards: boards_by_vk.into_values().collect(),
        removed_boards: removed,
        removed_board_timestamps: surviving_removed_ts,
        dm_backup: local.dm_backup.clone().or_else(|| remote.dm_backup.clone()),
        bookmarks: merged_bookmarks,
        removed_bookmarks: merged_removed_bookmarks,
        following: merged_following,
        removed_following: merged_removed_following,
        ib_prefs: crate::components::app::imageboard_contract::merge_vault_ib_prefs(
            local.ib_prefs.as_ref(),
            remote.ib_prefs.as_ref(),
        ),
        media_shares: crate::util::media_share::merge_vault_media_shares(
            local.media_shares.as_ref(),
            remote.media_shares.as_ref(),
        ),
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreStats {
    pub profiles_restored: usize,
    pub boards_restored: usize,
    pub vault_found: bool,
    pub gap_boards_found: usize,
    pub changed: bool,
}

impl RestoreStats {
    /// True when applying the remote vault mutated any local profile, board,
    /// secret, metadata field, or removal tombstone.
    pub fn any_change(&self) -> bool {
        self.changed || self.profiles_restored > 0 || self.boards_restored > 0
    }
}

/// Detach HD indices and HD tombstones belonging to a *different* Master Seed
/// before switching this device to `new_master_seed`.
///
/// Local identities and forums (both owned and joined via a foreign HD profile)
/// derived from the previous Master Seed remain usable on this device as
/// standalone local items instead of colliding with `new_master_seed`'s HD
/// indices or being deleted by `new_master_seed`'s Personal Vault tombstones.
pub fn detach_foreign_hd_links(
    boards: &mut crate::board_data::Boards,
    new_master_seed: &[u8; 32],
) {
    let mut detached_profile_ids = std::collections::HashSet::new();
    for profile in &mut boards.profiles {
        if let Some(idx) = profile.hd_index {
            let mut derived_seed = derive_profile_seed(new_master_seed, idx);
            let derived_id = ForaSigningKey::from_bytes(&derived_seed)
                .key_set_id()
                .to_base58();
            derived_seed.zeroize();
            if profile.id != derived_id {
                profile.hd_index = None;
                detached_profile_ids.insert(profile.id.clone());
            }
        }
    }
    for board in boards.map.values_mut() {
        let mut is_foreign = false;
        if let Some(j) = board.owner_hd_index {
            let mut derived_seed = derive_board_owner_seed(new_master_seed, j);
            let derived_vk = ForaSigningKey::from_bytes(&derived_seed).key_set_id();
            derived_seed.zeroize();
            if board.owner_vk != derived_vk {
                board.owner_hd_index = None;
                is_foreign = true;
            }
        }
        if board
            .profile_id
            .as_ref()
            .is_some_and(|pid| detached_profile_ids.contains(pid))
            || board
                .owner_profile_id
                .as_ref()
                .is_some_and(|pid| detached_profile_ids.contains(pid))
        {
            is_foreign = true;
        }
        if is_foreign {
            board.standalone = true;
        }
    }
    boards.forgotten_hd_profiles.clear();
    boards.archived_hd_profile_names.clear();
}

/// Apply a decrypted [`VaultPayloadV1`] into the local `BOARDS` signal and
/// register every newly restored board for Freenet sync.
pub fn apply_vault_payload_to_local(
    payload: &VaultPayloadV1,
    master_seed: &[u8; 32],
) -> RestoreStats {
    crate::util::with_runtime(|| apply_vault_payload_to_local_inner(payload, master_seed))
}

fn apply_vault_payload_to_local_inner(
    payload: &VaultPayloadV1,
    master_seed: &[u8; 32],
) -> RestoreStats {
    let mut stats = RestoreStats {
        vault_found: true,
        ..Default::default()
    };

    // Update HD counters monotonically (never hold peek() across write() in Rust 2021!).
    HD_STORE.with_mut(|slot| {
        if let Some(store) = slot.as_mut() {
            if store.master_seed == *master_seed {
                store.next_profile_index = store.next_profile_index.max(payload.next_profile_index);
                store.next_board_owner_index = store
                    .next_board_owner_index
                    .max(payload.next_board_owner_index);
            }
        }
    });

    let mut newly_added_boards: Vec<KeySetId> = Vec::new();
    let mut removed_current_board = false;
    let mut profile_by_idx: HashMap<u32, IdentityProfile> = HashMap::new();
    let current_board_vk = crate::components::app::CURRENT_BOARD.peek().owner_key;

    BOARDS.with_mut(|boards| {
        // Apply remote profile removals when at least as recent as the local profile.
        let active_profiles_in_payload: std::collections::HashSet<u32> =
            payload.profiles.iter().map(|p| p.hd_index).collect();
        for (&hd_idx, &rem_ts) in &payload.removed_profiles {
            if active_profiles_in_payload.contains(&hd_idx) {
                continue;
            }
            let local_match = boards
                .profiles
                .iter()
                .find(|p| p.hd_index == Some(hd_idx))
                .map(|p| (p.id.clone(), p.updated_at as i64));
            if let Some((pid, local_updated)) = local_match {
                if rem_ts >= local_updated
                    && boards.forget_profile_with_timestamp(&pid, Some(hd_idx), rem_ts)
                {
                    stats.changed = true;
                }
            } else {
                match boards.forgotten_hd_profiles.get_mut(&hd_idx) {
                    Some(entry) => {
                        if rem_ts > *entry {
                            *entry = rem_ts;
                            stats.changed = true;
                        }
                    }
                    None => {
                        boards.forgotten_hd_profiles.insert(hd_idx, rem_ts);
                        stats.changed = true;
                    }
                }
            }
            if let Some(name) = payload.archived_profile_names.get(&hd_idx) {
                if !name.trim().is_empty() && !boards.archived_hd_profile_names.contains_key(&hd_idx)
                {
                    boards
                        .archived_hd_profile_names
                        .insert(hd_idx, name.clone());
                    stats.changed = true;
                }
            }
        }

        for vp in &payload.profiles {
            let mut seed = derive_profile_seed(master_seed, vp.hd_index);
            let sk = ForaSigningKey::from_bytes(&seed);
            seed.zeroize();
            let mut prof = IdentityProfile::new_hd(vp.name.clone(), sk, vp.hd_index);
            prof.updated_at = vp.updated_at;
            prof.mail_address = vp.mail_address.clone();
            prof.identity_pow = vp.identity_pow.clone();
            prof.viso_pk = vp.viso_pk;
            prof.viso_proof = vp.viso_proof.clone();
            prof.viso_ante_bits = vp.viso_ante_bits;
            prof.viso_poh_github = vp.viso_poh_github;
            prof.ghostkey_proof = vp.ghostkey_proof.clone();
            prof.ghostkey_fingerprint = vp.ghostkey_fingerprint.clone();
            prof.ghostkey_amount_usd = vp.ghostkey_amount_usd;
            prof.directory_ping_ghostkey = vp.directory_ping_ghostkey;

            // Keep profile_by_idx populated so boards using this HD index still
            // reconstruct their posting key even after the identity was forgotten.
            profile_by_idx.insert(vp.hd_index, prof.clone());

            // Respect a deliberate local forget unless the remote profile is strictly newer.
            if boards.is_profile_forgotten(&prof.id, Some(vp.hd_index), vp.updated_at) {
                continue;
            }

            let before_profile = boards
                .profiles
                .iter()
                .find(|p| p.id == prof.id)
                .cloned();
            let prof_id = prof.id.clone();
            boards.remember_profile(prof);
            match before_profile {
                None => {
                    stats.profiles_restored += 1;
                    stats.changed = true;
                }
                Some(prev) => {
                    if boards
                        .profiles
                        .iter()
                        .find(|p| p.id == prof_id)
                        .is_some_and(|after| *after != prev)
                    {
                        stats.changed = true;
                    }
                }
            }
        }

        // Apply remote board removals when they are at least as recent as our
        // local join timestamp (and never touch standalone local boards), and
        // record tombstones even for boards absent locally so older tabs/backups
        // cannot resurrect them later.
        let active_in_payload: std::collections::HashSet<KeySetId> =
            payload.boards.iter().map(|b| b.owner_vk).collect();
        for vk in &payload.removed_boards {
            if active_in_payload.contains(vk) {
                continue;
            }
            let rem_ts = payload.removed_board_timestamps.get(vk).copied().unwrap_or(0);
            match boards.map.get(vk) {
                Some(bd) if !bd.standalone => {
                    let local_joined = boards.joined_at.get(vk).copied().unwrap_or(0);
                    if rem_ts >= local_joined {
                        boards.mark_board_removed(*vk, rem_ts);
                        crate::components::app::topic_contract::discard_pending_deltas_for_board(
                            *vk,
                        );
                        stats.changed = true;
                        if current_board_vk == Some(*vk) {
                            removed_current_board = true;
                        }
                    }
                }
                Some(_) => {}
                None => {
                    let existing_ts = boards.removed_at.get(vk).copied().unwrap_or(i64::MIN);
                    if !boards.removed.contains(vk) || rem_ts > existing_ts {
                        if !boards.removed.contains(vk) {
                            boards.removed.push(*vk);
                        }
                        if rem_ts > existing_ts {
                            boards.removed_at.insert(*vk, rem_ts);
                        }
                        stats.changed = true;
                    }
                }
            }
        }

        let mut vault_order_hints: Vec<(u32, KeySetId)> = Vec::new();
        for vb in &payload.boards {
            // Respect a deliberate local removal unless the vault entry was
            // explicitly re-joined after the local removal timestamp.
            if boards.removed.contains(&vb.owner_vk) && !boards.map.contains_key(&vb.owner_vk) {
                let local_rem_ts = boards.removed_at.get(&vb.owner_vk).copied().unwrap_or(0);
                if vb.updated_at_ms <= local_rem_ts {
                    continue;
                }
            }

            // Reconstruct owner_sk if HD-owned
            let owner_sk = vb.owner_hd_index.map(|j| {
                let mut seed = derive_board_owner_seed(master_seed, j);
                let sk = ForaSigningKey::from_bytes(&seed);
                seed.zeroize();
                sk
            });
            // Reconstruct self_sk from profile HD index (or fallback to owner_sk)
            let (self_sk, profile_id) = if let Some(p_idx) = vb.profile_hd_index {
                let prof = profile_by_idx.get(&p_idx).cloned().unwrap_or_else(|| {
                    let mut seed = derive_profile_seed(master_seed, p_idx);
                    let sk = ForaSigningKey::from_bytes(&seed);
                    seed.zeroize();
                    IdentityProfile::new_hd(format!("Identity #{}", p_idx + 1), sk, p_idx)
                });
                let sk = if vb.derived_identity {
                    prof.derive_for_board(&vb.owner_vk)
                } else {
                    prof.signing_key.clone()
                };
                (sk, Some(prof.id))
            } else if let Some(ref osk) = owner_sk {
                (osk.clone(), None)
            } else {
                continue;
            };

            let contract_key = crate::util::owner_vk_to_contract_key(&vb.owner_vk);
            if let Some(existing) = boards.map.get_mut(&vb.owner_vk) {
                // Upgrade spectator or enrich missing secrets / HD metadata
                if existing.spectator {
                    existing.spectator = false;
                    existing.self_sk = self_sk;
                    existing.profile_id = profile_id.clone();
                    stats.changed = true;
                }
                if existing.owner_sk.is_none() && owner_sk.is_some() {
                    existing.owner_sk = owner_sk;
                    existing.owner_profile_id = profile_id;
                    stats.changed = true;
                }
                if existing.owner_hd_index.is_none() && vb.owner_hd_index.is_some() {
                    existing.owner_hd_index = vb.owner_hd_index;
                    stats.changed = true;
                }
                for (&ver, &sec) in &vb.secrets {
                    if let std::collections::hash_map::Entry::Vacant(e) = existing.secrets.entry(ver)
                    {
                        e.insert(sec);
                        stats.changed = true;
                    }
                }
                if let Some(ver) = vb.current_secret_version {
                    if existing.current_secret_version.is_none_or(|cur| ver > cur) {
                        existing.current_secret_version = Some(ver);
                        stats.changed = true;
                    }
                }
                for (cid, &(ver, sec)) in &vb.category_secrets {
                    match existing.category_secrets.entry(*cid) {
                        std::collections::hash_map::Entry::Vacant(e) => {
                            e.insert((ver, sec));
                            stats.changed = true;
                        }
                        std::collections::hash_map::Entry::Occupied(mut e) => {
                            let (cur_ver, cur_sec) = *e.get();
                            if ver > cur_ver {
                                existing
                                    .old_category_secrets
                                    .entry(*cid)
                                    .or_default()
                                    .insert(cur_ver, cur_sec);
                                *e.get_mut() = (ver, sec);
                                stats.changed = true;
                            } else if ver < cur_ver {
                                let archived = existing
                                    .old_category_secrets
                                    .entry(*cid)
                                    .or_default();
                                if let std::collections::hash_map::Entry::Vacant(old_e) =
                                    archived.entry(ver)
                                {
                                    old_e.insert(sec);
                                    stats.changed = true;
                                }
                            }
                        }
                    }
                }
                if existing.self_authorized_member.is_none() && vb.self_authorized_member.is_some()
                {
                    existing.self_authorized_member = vb.self_authorized_member.clone();
                    stats.changed = true;
                }
                if existing.invite_chain.is_empty() && !vb.invite_chain.is_empty() {
                    existing.invite_chain = vb.invite_chain.clone();
                    stats.changed = true;
                }
                if existing.self_member_info.is_none() && vb.self_member_info.is_some() {
                    existing.self_member_info = vb.self_member_info.clone();
                    stats.changed = true;
                }
                if vb.read_all_before > existing.read_all_before {
                    existing.read_all_before = vb.read_all_before;
                    stats.changed = true;
                }
                for (&tid, &ts) in &vb.topic_read {
                    let cur = existing.topic_read.get(&tid).copied().unwrap_or(0);
                    if ts > cur {
                        existing.topic_read.insert(tid, ts);
                        stats.changed = true;
                    }
                }
                for (&tid, &rep) in &vb.topic_read_replies {
                    let cur = existing.topic_read_replies.get(&tid).copied();
                    if cur.is_none_or(|c| rep > c) {
                        existing.topic_read_replies.insert(tid, rep);
                        stats.changed = true;
                    }
                }
                for &tid in &vb.participated_topics {
                    if existing.participated_topics.insert(tid) {
                        stats.changed = true;
                    }
                }
                if let Some(mode) = vb.notification_mode {
                    if vb.notification_mode_updated_at > existing.notification_mode_updated_at {
                        if existing.notification_mode != mode
                            || existing.notification_mode_updated_at
                                != vb.notification_mode_updated_at
                        {
                            existing.notification_mode = mode;
                            existing.notification_mode_updated_at =
                                vb.notification_mode_updated_at;
                            stats.changed = true;
                        }
                    } else if existing.notification_mode_updated_at == 0
                        && vb.notification_mode_updated_at == 0
                        && existing.notification_mode == NotificationMode::MentionsAndReplies
                        && mode != NotificationMode::MentionsAndReplies
                    {
                        existing.notification_mode = mode;
                        stats.changed = true;
                    }
                }
                // Apply archived flag and board order when vault metadata is newer.
                let local_updated = boards.joined_at.get(&vb.owner_vk).copied().unwrap_or(0);
                if vb.updated_at_ms > local_updated {
                    if boards.is_archived(vb.owner_vk) != vb.archived {
                        boards.set_archived(vb.owner_vk, vb.archived);
                        stats.changed = true;
                    }
                    if let Some(idx) = vb.order_index {
                        vault_order_hints.push((idx, vb.owner_vk));
                    }
                }
            } else {
                let secrets: HashMap<u32, [u8; 32]> =
                    vb.secrets.iter().map(|(&k, &v)| (k, v)).collect();
                let category_secrets: HashMap<MessageId, (u32, [u8; 32])> = vb
                    .category_secrets
                    .iter()
                    .map(|(k, &v)| (*k, v))
                    .collect();
                let mut board_state = ChatBoardStateV1::default();
                if let Some(ref name) = vb.cached_name {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        board_state.configuration.configuration.display.name =
                            fora_core::board_state::privacy::SealedBytes::public(
                                trimmed.as_bytes().to_vec(),
                            );
                    }
                }
                let board_data = BoardData {
                    owner_vk: vb.owner_vk,
                    board_state,
                    self_sk,
                    owner_sk: owner_sk.clone(),
                    owner_profile_id: if owner_sk.is_some() {
                        profile_id.clone()
                    } else {
                        None
                    },
                    profile_id,
                    contract_key,
                    secrets,
                    category_secrets,
                    old_category_secrets: HashMap::new(),
                    collapsed_groups: Vec::new(),
                    last_visit: 0,
                    topic_read: vb.topic_read.iter().map(|(&k, &v)| (k, v)).collect(),
                    topic_read_replies: vb
                        .topic_read_replies
                        .iter()
                        .map(|(&k, &v)| (k, v))
                        .collect(),
                    read_all_before: vb.read_all_before,
                    participated_topics: vb.participated_topics.iter().copied().collect(),
                    topic_drafts: HashMap::new(),
                    pending_uploads: Vec::new(),
                    subscribed_categories: Vec::new(),
                    notification_mode: vb.notification_mode.unwrap_or(NotificationMode::All),
                    notification_mode_updated_at: vb.notification_mode_updated_at,
                    mail_visibility: MailVisibility::Hidden,
                    nickname_requests: Vec::new(),
                    current_secret_version: vb.current_secret_version,
                    last_secret_rotation: None,
                    key_migrated_to_delegate: false,
                    self_authorized_member: vb.self_authorized_member.clone(),
                    invite_chain: vb.invite_chain.clone(),
                    self_member_info: vb.self_member_info.clone(),
                    self_avatar: None,
                    self_stats: None,
                    spectator: false,
                    owner_hd_index: vb.owner_hd_index,
                    standalone: false,
                };
                boards.mark_board_joined(vb.owner_vk, vb.updated_at_ms);
                boards.map.insert(vb.owner_vk, board_data);
                if vb.archived {
                    boards.set_archived(vb.owner_vk, true);
                }
                if let Some(idx) = vb.order_index {
                    vault_order_hints.push((idx, vb.owner_vk));
                }
                newly_added_boards.push(vb.owner_vk);
                stats.boards_restored += 1;
                stats.changed = true;
            }
        }
        if !vault_order_hints.is_empty() {
            vault_order_hints.compact_sort_by_key(|(idx, vk)| (*idx, *vk.as_bytes()));
            let hinted: std::collections::HashSet<KeySetId> =
                vault_order_hints.iter().map(|(_, vk)| *vk).collect();
            let mut next_order: Vec<KeySetId> =
                vault_order_hints.into_iter().map(|(_, vk)| vk).collect();
            for vk in &boards.board_order {
                if !hinted.contains(vk) && boards.map.contains_key(vk) {
                    next_order.push(*vk);
                }
            }
            if boards.board_order != next_order {
                boards.board_order = next_order;
                stats.changed = true;
            }
        }
    });

    // Merge E2E-encrypted personal bookmarks & following lists from the Vault.
    if crate::components::bookmarks_modal::merge_from_vault(
        &payload.bookmarks,
        &payload.removed_bookmarks,
    ) {
        stats.changed = true;
    }
    if crate::components::bookmarks_modal::merge_follows_from_vault(
        &payload.following,
        &payload.removed_following,
    ) {
        stats.changed = true;
    }
    if crate::components::app::imageboard_contract::merge_ib_prefs_from_vault(
        payload.ib_prefs.as_ref(),
    ) {
        stats.changed = true;
    }
    if crate::util::media_share::merge_media_shares_from_vault(payload.media_shares.as_ref()) {
        stats.changed = true;
    }

    if removed_current_board {
        crate::components::app::select_board(None);
    }

    if !newly_added_boards.is_empty() {
        for &vk in &newly_added_boards {
            // Mark restored placeholder boards as `Subscribing` instead of
            // `Disconnected` so `BoardSynchronizer::process_boards` does NOT
            // issue a `ContractRequest::Put` of the unsigned default state.
            SYNC_INFO.with_mut(|si| {
                si.register_new_board(vk);
                si.update_sync_status(
                    &vk,
                    crate::components::app::sync_info::BoardSyncStatus::Subscribing,
                );
            });
        }
        #[cfg(not(feature = "no-sync"))]
        {
            crate::util::safe_spawn_local(async move {
                // Wait briefly for the WebAPI connection if restore ran at startup.
                for _ in 0..20 {
                    if crate::components::app::WEB_API.peek().is_some() {
                        break;
                    }
                    crate::util::sleep(std::time::Duration::from_millis(500)).await;
                }
                if crate::components::app::WEB_API.peek().is_none() {
                    return;
                }
                for vk in newly_added_boards {
                    let still_placeholder = crate::util::with_runtime(|| {
                        BOARDS.peek().map.get(&vk).is_some_and(|b| {
                            b.board_state.configuration.configuration.owner_member_id
                                != fora_core::board_state::member::MemberId::from(&vk)
                        })
                    });
                    if !still_placeholder {
                        continue;
                    }
                    let contract_key = crate::util::owner_vk_to_contract_key(&vk);
                    let request = freenet_stdlib::client_api::ClientRequest::ContractOp(
                        freenet_stdlib::client_api::ContractRequest::Get {
                            key: *contract_key.id(),
                            return_contract_code: true,
                            subscribe: true,
                            blocking_subscribe: false,
                        },
                    );
                    if let Err(err) = crate::components::app::send_client_request(request).await {
                        dioxus::logger::tracing::warn!(
                            "Failed to fetch restored board {:?} via Get: {err}",
                            fora_core::board_state::member::MemberId::from(&vk)
                        );
                    }
                }
            });
        }
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_data::BoardIdentityMode;

    #[test]
    fn seal_open_roundtrip_and_wrong_seed_rejected() {
        let master = [0x55u8; 32];
        let payload = VaultPayloadV1 {
            format_version: VAULT_PAYLOAD_VERSION,
            next_profile_index: 2,
            next_board_owner_index: 1,
            profiles: vec![VaultProfileEntry {
                hd_index: 0,
                name: "Alice".to_string(),
                updated_at: 123,
                mail_address: None,
                identity_pow: None,
                viso_pk: None,
                viso_proof: None,
                viso_ante_bits: None,
                viso_poh_github: false,
                ghostkey_proof: None,
                ghostkey_fingerprint: None,
                ghostkey_amount_usd: None,
                directory_ping_ghostkey: false,
            }],
            removed_profiles: BTreeMap::new(),
            archived_profile_names: BTreeMap::new(),
            boards: vec![],
            removed_boards: vec![],
            removed_board_timestamps: BTreeMap::new(),
            dm_backup: None,
            bookmarks: Vec::new(),
            removed_bookmarks: BTreeMap::new(),
            following: Vec::new(),
            removed_following: BTreeMap::new(),
            ib_prefs: None,
            media_shares: None,
        };

        let (nonce, ct) = seal_vault_payload(&master, &payload).expect("seal");
        // Ciphertext = padded 4096-byte multiple + 16-byte Poly1305 tag
        assert_eq!((ct.len() - 16) % fora_vault_core::hd::VAULT_PAD_BLOCK_BYTES, 0);

        let opened = open_vault_payload(&master, &nonce, &ct).expect("open");
        assert_eq!(opened, payload);

        let wrong_master = [0x56u8; 32];
        assert!(open_vault_payload(&wrong_master, &nonce, &ct).is_err());
    }

    #[test]
    fn build_vault_payload_strictly_excludes_standalone_keys_and_boards() {
        let master = [0x77u8; 32];
        let mut store = MasterSeedStoreV1::from_seed(master);
        store.next_profile_index = 1;
        store.next_board_owner_index = 1;

        let hd_profile_sk = ForaSigningKey::from_bytes(&derive_profile_seed(&master, 0));
        let hd_profile = IdentityProfile::new_hd("HD Alice".to_string(), hd_profile_sk, 0);

        let standalone_profile_sk = ForaSigningKey::from_bytes(&[0x99u8; 32]);
        let standalone_profile =
            IdentityProfile::new("Standalone Bob".to_string(), standalone_profile_sk);

        let hd_board_owner_sk = ForaSigningKey::from_bytes(&derive_board_owner_seed(&master, 0));
        let standalone_board_owner_sk = ForaSigningKey::from_bytes(&[0x88u8; 32]);

        let mut boards = Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: BTreeMap::new(),
            forgotten_hd_profiles: BTreeMap::new(),
            archived_hd_profile_names: BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: crate::board_data::ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        };
        boards.remember_profile(hd_profile.clone());
        boards.remember_profile(standalone_profile.clone());

        let hd_vk = boards.create_new_board_with_identity(
            hd_board_owner_sk,
            hd_profile,
            BoardIdentityMode::Same,
            "HD Forum".to_string(),
            "HD Alice".to_string(),
            false,
        );
        boards.map.get_mut(&hd_vk).unwrap().owner_hd_index = Some(0);

        let standalone_vk = boards.create_new_board_with_identity(
            standalone_board_owner_sk,
            standalone_profile,
            BoardIdentityMode::Same,
            "Secret Standalone Forum".to_string(),
            "Standalone Bob".to_string(),
            true,
        );
        boards.map.get_mut(&standalone_vk).unwrap().standalone = true;

        let payload = build_vault_payload(&boards, &store, None);
        assert_eq!(payload.profiles.len(), 1);
        assert_eq!(payload.profiles[0].name, "HD Alice");
        assert_eq!(payload.boards.len(), 1);
        assert_eq!(payload.boards[0].owner_vk, hd_vk);
    }

    #[test]
    fn merge_vault_payloads_is_additive_across_devices() {
        let b1 = KeySetId::from_bytes([1u8; 32]);
        let b2 = KeySetId::from_bytes([2u8; 32]);
        let dev_a = VaultPayloadV1 {
            format_version: VAULT_PAYLOAD_VERSION,
            next_profile_index: 1,
            next_board_owner_index: 1,
            profiles: vec![VaultProfileEntry {
                hd_index: 0,
                name: "OldName".to_string(),
                updated_at: 100,
                mail_address: None,
                identity_pow: None,
                viso_pk: None,
                viso_proof: None,
                viso_ante_bits: None,
                viso_poh_github: false,
                ghostkey_proof: None,
                ghostkey_fingerprint: None,
                ghostkey_amount_usd: None,
                directory_ping_ghostkey: false,
            }],
            removed_profiles: BTreeMap::new(),
            archived_profile_names: BTreeMap::new(),
            boards: vec![VaultBoardEntry {
                owner_vk: b1,
                owner_hd_index: Some(0),
                profile_hd_index: Some(0),
                derived_identity: false,
                secrets: BTreeMap::from([(0, [0xaau8; 32])]),
                current_secret_version: Some(0),
                category_secrets: BTreeMap::new(),
                archived: false,
                order_index: Some(0),
                self_authorized_member: None,
                invite_chain: vec![],
                self_member_info: None,
                cached_name: Some("Board 1".to_string()),
                updated_at_ms: 100,
                notification_mode: None,
                notification_mode_updated_at: 0,
                read_all_before: 0,
                topic_read: BTreeMap::new(),
                topic_read_replies: BTreeMap::new(),
                participated_topics: Vec::new(),
            }],
            removed_boards: vec![],
            removed_board_timestamps: BTreeMap::new(),
            dm_backup: None,
            bookmarks: Vec::new(),
            removed_bookmarks: BTreeMap::new(),
            following: Vec::new(),
            removed_following: BTreeMap::new(),
            ib_prefs: None,
            media_shares: None,
        };
        let dev_b = VaultPayloadV1 {
            format_version: VAULT_PAYLOAD_VERSION,
            next_profile_index: 2,
            next_board_owner_index: 2,
            profiles: vec![VaultProfileEntry {
                hd_index: 0,
                name: "NewName".to_string(),
                updated_at: 200,
                mail_address: Some("alice@mail".to_string()),
                identity_pow: None,
                viso_pk: None,
                viso_proof: None,
                viso_ante_bits: None,
                viso_poh_github: false,
                ghostkey_proof: None,
                ghostkey_fingerprint: None,
                ghostkey_amount_usd: None,
                directory_ping_ghostkey: false,
            }],
            removed_profiles: BTreeMap::new(),
            archived_profile_names: BTreeMap::new(),
            boards: vec![VaultBoardEntry {
                owner_vk: b2,
                owner_hd_index: Some(1),
                profile_hd_index: Some(0),
                derived_identity: false,
                secrets: BTreeMap::new(),
                current_secret_version: None,
                category_secrets: BTreeMap::new(),
                archived: false,
                order_index: Some(1),
                self_authorized_member: None,
                invite_chain: vec![],
                self_member_info: None,
                cached_name: Some("Board 2".to_string()),
                updated_at_ms: 200,
                notification_mode: None,
                notification_mode_updated_at: 0,
                read_all_before: 0,
                topic_read: BTreeMap::new(),
                topic_read_replies: BTreeMap::new(),
                participated_topics: Vec::new(),
            }],
            removed_boards: vec![],
            removed_board_timestamps: BTreeMap::new(),
            dm_backup: None,
            bookmarks: Vec::new(),
            removed_bookmarks: BTreeMap::new(),
            following: Vec::new(),
            removed_following: BTreeMap::new(),
            ib_prefs: None,
            media_shares: None,
        };

        let merged = merge_vault_payloads(&dev_a, &dev_b);
        assert_eq!(merged.next_profile_index, 2);
        assert_eq!(merged.next_board_owner_index, 2);
        assert_eq!(merged.profiles.len(), 1);
        assert_eq!(merged.profiles[0].name, "NewName");
        assert_eq!(merged.profiles[0].mail_address.as_deref(), Some("alice@mail"));
        assert_eq!(merged.boards.len(), 2);

        // Newer profile update clearing mail_address (`None`) must win.
        let mut dev_c = dev_b.clone();
        dev_c.profiles[0].updated_at = 300;
        dev_c.profiles[0].mail_address = None;
        let cleared = merge_vault_payloads(&merged, &dev_c);
        assert_eq!(cleared.profiles[0].mail_address, None);
    }

    #[test]
    fn merge_vault_payloads_honors_removal_over_stale_remote_and_allows_rejoin() {
        let deleted_vk = KeySetId::from_bytes([10u8; 32]);
        let kept_vk = KeySetId::from_bytes([11u8; 32]);

        let make_entry = |vk: KeySetId, name: &str, updated_at_ms: i64| VaultBoardEntry {
            owner_vk: vk,
            owner_hd_index: Some(0),
            profile_hd_index: Some(0),
            derived_identity: false,
            secrets: BTreeMap::new(),
            current_secret_version: None,
            category_secrets: BTreeMap::new(),
            archived: false,
            order_index: Some(0),
            self_authorized_member: None,
            invite_chain: vec![],
            self_member_info: None,
            cached_name: Some(name.to_string()),
            updated_at_ms,
            notification_mode: None,
            notification_mode_updated_at: 0,
            read_all_before: 0,
            topic_read: BTreeMap::new(),
            topic_read_replies: BTreeMap::new(),
            participated_topics: Vec::new(),
        };

        // Remote still has `deleted_vk` from t=100; local deleted it at t=200 and added `kept_vk`.
        let remote = VaultPayloadV1 {
            boards: vec![make_entry(deleted_vk, "Old Forum", 100)],
            ..Default::default()
        };
        let local_after_delete = VaultPayloadV1 {
            boards: vec![make_entry(kept_vk, "First test", 250)],
            removed_boards: vec![deleted_vk],
            removed_board_timestamps: BTreeMap::from([(deleted_vk, 200)]),
            ..Default::default()
        };

        let merged = merge_vault_payloads(&local_after_delete, &remote);
        assert_eq!(merged.boards.len(), 1);
        assert_eq!(merged.boards[0].owner_vk, kept_vk);
        assert_eq!(merged.removed_boards, vec![deleted_vk]);
        assert_eq!(merged.removed_board_timestamps.get(&deleted_vk), Some(&200));

        // Later at t=500 the user re-joins `deleted_vk`: re-join must win over the t=200 tombstone.
        let local_rejoined = VaultPayloadV1 {
            boards: vec![
                make_entry(kept_vk, "First test", 250),
                make_entry(deleted_vk, "Old Forum", 500),
            ],
            ..Default::default()
        };
        let merged_rejoin = merge_vault_payloads(&local_rejoined, &merged);
        assert_eq!(merged_rejoin.boards.len(), 2);
        assert!(merged_rejoin.removed_boards.is_empty());
        assert!(merged_rejoin.removed_board_timestamps.is_empty());
    }

    #[test]
    fn merge_vault_payloads_and_boards_respect_forgotten_profiles() {
        let master = [9u8; 32];
        let sk0 = ForaSigningKey::from_bytes(&derive_profile_seed(&master, 0));
        let sk1 = ForaSigningKey::from_bytes(&derive_profile_seed(&master, 1));
        let mut p0 = IdentityProfile::new_hd("Keep Me".to_string(), sk0, 0);
        p0.updated_at = 100;
        let mut p1 = IdentityProfile::new_hd("Forget Me".to_string(), sk1, 1);
        p1.updated_at = 100;
        let p1_id = p1.id.clone();

        // Stale Boards snapshot still holds both profiles; current tab forgot p1 at t=200.
        let mut stale_boards = Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: BTreeMap::new(),
            forgotten_hd_profiles: BTreeMap::new(),
            archived_hd_profile_names: BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: crate::board_data::ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        };
        stale_boards.remember_profile(p0.clone());
        stale_boards.remember_profile(p1.clone());

        let mut local_boards = stale_boards.clone();
        assert!(local_boards.forget_profile_with_timestamp(&p1_id, Some(1), 200));
        local_boards.merge(stale_boards).expect("merge");
        assert_eq!(local_boards.profiles.len(), 1);
        assert_eq!(local_boards.profiles[0].id, p0.id);

        // Vault merge: remote still holds hd_index=1 (updated_at=100), local forgot it at t=200.
        let mut store = MasterSeedStoreV1::from_seed(master);
        store.next_profile_index = 2;
        let local_payload = build_vault_payload(&local_boards, &store, None);
        assert_eq!(local_payload.profiles.len(), 1);
        assert_eq!(local_payload.removed_profiles.get(&1), Some(&200));

        let remote_payload = VaultPayloadV1 {
            next_profile_index: 2,
            profiles: vec![
                VaultProfileEntry {
                    hd_index: 0,
                    name: "Keep Me".to_string(),
                    updated_at: 100,
                    mail_address: None,
                    identity_pow: None,
                    viso_pk: None,
                    viso_proof: None,
                    viso_ante_bits: None,
                    viso_poh_github: false,
                    ghostkey_proof: None,
                    ghostkey_fingerprint: None,
                    ghostkey_amount_usd: None,
                    directory_ping_ghostkey: false,
                },
                VaultProfileEntry {
                    hd_index: 1,
                    name: "Forget Me".to_string(),
                    updated_at: 100,
                    mail_address: None,
                    identity_pow: None,
                    viso_pk: None,
                    viso_proof: None,
                    viso_ante_bits: None,
                    viso_poh_github: false,
                    ghostkey_proof: None,
                    ghostkey_fingerprint: None,
                    ghostkey_amount_usd: None,
                    directory_ping_ghostkey: false,
                },
            ],
            ..Default::default()
        };

        let merged = merge_vault_payloads(&local_payload, &remote_payload);
        assert_eq!(merged.profiles.len(), 1);
        assert_eq!(merged.profiles[0].hd_index, 0);
        assert_eq!(merged.removed_profiles.get(&1), Some(&200));
        assert_eq!(
            merged.archived_profile_names.get(&1).map(String::as_str),
            Some("Forget Me")
        );
        assert!(merged.next_profile_index >= 2);

        // Restoring hd_index=1 at t=500 must override the t=200 archive tombstone across devices.
        let mut restored_p1 = p1.clone();
        restored_p1.updated_at = 500;
        local_boards.remember_profile(restored_p1);
        let restored_payload = build_vault_payload(&local_boards, &store, None);
        let merged_restored = merge_vault_payloads(&restored_payload, &merged);
        assert_eq!(merged_restored.profiles.len(), 2);
        assert!(merged_restored.removed_profiles.is_empty());
        assert!(merged_restored.archived_profile_names.is_empty());
    }

    #[test]
    fn merge_vault_payloads_updates_cached_name_when_remote_is_newer() {
        let board_vk = ForaSigningKey::from_bytes(&[0x33; 32]).key_set_id();
        let make_board = |name: Option<&str>, updated_at_ms: i64| VaultBoardEntry {
            owner_vk: board_vk,
            owner_hd_index: Some(0),
            profile_hd_index: Some(0),
            derived_identity: false,
            secrets: BTreeMap::new(),
            current_secret_version: None,
            category_secrets: BTreeMap::new(),
            archived: false,
            order_index: Some(0),
            self_authorized_member: None,
            invite_chain: Vec::new(),
            self_member_info: None,
            cached_name: name.map(str::to_string),
            updated_at_ms,
            notification_mode: None,
            notification_mode_updated_at: 0,
            read_all_before: 0,
            topic_read: BTreeMap::new(),
            topic_read_replies: BTreeMap::new(),
            participated_topics: Vec::new(),
        };

        let local = VaultPayloadV1 {
            boards: vec![make_board(Some("Old Forum Name"), 100)],
            ..Default::default()
        };
        let remote_newer = VaultPayloadV1 {
            boards: vec![make_board(Some("New Forum Name"), 200)],
            ..Default::default()
        };
        let merged = merge_vault_payloads(&local, &remote_newer);
        assert_eq!(merged.boards.len(), 1);
        assert_eq!(
            merged.boards[0].cached_name.as_deref(),
            Some("New Forum Name"),
            "newer remote cached_name must win over older local cached_name"
        );
        assert_eq!(merged.boards[0].updated_at_ms, 200);

        let remote_older = VaultPayloadV1 {
            boards: vec![make_board(Some("Stale Name"), 50)],
            ..Default::default()
        };
        let merged_keep = merge_vault_payloads(&local, &remote_older);
        assert_eq!(
            merged_keep.boards[0].cached_name.as_deref(),
            Some("Old Forum Name"),
            "older remote cached_name must not overwrite newer local cached_name"
        );
    }

    #[test]
    fn detach_foreign_hd_links_preserves_old_seed_items_as_standalone_and_keeps_matching_seed() {
        let old_seed = [0x11u8; 32];
        let new_seed = [0x22u8; 32];

        let mut old_p0_seed = derive_profile_seed(&old_seed, 0);
        let old_p0 = IdentityProfile::new_hd(
            "Old ID #0".to_string(),
            ForaSigningKey::from_bytes(&old_p0_seed),
            0,
        );
        old_p0_seed.zeroize();

        let mut new_p0_seed = derive_profile_seed(&new_seed, 0);
        let new_p0 = IdentityProfile::new_hd(
            "New ID #0".to_string(),
            ForaSigningKey::from_bytes(&new_p0_seed),
            0,
        );
        new_p0_seed.zeroize();

        let mut old_b0_seed = derive_board_owner_seed(&old_seed, 0);
        let old_b0_sk = ForaSigningKey::from_bytes(&old_b0_seed);
        old_b0_seed.zeroize();
        let old_b0_vk = old_b0_sk.key_set_id();

        let mut boards = Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: BTreeMap::new(),
            forgotten_hd_profiles: BTreeMap::new(),
            archived_hd_profile_names: BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: crate::board_data::ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        };
        boards.profiles.push(old_p0.clone());
        boards.profiles.push(new_p0.clone());
        boards.forgotten_hd_profiles.insert(1, 500);
        boards
            .archived_hd_profile_names
            .insert(1, "Old Forgotten".to_string());
        let old_board = crate::board_data::BoardData {
            owner_vk: old_b0_vk,
            board_state: ChatBoardStateV1::default(),
            self_sk: old_p0.signing_key.clone(),
            owner_sk: Some(old_b0_sk),
            owner_profile_id: Some(old_p0.id.clone()),
            profile_id: Some(old_p0.id.clone()),
            contract_key: crate::util::owner_vk_to_contract_key(&old_b0_vk),
            secrets: HashMap::new(),
            category_secrets: HashMap::new(),
            old_category_secrets: HashMap::new(),
            collapsed_groups: Vec::new(),
            last_visit: 0,
            topic_read: HashMap::new(),
            topic_read_replies: HashMap::new(),
            read_all_before: 0,
            participated_topics: std::collections::HashSet::new(),
            topic_drafts: HashMap::new(),
            pending_uploads: Vec::new(),
            subscribed_categories: Vec::new(),
            notification_mode: crate::board_data::NotificationMode::MentionsAndReplies,
            notification_mode_updated_at: 0,
            mail_visibility: crate::util::mail::MailVisibility::Hidden,
            nickname_requests: Vec::new(),
            current_secret_version: None,
            last_secret_rotation: None,
            key_migrated_to_delegate: false,
            self_authorized_member: None,
            invite_chain: Vec::new(),
            self_member_info: None,
            self_avatar: None,
            self_stats: None,
            spectator: false,
            owner_hd_index: Some(0),
            standalone: false,
        };
        boards.map.insert(old_b0_vk, old_board);

        detach_foreign_hd_links(&mut boards, &new_seed);

        let after_old_p0 = boards.profiles.iter().find(|p| p.id == old_p0.id).unwrap();
        assert_eq!(after_old_p0.hd_index, None);
        let after_new_p0 = boards.profiles.iter().find(|p| p.id == new_p0.id).unwrap();
        assert_eq!(after_new_p0.hd_index, Some(0));

        let after_board = boards.map.get(&old_b0_vk).unwrap();
        assert_eq!(after_board.owner_hd_index, None);
        assert!(after_board.standalone);
        assert!(boards.forgotten_hd_profiles.is_empty());
        assert!(boards.archived_hd_profile_names.is_empty());
    }

    #[test]
    fn merge_vault_payloads_syncs_read_state_notification_mode_and_participated_topics() {
        let board_vk = ForaSigningKey::from_bytes(&[0x44; 32]).key_set_id();
        let t1 = MessageId::from_bytes([1u8; 32]);
        let t2 = MessageId::from_bytes([2u8; 32]);
        let t3 = MessageId::from_bytes([3u8; 32]);

        let make_entry = |mode: Option<NotificationMode>,
                          mode_ts: i64,
                          read_all: i64,
                          reads: Vec<(MessageId, i64)>,
                          replies: Vec<(MessageId, u32)>,
                          participated: Vec<MessageId>| VaultBoardEntry {
            owner_vk: board_vk,
            owner_hd_index: Some(0),
            profile_hd_index: Some(0),
            derived_identity: false,
            secrets: BTreeMap::new(),
            current_secret_version: None,
            category_secrets: BTreeMap::new(),
            archived: false,
            order_index: Some(0),
            self_authorized_member: None,
            invite_chain: Vec::new(),
            self_member_info: None,
            cached_name: Some("Forum".to_string()),
            updated_at_ms: 100,
            notification_mode: mode,
            notification_mode_updated_at: mode_ts,
            read_all_before: read_all,
            topic_read: reads.into_iter().collect(),
            topic_read_replies: replies.into_iter().collect(),
            participated_topics: participated,
        };

        // Desktop marked t1 read at t=500 (5 replies), participated in t1, and set mode=All at t=400.
        let desktop = VaultPayloadV1 {
            boards: vec![make_entry(
                Some(NotificationMode::All),
                400,
                300,
                vec![(t1, 500), (t2, 200)],
                vec![(t1, 5), (t2, 1)],
                vec![t1],
            )],
            ..Default::default()
        };
        // Mobile marked t2 read at t=800 (4 replies), participated in t3, and later set mode=MentionsAndReplies at t=900.
        let mobile = VaultPayloadV1 {
            boards: vec![make_entry(
                Some(NotificationMode::MentionsAndReplies),
                900,
                600,
                vec![(t1, 100), (t2, 800)],
                vec![(t1, 1), (t2, 4)],
                vec![t3],
            )],
            ..Default::default()
        };

        let merged = merge_vault_payloads(&desktop, &mobile);
        let b = &merged.boards[0];
        assert_eq!(b.notification_mode, Some(NotificationMode::MentionsAndReplies));
        assert_eq!(b.notification_mode_updated_at, 900);
        assert_eq!(b.read_all_before, 600);
        assert_eq!(b.topic_read.get(&t1), Some(&500));
        assert_eq!(b.topic_read.get(&t2), Some(&800));
        assert_eq!(b.topic_read_replies.get(&t1), Some(&5));
        assert_eq!(b.topic_read_replies.get(&t2), Some(&4));
        assert!(b.participated_topics.contains(&t1));
        assert!(b.participated_topics.contains(&t3));
    }

    #[test]
    fn vault_read_state_and_participated_topics_are_deterministically_bounded() {
        let mut reads = BTreeMap::new();
        let mut replies = BTreeMap::new();
        let mut participated = Vec::new();
        for i in 0u16..310 {
            let mut bytes = [0u8; 32];
            bytes[0] = (i >> 8) as u8;
            bytes[1] = (i & 0xff) as u8;
            let tid = MessageId::from_bytes(bytes);
            reads.insert(tid, i as i64 * 10);
            replies.insert(tid, i as u32);
            participated.push(tid);
        }

        let (bounded_read, bounded_replies) = bound_vault_topic_read(&reads, &replies);
        assert_eq!(bounded_read.len(), MAX_VAULT_TOPIC_READ_PER_BOARD);
        assert_eq!(bounded_replies.len(), MAX_VAULT_TOPIC_READ_PER_BOARD);
        // Oldest entry (ts=0) must be evicted, newest (ts=3090) must be kept.
        let oldest = MessageId::from_bytes([0u8; 32]);
        let mut newest_bytes = [0u8; 32];
        newest_bytes[0] = (309u16 >> 8) as u8;
        newest_bytes[1] = (309u16 & 0xff) as u8;
        let newest = MessageId::from_bytes(newest_bytes);
        assert!(!bounded_read.contains_key(&oldest));
        assert_eq!(bounded_read.get(&newest), Some(&3090));
        assert_eq!(bounded_replies.get(&newest), Some(&309));

        let bounded_part = bound_vault_participated(participated, &reads);
        assert_eq!(bounded_part.len(), MAX_VAULT_PARTICIPATED_TOPICS_PER_BOARD);
        assert!(bounded_part.contains(&newest));
        assert!(!bounded_part.contains(&oldest));
    }
}
