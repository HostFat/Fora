//! Client state, Freenet contract operations, local preferences, and ephemeral
//! anonymous key helpers for Fora's isolated Imageboard Beta (`fora-imageboard-contract`).

use crate::components::app::contract_migration::LEGACY_IMAGEBOARD_CONTRACTS;
use crate::components::app::media_v2_contract::{
    repair_media_v2_from_bytes, retire_media_v2_as_uploader, retire_media_v2_physical,
    upload_media_v2,
};
use crate::components::app::pow_signal_contract::{
    read_pow_signal_snapshot, PowSignalEngine, PowSignalReadSnapshot,
};
use fora_pow_signal_core::PowSignalScope;
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, contract_key_from_code_hash, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_imageboard_core::{
    board_scope_id, compute_retract_hash, identity_key_set_id, BoardConfigV1, ContentRatingV2,
    IbAuthorDeleteKindV1, IbAuthorDeleteV1, IbBoardStateV1, IbDirectoryDelistTombstoneV1,
    IbDirectoryEntryV1, IbDirectoryStateV1, IbPostEditKindV1, IbPostEditV1, IbPostV1,
    IbReportRetractionV2, IbReportV1, IbThreadStateV1, IbThreadSummaryV1, ImageboardParamsV1,
    ImageboardStateV1, MediaRefV2, OwnerDelegatorRole, PresidioStateV1,
    SafetyModDelegationPayloadV1, SafetyModDelegationV1, SigningKeySet, ThreadModerationStateV1,
    ThreadPowPolicyV2, AUTHOR_EDIT_WINDOW_MS, HYBRID_DEFAULT, MAX_GRANDFATHERED_PREFIXES,
    MAX_PINNED_THREADS, MAX_PREVIEW_REPLIES, MAX_REPLIES_PER_THREAD, PROTOCOL_VERSION,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractWasmAPIVersion, UpdateData, WrappedContract,
    WrappedState,
};
use freenet_stdlib::prelude::{ContractKey, Parameters};
use futures::channel::oneshot;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};

/// Active Beta Imageboards directory salt (bumped to `v02` in v922 so pre-delegate
/// orphaned test boards disappear cleanly without modifying any contract WASM).
pub const ACTIVE_BETA_DIRECTORY_SALT: [u8; 16] = *b"fora-ib-beta-v02";

pub fn beta_directory_params() -> ImageboardParamsV1 {
    ImageboardParamsV1::BetaDirectory {
        protocol_version: PROTOCOL_VERSION,
        salt: ACTIVE_BETA_DIRECTORY_SALT,
    }
}

/// Display layout inside an Imageboard (Classic Board is the default).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IbViewMode {
    #[default]
    Classic,
    Feed,
    Catalog,
}

/// How clicking an imageboard image thumbnail opens it (default: expand inline
/// first, then click again or press Expand for the Calliope-style lightbox).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IbMediaOpenMode {
    #[default]
    InlineFirst,
    DirectLightbox,
}

/// Display layout for the `#/ib` public Imageboards directory (Compact slug-only
/// pills by default, switchable to Detailed board cards).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IbDirLayout {
    #[default]
    Compact,
    Detailed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIbBoardRecord {
    pub board_instance: [u8; 32],
    pub owner_founding: [u8; 32],
    pub salt: [u8; 16],
    #[serde(default)]
    pub fork_of: Option<[u8; 32]>,
    /// Owner seed bytes (present only if this device created/owns this board).
    #[serde(default)]
    pub owner_seed: Option<[u8; 32]>,
    /// Safety Mod seed bytes (present if this device holds a delegated Safety Mod key).
    #[serde(default)]
    pub safety_mod_seed: Option<[u8; 32]>,
    /// Cached board slug (e.g. `tech`) so unlisted/private boards still show `/slug/`
    /// in the Favorites quick bar even when absent from the public Beta Directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
}

/// Lightweight local repair key saved for the author's recent ~50 Media v2 uploads
/// so if a peer drops chunks or an upload needs re-seeding, the author can re-select
/// the original file (verified by SHA-256) and heal the exact same contract ID!
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMediaUploadRecord {
    pub owner_founding: [u8; 32],
    pub owner_current: [u8; 32],
    pub uploader_seed: [u8; 32],
    #[serde(default)]
    pub created_at_ms: u64,
}

/// Device-local metadata for an Imageboard thread followed in the Thread Watcher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedIbThread {
    pub board_id: String,
    pub slug: String,
    pub title: String,
    pub last_seen_replies: u32,
    pub watched_at_ms: u64,
    #[serde(default)]
    pub is_nsfw: bool,
}

const MAX_SEEN_IB_THREADS: usize = 200;
const MAX_WATCHED_IB_THREADS: usize = 50;
const MAX_HIDDEN_IB_THREADS: usize = 200;

fn default_pow_signal_filter() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIbPrefs {
    #[serde(default)]
    pub view_mode: IbViewMode,
    #[serde(default)]
    pub media_open_mode: IbMediaOpenMode,
    #[serde(default)]
    pub dir_layout: IbDirLayout,
    /// Apply community PoW Signal (`Deboosted / Contested`) filter on `#/ib` by default.
    #[serde(default = "default_pow_signal_filter")]
    pub pow_signal_filter: bool,
    /// PoW Signal engine (`Blake3` default; `Argon2id` dormant memory-hard fallback).
    #[serde(default)]
    pub pow_signal_engine: crate::components::app::pow_signal_contract::PowSignalEngine,
    #[serde(default)]
    pub favorites: BTreeSet<String>,
    /// LWW updates/tombstones for `favorites`: `board_id -> (is_favorite, updated_at_ms)`.
    #[serde(default)]
    pub favorites_lww: BTreeMap<String, (bool, u64)>,
    /// Unlisted/private boards explicitly saved by this user (separate from Favorites,
    /// synced E2E-encrypted inside Personal Vault).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub saved_boards: BTreeSet<String>,
    /// LWW updates/tombstones for `saved_boards`: `board_id -> (is_saved, updated_at_ms)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub saved_boards_lww: BTreeMap<String, (bool, u64)>,
    #[serde(default)]
    pub hidden_boards: BTreeSet<String>,
    /// LWW updates/tombstones for `hidden_boards`: `board_id -> (is_hidden, updated_at_ms)`.
    #[serde(default)]
    pub hidden_lww: BTreeMap<String, (bool, u64)>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Cached board slugs (`board_id_b58 -> slug`) so favorited or owned unlisted
    /// boards render as `/slug/` instead of `#9niorf…` across reloads and devices.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub board_slugs: BTreeMap<String, String>,
    #[serde(default)]
    pub local_blocked_hashes: BTreeSet<String>,
    #[serde(default)]
    pub known_boards: BTreeMap<String, LocalIbBoardRecord>,
    /// Persistent Safety Mod identity seed for this device (so an owner can add
    /// this device's public Safety Mod ID to any board).
    #[serde(default)]
    pub device_mod_seed: Option<[u8; 32]>,
    /// Recent Media v2 upload keys (capped to 50) for author self-repair / re-seed.
    #[serde(default)]
    pub recent_media_uploads: BTreeMap<String, LocalMediaUploadRecord>,
    /// Whether boards whose Owner officially stepped down (`owner_stepped_down`)
    /// are shown in the `#/ib` directory list (default: hidden, unless favorited).
    #[serde(default)]
    pub show_abandoned: bool,
    /// Base58 `post_id`s reported & hidden locally by this user (Option A: collapsed
    /// into a 1-line "Hidden by your report · [Unhide]" bar across all board/thread views).
    #[serde(default)]
    pub local_hidden_posts: BTreeSet<String>,
    /// Base58 `report_id`s dismissed locally by the board Owner / Safety Mod
    /// (clears false positives from the Presidio queue & red badge).
    #[serde(default)]
    pub dismissed_reports: BTreeSet<String>,
    /// Anonymous commit-reveal cancellation secrets saved per `bs58(post_id)` ->
    /// `Vec<(report_id, retract_secret)>` so the reporter can cancel their own
    /// report on-chain (`IbReportRetractionV2`) without revealing identity.
    #[serde(default)]
    pub my_report_secrets: BTreeMap<String, Vec<([u8; 32], [u8; 32])>>,
    /// Device-local 32-byte salt used to derive deterministic per-thread anonymous
    /// ephemeral signing keys (`BLAKE3("fora-ib-thread-seed-v1" || salt || thread_id)`).
    /// Persisted in the local Freenet chat delegate (survives reloads inside Freenet's
    /// sandboxed iframe where localStorage/sessionStorage are unavailable) and NEVER
    /// synced to Vault.
    #[serde(default)]
    pub device_thread_id_salt: Option<[u8; 32]>,
    /// Random Vault-synced salt(s) used to compute opaque `burned_owner_hashes`
    /// (`BLAKE3("fora-ib-burn-v1" || salt || board_instance)`) so permanently
    /// abandoned/forgotten boards never store plaintext board IDs or `owner_seed`
    /// while still preventing stale devices from resurrecting destroyed keys.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub burn_salts: BTreeSet<[u8; 32]>,
    /// Opaque salted hashes of boards whose ownership was irreversibly burned or
    /// that the user permanently forgot from their view (never contains `owner_seed`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub burned_owner_hashes: BTreeSet<[u8; 32]>,
    /// Device-local unread tracking: `bs58(thread_id) -> (last_seen_reply_count, seen_at_ms)`.
    /// Capped at `MAX_SEEN_IB_THREADS` and NEVER synced to Vault.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub thread_last_seen: BTreeMap<String, (u32, u64)>,
    /// Device-local Thread Watcher entries keyed by `bs58(thread_id)`.
    /// Capped at `MAX_WATCHED_IB_THREADS` and NEVER synced to Vault.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub watched_threads: BTreeMap<String, WatchedIbThread>,
    /// Automatically watch a thread when creating or replying to it (4chan X style).
    #[serde(default = "default_pow_signal_filter")]
    pub auto_watch_on_post: bool,
    /// Device-local 1-click hidden thread IDs (`bs58(thread_id)`), separate from reports.
    /// Capped at `MAX_HIDDEN_IB_THREADS` and NEVER synced to Vault.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub hidden_threads: BTreeSet<String>,
    /// Controls how anonymous per-thread posting keys (`(You)`, `ID:xxxxxx`, quick-edit,
    /// self-delete) are stored on this device. NEVER synced to Vault.
    #[serde(default)]
    pub author_identity_mode: IbAuthorIdentityMode,
    /// Persist the user's explicit "Show Spicy" toggle in `#/ib` across reloads (default false).
    #[serde(default)]
    pub show_spicy: bool,
    /// Persist the user's explicit "Show NSFW" toggle in `#/ib` across reloads (default false).
    #[serde(default)]
    pub show_nsfw: bool,
    /// Persist the user's explicit "Show NSFW" toggle in `#/media` across reloads (default false).
    #[serde(default)]
    pub media_show_nsfw: bool,
    /// When inside an NSFW-rated imageboard, unblur NSFW-tagged thumbnails automatically
    /// (spoilers always remain click-to-reveal). Default false, device-local only.
    #[serde(default)]
    pub unblur_nsfw_in_nsfw_boards: bool,
    /// Base58 code hash of the active Imageboard contract WASM for which the
    /// one-time legacy Beta Directory carry-forward probe has already finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_dir_probed_code_hash: Option<String>,
    /// Independent content-rating filter for the `#/ib` "Popular Threads" box
    /// (default: `WorksafeOnly` — zero network fetches toward NSFW boards until changed).
    #[serde(default)]
    pub popular_threads_filter: IbPopularThreadsFilter,
    /// Per-board notification mode override keyed by canonical `bs58(board_inst)`.
    /// Owned/Safety-Mod boards default to `AllPosts`; other boards default to `Off`.
    /// NEVER synced to Vault.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub board_notify_modes: BTreeMap<String, IbBoardNotificationMode>,
    /// Last-seen activity timestamp (`ms`) per board (`bs58(board_inst)`) for
    /// board-level unread message counting on `AllPosts` boards. NEVER synced to Vault.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub board_last_seen_activity: BTreeMap<String, u64>,
    /// Automatically renew Presidio heartbeat when Owner/Safety Mod opens a clean board
    /// (zero pending reports, not frozen/quarantined/overdue, and >= half the canary
    /// window has elapsed since last heartbeat). Device-local, default `true`.
    #[serde(default = "default_pow_signal_filter")]
    pub auto_renew_presidio_on_visit: bool,
}

/// Per-board notification mode for Imageboards (`All posts`, `Reports only`, `Off`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IbBoardNotificationMode {
    /// Count & notify on all new threads/replies plus active Presidio reports (default for Owner/Safety Mods).
    AllPosts,
    /// Count & notify only on active Presidio reports (ideal for busy Owner/Safety Mod boards).
    ReportsOnly,
    /// No board-level badge or toast (Watched Threads still work independently).
    Off,
}

impl IbBoardNotificationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllPosts => "all",
            Self::ReportsOnly => "reports",
            Self::Off => "off",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "all" => Self::AllPosts,
            "reports" => Self::ReportsOnly,
            _ => Self::Off,
        }
    }
}

/// Content filter for the `#/ib` "Popular Threads" section (4chan-style options dropdown,
/// adapted to Fora's 3-tier General / Spicy / NSFW ratings).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IbPopularThreadsFilter {
    /// Only General (SFW) boards and non-NSFW threads (default).
    #[default]
    WorksafeOnly,
    /// General + Spicy boards (excludes NSFW boards and NSFW-tagged threads).
    WorksafeAndSpicy,
    /// Strictly NSFW boards and explicitly NSFW-tagged threads (excludes Spicy).
    NsfwOnly,
    /// All public boards (General + Spicy + NSFW).
    All,
}

impl IbPopularThreadsFilter {
    pub fn allows_spicy(self) -> bool {
        matches!(self, Self::WorksafeAndSpicy | Self::All)
    }

    pub fn allows_nsfw(self) -> bool {
        matches!(self, Self::NsfwOnly | Self::All)
    }
}

/// How anonymous per-thread posting identity (`device_thread_id_salt`) is retained locally.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IbAuthorIdentityMode {
    /// Persist a single 32-byte local salt in the device delegate (default).
    /// Keeps `(You)`, consistent per-thread `ID:xxxxxx`, 5-minute quick-edit, and self-delete across reloads.
    #[default]
    Persistent,
    /// Keep an ephemeral 32-byte salt strictly in RAM; never saved to disk/delegate.
    /// Vanishes completely on page reload or tab close.
    SessionOnly,
    /// Generate a fresh throwaway key per post/thread and discard it immediately after signing.
    /// Zero local traces, no `(You)`, no quick-edit/self-delete, fresh `ID:xxxxxx` every post.
    BurnerPerPost,
}

impl Default for LocalIbPrefs {
    fn default() -> Self {
        Self {
            view_mode: IbViewMode::default(),
            media_open_mode: IbMediaOpenMode::default(),
            dir_layout: IbDirLayout::default(),
            pow_signal_filter: true,
            pow_signal_engine: crate::components::app::pow_signal_contract::PowSignalEngine::Blake3,
            favorites: BTreeSet::new(),
            favorites_lww: BTreeMap::new(),
            saved_boards: BTreeSet::new(),
            saved_boards_lww: BTreeMap::new(),
            hidden_boards: BTreeSet::new(),
            hidden_lww: BTreeMap::new(),
            aliases: BTreeMap::new(),
            board_slugs: BTreeMap::new(),
            local_blocked_hashes: BTreeSet::new(),
            known_boards: BTreeMap::new(),
            device_mod_seed: None,
            recent_media_uploads: BTreeMap::new(),
            show_abandoned: false,
            local_hidden_posts: BTreeSet::new(),
            dismissed_reports: BTreeSet::new(),
            my_report_secrets: BTreeMap::new(),
            device_thread_id_salt: None,
            burn_salts: BTreeSet::new(),
            burned_owner_hashes: BTreeSet::new(),
            thread_last_seen: BTreeMap::new(),
            watched_threads: BTreeMap::new(),
            auto_watch_on_post: true,
            hidden_threads: BTreeSet::new(),
            author_identity_mode: IbAuthorIdentityMode::Persistent,
            show_spicy: false,
            show_nsfw: false,
            media_show_nsfw: false,
            unblur_nsfw_in_nsfw_boards: false,
            legacy_dir_probed_code_hash: None,
            popular_threads_filter: IbPopularThreadsFilter::WorksafeOnly,
            board_notify_modes: BTreeMap::new(),
            board_last_seen_activity: BTreeMap::new(),
            auto_renew_presidio_on_visit: true,
        }
    }
}

/// Compact subset of [`LocalIbPrefs`] synced E2E-encrypted inside `VaultPayloadV1`
/// (tied to the user's 24-word recovery phrase) so Imageboard ownership (`owner_seed`),
/// Safety Mod identity (`device_mod_seed`), favorites, aliases, and local filters
/// persist across devices and browser wipes!
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultIbPrefsV1 {
    #[serde(default)]
    pub view_mode: IbViewMode,
    #[serde(default)]
    pub favorites: BTreeSet<String>,
    #[serde(default)]
    pub favorites_lww: BTreeMap<String, (bool, u64)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub saved_boards: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub saved_boards_lww: BTreeMap<String, (bool, u64)>,
    #[serde(default)]
    pub hidden_boards: BTreeSet<String>,
    #[serde(default)]
    pub hidden_lww: BTreeMap<String, (bool, u64)>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub board_slugs: BTreeMap<String, String>,
    #[serde(default)]
    pub local_blocked_hashes: BTreeSet<String>,
    /// Only boards where this user holds `owner_seed` or `safety_mod_seed`.
    #[serde(default)]
    pub owned_boards: BTreeMap<String, LocalIbBoardRecord>,
    #[serde(default)]
    pub device_mod_seed: Option<[u8; 32]>,
    #[serde(default)]
    pub show_abandoned: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub burn_salts: BTreeSet<[u8; 32]>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub burned_owner_hashes: BTreeSet<[u8; 32]>,
}

#[cfg(target_arch = "wasm32")]
const IB_PREFS_STORAGE_KEY: &str = "fora-imageboards-beta-v1";

static IB_PREFS_LOADED: AtomicBool = AtomicBool::new(false);
/// Set when `save_ib_prefs` is called before `ib_prefs_v1` has finished loading
/// from `chat_delegate`, so the merged preferences are flushed cleanly once
/// `apply_persisted_ib_prefs` runs instead of overwriting delegate storage with
/// unloaded defaults.
static IB_PREFS_PENDING_PERSIST: AtomicBool = AtomicBool::new(false);
/// Reactive mirror of `IB_PREFS_LOADED` so Dioxus `use_effect` hooks wait for
/// persisted `LocalIbPrefs` from `chat_delegate` before baselining notifications.
pub static IB_PREFS_LOADED_SIGNAL: GlobalSignal<bool> = Global::new(|| false);
static IB_VIEW_MODE_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_MEDIA_OPEN_MODE_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_DIR_LAYOUT_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_POW_SIGNAL_ENGINE_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_SHOW_ABANDONED_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_AUTHOR_MODE_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_SHOW_SPICY_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_SHOW_NSFW_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_MEDIA_SHOW_NSFW_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_UNBLUR_NSFW_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_POPULAR_FILTER_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_SALT_RESET_TOUCHED: AtomicBool = AtomicBool::new(false);
static IB_AUTO_RENEW_TOUCHED: AtomicBool = AtomicBool::new(false);

pub static IB_PREFS: GlobalSignal<LocalIbPrefs> = Global::new(load_ib_prefs);
/// Transient in-memory cache of verified `(owner_founding, salt, fork_of)` board
/// parameters extracted from Freenet `ContractContainer::params()` when visiting an
/// unlisted/private board that is absent from `IB_DIRECTORY` and `known_boards`.
/// Kept in RAM only so opening an unlisted link never silently persists it until
/// the user explicitly clicks Save or Favorite.
pub static DISCOVERED_IB_BOARD_PARAMS: GlobalSignal<HashMap<[u8; 32], LocalIbBoardRecord>> =
    Global::new(HashMap::new);
/// Session-only Community PoW filter toggle (`true` by default on every reload,
/// matching `Show NSFW` / `Show Spicy` so a previous tap on "Show unfiltered directory"
/// never silently disables the filter seconds after startup when `chat_delegate` loads).
pub static IB_POW_SIGNAL_FILTER_ON: GlobalSignal<bool> = Global::new(|| true);
/// Dedicated view-mode signal (`Classic` / `Feed` / `Catalog`) decoupled from `IB_PREFS`
/// so switching tabs never re-renders top bar or re-triggers board/directory network effects.
/// Initialized independently from local storage so it never re-entrantly borrows `IB_PREFS`.
pub static IB_VIEW_MODE: GlobalSignal<IbViewMode> = Global::new(|| load_ib_prefs().view_mode);
pub static IB_DIRECTORY: GlobalSignal<IbDirectoryStateV1> = Global::new(IbDirectoryStateV1::default);
/// True once `IB_DIRECTORY` has completed at least one live fetch or received a
/// network update (prevents direct board/thread links from treating a public board
/// as unlisted during the brief cold-start window).
pub static IB_DIRECTORY_SYNCED: GlobalSignal<bool> = Global::new(|| false);
/// True while `fetch_beta_directory` is actively fetching the Imageboards directory.
pub static IB_DIRECTORY_LOADING: GlobalSignal<bool> = Global::new(|| false);
/// True while `fetch_beta_directory` is probing/importing legacy Imageboard directory generations.
pub static IB_DIRECTORY_MIGRATING: GlobalSignal<bool> = Global::new(|| false);
/// Count of individual Imageboard board/thread legacy carry-forward probes currently in flight.
pub static IB_ACTIVE_MIGRATIONS: GlobalSignal<usize> = Global::new(|| 0);
pub static IB_BOARDS: GlobalSignal<HashMap<[u8; 32], IbBoardStateV1>> = Global::new(HashMap::new);
pub static IB_THREADS: GlobalSignal<HashMap<[u8; 32], IbThreadStateV1>> =
    Global::new(HashMap::new);

pub fn is_ib_prefs_loaded() -> bool {
    IB_PREFS_LOADED.load(Ordering::SeqCst)
}

/// Compute the opaque salted burn digest for a board instance ID.
/// Prevents stale synced devices from resurrecting a destroyed `owner_seed`
/// without storing plaintext board IDs or any ownership proof in the Vault.
pub fn ib_burn_hash(salt: [u8; 32], board_instance: [u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"fora-ib-burn-v1");
    h.update(&salt);
    h.update(&board_instance);
    *h.finalize().as_bytes()
}

fn is_inst_burned(
    salts: &BTreeSet<[u8; 32]>,
    hashes: &BTreeSet<[u8; 32]>,
    inst: [u8; 32],
) -> bool {
    if salts.is_empty() || hashes.is_empty() {
        return false;
    }
    salts.iter().any(|s| hashes.contains(&ib_burn_hash(*s, inst)))
}

fn decode_b58_32(b58: &str) -> Option<[u8; 32]> {
    bs58::decode(b58)
        .into_vec()
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
}

fn is_b58_burned(salts: &BTreeSet<[u8; 32]>, hashes: &BTreeSet<[u8; 32]>, b58: &str) -> bool {
    decode_b58_32(b58).is_some_and(|inst| is_inst_burned(salts, hashes, inst))
}

pub fn is_ib_board_burned(prefs: &LocalIbPrefs, inst: [u8; 32]) -> bool {
    is_inst_burned(&prefs.burn_salts, &prefs.burned_owner_hashes, inst)
}

fn zeroize_board_record_secrets(rec: &mut LocalIbBoardRecord) {
    if let Some(ref mut s) = rec.owner_seed {
        for b in s.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        rec.owner_seed = None;
    }
    if let Some(ref mut s) = rec.safety_mod_seed {
        for b in s.iter_mut() {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        rec.safety_mod_seed = None;
    }
}

fn record_matches_burned(
    salts: &BTreeSet<[u8; 32]>,
    hashes: &BTreeSet<[u8; 32]>,
    key_b58: &str,
    rec: &LocalIbBoardRecord,
) -> bool {
    if is_b58_burned(salts, hashes, key_b58) || is_inst_burned(salts, hashes, rec.board_instance) {
        return true;
    }
    let cur = ib_board_instance_from_parts(rec.owner_founding, rec.salt, rec.fork_of);
    is_inst_burned(salts, hashes, cur)
}

/// Purge all plaintext references & secret seeds for any board matching `burned_owner_hashes`.
fn scrub_burned_boards_from_prefs(prefs: &mut LocalIbPrefs) -> bool {
    if prefs.burn_salts.is_empty() || prefs.burned_owner_hashes.is_empty() {
        return false;
    }
    let mut changed = false;
    let salts = prefs.burn_salts.clone();
    let hashes = prefs.burned_owner_hashes.clone();

    let burned_keys: Vec<String> = prefs
        .known_boards
        .iter()
        .filter(|(k, rec)| record_matches_burned(&salts, &hashes, k, rec))
        .map(|(k, _)| k.clone())
        .collect();
    for k in burned_keys {
        if let Some(mut rec) = prefs.known_boards.remove(&k) {
            zeroize_board_record_secrets(&mut rec);
            changed = true;
        }
    }
    let before_fav = prefs.favorites.len();
    prefs.favorites.retain(|k| !is_b58_burned(&salts, &hashes, k));
    if prefs.favorites.len() != before_fav {
        changed = true;
    }
    let before_fav_lww = prefs.favorites_lww.len();
    prefs
        .favorites_lww
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if prefs.favorites_lww.len() != before_fav_lww {
        changed = true;
    }
    let before_saved = prefs.saved_boards.len();
    prefs
        .saved_boards
        .retain(|k| !is_b58_burned(&salts, &hashes, k));
    if prefs.saved_boards.len() != before_saved {
        changed = true;
    }
    let before_saved_lww = prefs.saved_boards_lww.len();
    prefs
        .saved_boards_lww
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if prefs.saved_boards_lww.len() != before_saved_lww {
        changed = true;
    }
    let before_hid = prefs.hidden_boards.len();
    prefs
        .hidden_boards
        .retain(|k| !is_b58_burned(&salts, &hashes, k));
    if prefs.hidden_boards.len() != before_hid {
        changed = true;
    }
    let before_hid_lww = prefs.hidden_lww.len();
    prefs
        .hidden_lww
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if prefs.hidden_lww.len() != before_hid_lww {
        changed = true;
    }
    let before_al = prefs.aliases.len();
    prefs.aliases.retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if prefs.aliases.len() != before_al {
        changed = true;
    }
    let before_sl = prefs.board_slugs.len();
    prefs
        .board_slugs
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if prefs.board_slugs.len() != before_sl {
        changed = true;
    }
    changed
}

fn scrub_burned_boards_from_vault(v: &mut VaultIbPrefsV1) -> bool {
    if v.burn_salts.is_empty() || v.burned_owner_hashes.is_empty() {
        return false;
    }
    let mut changed = false;
    let salts = v.burn_salts.clone();
    let hashes = v.burned_owner_hashes.clone();

    let burned_keys: Vec<String> = v
        .owned_boards
        .iter()
        .filter(|(k, rec)| record_matches_burned(&salts, &hashes, k, rec))
        .map(|(k, _)| k.clone())
        .collect();
    for k in burned_keys {
        if let Some(mut rec) = v.owned_boards.remove(&k) {
            zeroize_board_record_secrets(&mut rec);
            changed = true;
        }
    }
    let before_fav = v.favorites.len();
    v.favorites.retain(|k| !is_b58_burned(&salts, &hashes, k));
    if v.favorites.len() != before_fav {
        changed = true;
    }
    let before_fav_lww = v.favorites_lww.len();
    v.favorites_lww
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if v.favorites_lww.len() != before_fav_lww {
        changed = true;
    }
    let before_saved = v.saved_boards.len();
    v.saved_boards
        .retain(|k| !is_b58_burned(&salts, &hashes, k));
    if v.saved_boards.len() != before_saved {
        changed = true;
    }
    let before_saved_lww = v.saved_boards_lww.len();
    v.saved_boards_lww
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if v.saved_boards_lww.len() != before_saved_lww {
        changed = true;
    }
    let before_hid = v.hidden_boards.len();
    v.hidden_boards.retain(|k| !is_b58_burned(&salts, &hashes, k));
    if v.hidden_boards.len() != before_hid {
        changed = true;
    }
    let before_hid_lww = v.hidden_lww.len();
    v.hidden_lww
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if v.hidden_lww.len() != before_hid_lww {
        changed = true;
    }
    let before_al = v.aliases.len();
    v.aliases.retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if v.aliases.len() != before_al {
        changed = true;
    }
    let before_sl = v.board_slugs.len();
    v.board_slugs
        .retain(|k, _| !is_b58_burned(&salts, &hashes, k));
    if v.board_slugs.len() != before_sl {
        changed = true;
    }
    changed
}

fn burn_and_forget_board_in_prefs(prefs: &mut LocalIbPrefs, board_instance: [u8; 32]) {
    let salt = match prefs.burn_salts.iter().next().copied() {
        Some(s) => s,
        None => {
            let s = random_32();
            prefs.burn_salts.insert(s);
            s
        }
    };
    let board_b58 = bs58::encode(board_instance).into_string();
    let mut instances_to_burn = vec![board_instance];
    for old_b58 in legacy_ids_for_board(prefs, &board_b58) {
        if let Some(old_inst) = decode_b58_32(&old_b58) {
            if !instances_to_burn.contains(&old_inst) {
                instances_to_burn.push(old_inst);
            }
        }
    }
    if let Some(rec) = prefs.known_boards.get(&board_b58) {
        let cur = ib_board_instance_from_parts(rec.owner_founding, rec.salt, rec.fork_of);
        if !instances_to_burn.contains(&cur) {
            instances_to_burn.push(cur);
        }
    }
    for inst in instances_to_burn {
        prefs.burned_owner_hashes.insert(ib_burn_hash(salt, inst));
    }
    let _ = scrub_burned_boards_from_prefs(prefs);
}

fn merge_board_record(cur: &mut LocalIbBoardRecord, incoming: &LocalIbBoardRecord) -> bool {
    let mut changed = false;
    if cur.owner_seed.is_none() && incoming.owner_seed.is_some() {
        cur.owner_seed = incoming.owner_seed;
        changed = true;
    }
    if cur.safety_mod_seed.is_none() && incoming.safety_mod_seed.is_some() {
        cur.safety_mod_seed = incoming.safety_mod_seed;
        changed = true;
    }
    if cur.fork_of.is_none() && incoming.fork_of.is_some() {
        cur.fork_of = incoming.fork_of;
        changed = true;
    }
    if cur.slug.is_none() && incoming.slug.is_some() {
        cur.slug = incoming.slug.clone();
        changed = true;
    }
    changed
}

fn set_lww_flag(
    set: &mut BTreeSet<String>,
    lww: &mut BTreeMap<String, (bool, u64)>,
    key: &str,
    active: bool,
    now: u64,
) {
    let prev_ts = lww.get(key).map(|(_, ts)| *ts).unwrap_or(0);
    let ts = now.max(prev_ts.saturating_add(1));
    lww.insert(key.to_string(), (active, ts));
    if active {
        set.insert(key.to_string());
    } else {
        set.remove(key);
    }
}

fn merge_lww_set(
    cur_set: &mut BTreeSet<String>,
    cur_lww: &mut BTreeMap<String, (bool, u64)>,
    inc_set: &BTreeSet<String>,
    inc_lww: &BTreeMap<String, (bool, u64)>,
) -> bool {
    let mut changed = false;
    for (k, &(inc_active, inc_ts)) in inc_lww {
        let take = match cur_lww.get(k) {
            Some(&(_, cur_ts)) => inc_ts > cur_ts,
            None => true,
        };
        if take {
            cur_lww.insert(k.clone(), (inc_active, inc_ts));
            if inc_active {
                cur_set.insert(k.clone());
            } else {
                cur_set.remove(k);
            }
            changed = true;
        }
    }
    // Legacy snapshots without LWW entries: only add if we do not already have
    // an explicit LWW decision (e.g. an unfavorite/unhide tombstone) for that ID.
    for k in inc_set {
        if cur_lww.contains_key(k) {
            continue;
        }
        if cur_set.insert(k.clone()) {
            changed = true;
        }
    }
    changed
}

/// Collect any legacy board IDs in `known_boards` (or `LEGACY_BOARD_INSTANCE_MAP`)
/// that map onto `target_b58` so unfavoriting / hiding cleans up legacy keys too.
fn legacy_ids_for_board(prefs: &LocalIbPrefs, target_b58: &str) -> Vec<String> {
    let Ok(decoded) = bs58::decode(target_b58).into_vec() else {
        return Vec::new();
    };
    let Ok(target_inst) = <[u8; 32]>::try_from(decoded) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (k, rec) in &prefs.known_boards {
        if k == target_b58 {
            continue;
        }
        let cur = ib_board_instance_from_parts(rec.owner_founding, rec.salt, rec.fork_of);
        if cur == target_inst || rec.board_instance == target_inst {
            out.push(k.clone());
        }
    }
    if let Ok(map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
        for (&old_inst, &cur_inst) in map.iter() {
            if cur_inst == target_inst && old_inst != target_inst {
                let old_b58 = bs58::encode(old_inst).into_string();
                if !out.contains(&old_b58) {
                    out.push(old_b58);
                }
            }
        }
    }
    out
}

/// Apply persisted `LocalIbPrefs` loaded from `chat_delegate` at startup,
/// merging non-destructively with any state already mutated in memory.
pub fn apply_persisted_ib_prefs(raw: Option<Vec<u8>>) {
    IB_PREFS_LOADED.store(true, Ordering::SeqCst);
    if !*IB_PREFS_LOADED_SIGNAL.peek() {
        *IB_PREFS_LOADED_SIGNAL.write() = true;
    }
    let pending_before_load = IB_PREFS_PENDING_PERSIST.swap(false, Ordering::SeqCst);
    let Some(bytes) = raw else {
        let should_persist =
            pending_before_load || IB_PREFS.peek().device_thread_id_salt.is_some();
        if should_persist {
            let snap = IB_PREFS.peek().clone();
            save_ib_prefs(&snap);
        }
        return;
    };
    let parsed = freenet_stdlib::prelude::serde_json::from_slice::<LocalIbPrefs>(&bytes)
        .ok()
        .or_else(|| fora_core::cbor_de::decode_slice::<LocalIbPrefs>(&bytes).ok());
    let Some(loaded) = parsed else {
        if pending_before_load {
            let snap = IB_PREFS.peek().clone();
            save_ib_prefs(&snap);
        }
        return;
    };
    let mut new_view_mode_to_sync: Option<IbViewMode> = None;
    let cur_view_mode_before = *IB_VIEW_MODE.peek();
    IB_PREFS.with_mut(|cur| {
        let mut needs_persist = pending_before_load;
        if cur.device_mod_seed.is_none() {
            cur.device_mod_seed = loaded.device_mod_seed;
        }
        if !IB_SALT_RESET_TOUCHED.load(Ordering::SeqCst) {
            if cur.device_thread_id_salt.is_none() {
                cur.device_thread_id_salt = loaded.device_thread_id_salt;
            } else if loaded.device_thread_id_salt.is_none() {
                needs_persist = true;
            }
        } else if loaded.device_thread_id_salt.is_some() {
            needs_persist = true;
        }
        if !IB_VIEW_MODE_TOUCHED.load(Ordering::SeqCst)
            && cur_view_mode_before == IbViewMode::default()
            && loaded.view_mode != IbViewMode::default()
        {
            cur.view_mode = loaded.view_mode;
            new_view_mode_to_sync = Some(loaded.view_mode);
        }
        if !IB_MEDIA_OPEN_MODE_TOUCHED.load(Ordering::SeqCst)
            && cur.media_open_mode == IbMediaOpenMode::default()
            && loaded.media_open_mode != IbMediaOpenMode::default()
        {
            cur.media_open_mode = loaded.media_open_mode;
        }
        if !IB_DIR_LAYOUT_TOUCHED.load(Ordering::SeqCst)
            && cur.dir_layout == IbDirLayout::default()
            && loaded.dir_layout != IbDirLayout::default()
        {
            cur.dir_layout = loaded.dir_layout;
        }
        // `pow_signal_filter` is session-only (always starts enabled on reload, like
        // Show NSFW / Show Spicy). Never let an older persisted `false` disable it;
        // self-heal stale persisted payloads back to `true`.
        if !loaded.pow_signal_filter {
            needs_persist = true;
        }
        cur.pow_signal_filter = true;
        if !IB_POW_SIGNAL_ENGINE_TOUCHED.load(Ordering::SeqCst)
            && cur.pow_signal_engine == crate::components::app::pow_signal_contract::PowSignalEngine::default()
            && loaded.pow_signal_engine != crate::components::app::pow_signal_contract::PowSignalEngine::default()
        {
            cur.pow_signal_engine = loaded.pow_signal_engine;
        }
        if !IB_SHOW_ABANDONED_TOUCHED.load(Ordering::SeqCst)
            && !cur.show_abandoned
            && loaded.show_abandoned
        {
            cur.show_abandoned = true;
        }
        if !IB_AUTHOR_MODE_TOUCHED.load(Ordering::SeqCst)
            && cur.author_identity_mode == IbAuthorIdentityMode::default()
            && loaded.author_identity_mode != IbAuthorIdentityMode::default()
        {
            cur.author_identity_mode = loaded.author_identity_mode;
        }
        if !IB_SHOW_SPICY_TOUCHED.load(Ordering::SeqCst) && !cur.show_spicy && loaded.show_spicy {
            cur.show_spicy = true;
        }
        if !IB_SHOW_NSFW_TOUCHED.load(Ordering::SeqCst) && !cur.show_nsfw && loaded.show_nsfw {
            cur.show_nsfw = true;
        }
        if !IB_MEDIA_SHOW_NSFW_TOUCHED.load(Ordering::SeqCst)
            && !cur.media_show_nsfw
            && loaded.media_show_nsfw
        {
            cur.media_show_nsfw = true;
        }
        if !IB_UNBLUR_NSFW_TOUCHED.load(Ordering::SeqCst)
            && !cur.unblur_nsfw_in_nsfw_boards
            && loaded.unblur_nsfw_in_nsfw_boards
        {
            cur.unblur_nsfw_in_nsfw_boards = true;
        }
        if cur.legacy_dir_probed_code_hash.is_none()
            && loaded.legacy_dir_probed_code_hash.is_some()
        {
            cur.legacy_dir_probed_code_hash = loaded.legacy_dir_probed_code_hash.clone();
        }
        if !IB_POPULAR_FILTER_TOUCHED.load(Ordering::SeqCst)
            && cur.popular_threads_filter == IbPopularThreadsFilter::WorksafeOnly
            && loaded.popular_threads_filter != IbPopularThreadsFilter::WorksafeOnly
        {
            cur.popular_threads_filter = loaded.popular_threads_filter;
        }
        merge_lww_set(
            &mut cur.favorites,
            &mut cur.favorites_lww,
            &loaded.favorites,
            &loaded.favorites_lww,
        );
        merge_lww_set(
            &mut cur.saved_boards,
            &mut cur.saved_boards_lww,
            &loaded.saved_boards,
            &loaded.saved_boards_lww,
        );
        merge_lww_set(
            &mut cur.hidden_boards,
            &mut cur.hidden_lww,
            &loaded.hidden_boards,
            &loaded.hidden_lww,
        );
        for (k, v) in loaded.aliases {
            cur.aliases.entry(k).or_insert(v);
        }
        for (k, v) in loaded.board_slugs {
            cur.board_slugs.entry(k).or_insert(v);
        }
        for h in loaded.local_blocked_hashes {
            cur.local_blocked_hashes.insert(h);
        }
        for (k, rec) in loaded.known_boards {
            if let Some(existing) = cur.known_boards.get_mut(&k) {
                merge_board_record(existing, &rec);
            } else {
                cur.known_boards.insert(k, rec);
            }
        }
        for (k, rec) in loaded.recent_media_uploads {
            cur.recent_media_uploads.entry(k).or_insert(rec);
        }
        for pid in loaded.local_hidden_posts {
            cur.local_hidden_posts.insert(pid);
        }
        for rid in loaded.dismissed_reports {
            cur.dismissed_reports.insert(rid);
        }
        for (pid, secrets) in loaded.my_report_secrets {
            let entry = cur.my_report_secrets.entry(pid).or_default();
            for pair in secrets {
                if !entry.contains(&pair) {
                    entry.push(pair);
                }
            }
        }
        for s in loaded.burn_salts {
            cur.burn_salts.insert(s);
        }
        for h in loaded.burned_owner_hashes {
            cur.burned_owner_hashes.insert(h);
        }
        for (tid, (cnt, ts)) in loaded.thread_last_seen {
            let entry = cur.thread_last_seen.entry(tid).or_insert((cnt, ts));
            if cnt > entry.0 || ts > entry.1 {
                entry.0 = entry.0.max(cnt);
                entry.1 = entry.1.max(ts);
            }
        }
        cap_thread_last_seen(&mut cur.thread_last_seen);
        for (tid, w) in loaded.watched_threads {
            cur.watched_threads
                .entry(tid)
                .and_modify(|existing| {
                    existing.last_seen_replies =
                        existing.last_seen_replies.max(w.last_seen_replies);
                    if existing.title.is_empty() && !w.title.is_empty() {
                        existing.title = w.title.clone();
                    }
                    existing.is_nsfw = existing.is_nsfw || w.is_nsfw;
                })
                .or_insert(w);
        }
        cap_watched_threads(&mut cur.watched_threads);
        cur.auto_watch_on_post = loaded.auto_watch_on_post;
        for tid in loaded.hidden_threads {
            cur.hidden_threads.insert(tid);
        }
        while cur.hidden_threads.len() > MAX_HIDDEN_IB_THREADS {
            if let Some(first) = cur.hidden_threads.iter().next().cloned() {
                cur.hidden_threads.remove(&first);
            } else {
                break;
            }
        }
        for (bid, mode) in loaded.board_notify_modes {
            cur.board_notify_modes.entry(bid).or_insert(mode);
        }
        for (bid, ts) in loaded.board_last_seen_activity {
            cur.board_last_seen_activity
                .entry(bid)
                .and_modify(|v| *v = (*v).max(ts))
                .or_insert(ts);
        }
        if !IB_AUTO_RENEW_TOUCHED.load(Ordering::SeqCst) {
            cur.auto_renew_presidio_on_visit = loaded.auto_renew_presidio_on_visit;
        }
        let scrubbed = scrub_burned_boards_from_prefs(cur);
        if migrate_ib_prefs_records_to_current_wasm(cur) || scrubbed || needs_persist {
            save_ib_prefs(cur);
        }
    });
    if let Some(vm) = new_view_mode_to_sync {
        *IB_VIEW_MODE.write() = vm;
    }
}

/// Snapshot owned board seeds, Safety Mod identity, and user preferences for
/// E2E-encrypted sync inside `VaultPayloadV1`.
pub fn snapshot_ib_prefs_for_vault() -> Option<VaultIbPrefsV1> {
    let p = IB_PREFS.peek();
    let owned_boards: BTreeMap<String, LocalIbBoardRecord> = p
        .known_boards
        .iter()
        .filter(|(_, r)| r.owner_seed.is_some() || r.safety_mod_seed.is_some())
        .map(|(k, r)| (k.clone(), r.clone()))
        .collect();
    let cur_view_mode = *IB_VIEW_MODE.peek();
    if owned_boards.is_empty()
        && p.device_mod_seed.is_none()
        && p.favorites.is_empty()
        && p.favorites_lww.is_empty()
        && p.saved_boards.is_empty()
        && p.saved_boards_lww.is_empty()
        && p.hidden_boards.is_empty()
        && p.hidden_lww.is_empty()
        && p.aliases.is_empty()
        && p.board_slugs.is_empty()
        && p.local_blocked_hashes.is_empty()
        && p.burn_salts.is_empty()
        && p.burned_owner_hashes.is_empty()
        && !p.show_abandoned
        && cur_view_mode == IbViewMode::default()
    {
        return None;
    }
    let mut snap = VaultIbPrefsV1 {
        view_mode: cur_view_mode,
        favorites: p.favorites.clone(),
        favorites_lww: p.favorites_lww.clone(),
        saved_boards: p.saved_boards.clone(),
        saved_boards_lww: p.saved_boards_lww.clone(),
        hidden_boards: p.hidden_boards.clone(),
        hidden_lww: p.hidden_lww.clone(),
        aliases: p.aliases.clone(),
        board_slugs: p.board_slugs.clone(),
        local_blocked_hashes: p.local_blocked_hashes.clone(),
        owned_boards,
        device_mod_seed: p.device_mod_seed,
        show_abandoned: p.show_abandoned,
        burn_salts: p.burn_salts.clone(),
        burned_owner_hashes: p.burned_owner_hashes.clone(),
    };
    let _ = scrub_burned_boards_from_vault(&mut snap);
    Some(snap)
}

/// Pure CRDT merge of local and remote [`VaultIbPrefsV1`], preserving every
/// `owner_seed` and `safety_mod_seed` from both devices while honoring LWW
/// unfavorite / unhide tombstones.
pub fn merge_vault_ib_prefs(
    local: Option<&VaultIbPrefsV1>,
    remote: Option<&VaultIbPrefsV1>,
) -> Option<VaultIbPrefsV1> {
    match (local, remote) {
        (None, None) => None,
        (Some(l), None) => Some(l.clone()),
        (None, Some(r)) => Some(r.clone()),
        (Some(l), Some(r)) => {
            let mut out = l.clone();
            if out.device_mod_seed.is_none() {
                out.device_mod_seed = r.device_mod_seed;
            }
            // Note: `view_mode` and `show_abandoned` are strictly device-local UI preferences
            // persisted in `chat_delegate` so switching back to Classic / hiding abandoned boards
            // is never snapped back by an older remote Vault snapshot.
            merge_lww_set(
                &mut out.favorites,
                &mut out.favorites_lww,
                &r.favorites,
                &r.favorites_lww,
            );
            merge_lww_set(
                &mut out.saved_boards,
                &mut out.saved_boards_lww,
                &r.saved_boards,
                &r.saved_boards_lww,
            );
            merge_lww_set(
                &mut out.hidden_boards,
                &mut out.hidden_lww,
                &r.hidden_boards,
                &r.hidden_lww,
            );
            for (k, v) in &r.aliases {
                out.aliases.entry(k.clone()).or_insert_with(|| v.clone());
            }
            for (k, v) in &r.board_slugs {
                out.board_slugs.entry(k.clone()).or_insert_with(|| v.clone());
            }
            for h in &r.local_blocked_hashes {
                out.local_blocked_hashes.insert(h.clone());
            }
            for (k, rec) in &r.owned_boards {
                if let Some(existing) = out.owned_boards.get_mut(k) {
                    merge_board_record(existing, rec);
                } else {
                    out.owned_boards.insert(k.clone(), rec.clone());
                }
            }
            for s in &r.burn_salts {
                out.burn_salts.insert(*s);
            }
            for h in &r.burned_owner_hashes {
                out.burned_owner_hashes.insert(*h);
            }
            let _ = scrub_burned_boards_from_vault(&mut out);
            Some(out)
        }
    }
}

/// Merge decrypted Imageboards keys & preferences from the Personal Encrypted Vault
/// into local `IB_PREFS` and persist to `chat_delegate`.
pub fn merge_ib_prefs_from_vault(remote: Option<&VaultIbPrefsV1>) -> bool {
    let Some(r) = remote else {
        return false;
    };
    let mut changed = false;
    IB_PREFS.with_mut(|cur| {
        if cur.device_mod_seed.is_none() && r.device_mod_seed.is_some() {
            cur.device_mod_seed = r.device_mod_seed;
            changed = true;
        }
        // Keep `view_mode` and `show_abandoned` strictly device-local so remote
        // Vault sync never reverts the active layout or filter toggle.
        if merge_lww_set(
            &mut cur.favorites,
            &mut cur.favorites_lww,
            &r.favorites,
            &r.favorites_lww,
        ) {
            changed = true;
        }
        if merge_lww_set(
            &mut cur.saved_boards,
            &mut cur.saved_boards_lww,
            &r.saved_boards,
            &r.saved_boards_lww,
        ) {
            changed = true;
        }
        if merge_lww_set(
            &mut cur.hidden_boards,
            &mut cur.hidden_lww,
            &r.hidden_boards,
            &r.hidden_lww,
        ) {
            changed = true;
        }
        for (k, v) in &r.aliases {
            if !cur.aliases.contains_key(k) {
                cur.aliases.insert(k.clone(), v.clone());
                changed = true;
            }
        }
        for (k, v) in &r.board_slugs {
            if !cur.board_slugs.contains_key(k) {
                cur.board_slugs.insert(k.clone(), v.clone());
                changed = true;
            }
        }
        for h in &r.local_blocked_hashes {
            if cur.local_blocked_hashes.insert(h.clone()) {
                changed = true;
            }
        }
        for (k, rec) in &r.owned_boards {
            if let Some(existing) = cur.known_boards.get_mut(k) {
                if merge_board_record(existing, rec) {
                    changed = true;
                }
            } else {
                cur.known_boards.insert(k.clone(), rec.clone());
                changed = true;
            }
        }
        for s in &r.burn_salts {
            if cur.burn_salts.insert(*s) {
                changed = true;
            }
        }
        for h in &r.burned_owner_hashes {
            if cur.burned_owner_hashes.insert(*h) {
                changed = true;
            }
        }
        if scrub_burned_boards_from_prefs(cur) {
            changed = true;
        }
        if migrate_ib_prefs_records_to_current_wasm(cur) {
            changed = true;
        }
        if changed {
            save_ib_prefs(cur);
        }
    });
    changed
}

/// Maps legacy (pre-v2) board instance IDs to their live current-WASM `board_instance` IDs
/// so existing bookmarks, favorites, and `#/ib/<legacy_id>` links resolve seamlessly.
static LEGACY_BOARD_INSTANCE_MAP: LazyLock<Mutex<HashMap<[u8; 32], [u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static LEGACY_DIR_PROBED: AtomicBool = AtomicBool::new(false);
static LEGACY_BOARD_PROBED: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static LEGACY_THREAD_PROBED: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// In-flight deduplication and short cooldown timestamps so rapid navigation between
/// `/#/ib`, `/#/ib/:id`, and `/explore` never floods the WebSocket with duplicate GETs
/// (live updates already stream in via `subscribe: true`).
static BETA_DIR_FETCH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static LAST_BETA_DIR_FETCH_MS: LazyLock<Mutex<u64>> = LazyLock::new(|| Mutex::new(0));
static IN_FLIGHT_IB_BOARD_FETCH: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static LAST_IB_BOARD_FETCH_MS: LazyLock<Mutex<HashMap<[u8; 32], u64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
const BETA_DIR_FETCH_COOLDOWN_MS: u64 = 20_000;
const IB_BOARD_FETCH_COOLDOWN_MS: u64 = 15_000;

/// Maximum recently visited (non-pinned, non-watched, non-active) Imageboard
/// boards kept subscribed on the Freenet node simultaneously.
pub const MAX_RECENT_IB_BOARD_SUBSCRIPTIONS: usize = 8;
/// Maximum recently visited (non-watched, non-active) Imageboard threads kept
/// subscribed on the Freenet node simultaneously.
pub const MAX_RECENT_IB_THREAD_SUBSCRIPTIONS: usize = 12;

/// Board subscriptions tracked for LRU eviction: `board_inst -> last_used_ms`.
static IB_SUBSCRIBED_BOARDS: LazyLock<Mutex<HashMap<[u8; 32], u64>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
/// Thread subscriptions tracked for LRU eviction:
/// `thread_inst -> (board_inst, thread_id, last_used_ms)`.
static IB_SUBSCRIBED_THREADS: LazyLock<Mutex<HashMap<[u8; 32], ([u8; 32], [u8; 32], u64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
/// Currently open Imageboard route `(board_inst, thread_id)` so active views are
/// never evicted by the subscription LRU.
static ACTIVE_IB_ROUTE: LazyLock<Mutex<(Option<[u8; 32]>, Option<[u8; 32]>)>> =
    LazyLock::new(|| Mutex::new((None, None)));

/// Reset Imageboard subscription LRU trackers and fetch cooldowns on WebSocket
/// disconnect/reconnect so subsequent visits cleanly re-subscribe.
pub fn clear_ib_subscription_tracking_on_disconnect() {
    if let Ok(mut m) = IB_SUBSCRIBED_BOARDS.lock() {
        m.clear();
    }
    if let Ok(mut m) = IB_SUBSCRIBED_THREADS.lock() {
        m.clear();
    }
    if let Ok(mut m) = LAST_IB_BOARD_FETCH_MS.lock() {
        m.clear();
    }
}

fn is_ib_board_nsfw_peek(board_inst: [u8; 32]) -> bool {
    let cur_inst = resolve_current_board_instance(board_inst);
    if let Some(st) = IB_BOARDS.peek().get(&cur_inst) {
        return st.config.content_rating == fora_imageboard_core::ContentRatingV2::Nsfw;
    }
    if let Some(entry) = IB_DIRECTORY.peek().entries.get(&cur_inst) {
        return entry.content_rating == fora_imageboard_core::ContentRatingV2::Nsfw;
    }
    IB_PREFS.peek().watched_threads.values().any(|w| {
        w.is_nsfw
            && decode_b58_32(&w.board_id)
                .map(resolve_current_board_instance)
                == Some(cur_inst)
    })
}

fn unsubscribe_ib_board_instances(board_insts: Vec<[u8; 32]>) {
    if board_insts.is_empty() {
        return;
    }
    if let Ok(mut m) = IB_SUBSCRIBED_BOARDS.lock() {
        for inst in &board_insts {
            m.remove(inst);
        }
    }
    if let Ok(mut m) = LAST_IB_BOARD_FETCH_MS.lock() {
        for inst in &board_insts {
            m.remove(inst);
        }
    }
    crate::components::app::unsubscribe::request_unsubscribe_many(
        "ib_board",
        board_insts.into_iter().map(ContractInstanceId::new),
    );
}

fn unsubscribe_ib_thread_instances(thread_insts: Vec<[u8; 32]>) {
    if thread_insts.is_empty() {
        return;
    }
    if let Ok(mut m) = IB_SUBSCRIBED_THREADS.lock() {
        for inst in &thread_insts {
            m.remove(inst);
        }
    }
    crate::components::app::unsubscribe::request_unsubscribe_many(
        "ib_thread",
        thread_insts.into_iter().map(ContractInstanceId::new),
    );
}

fn find_ib_thread_instances_for_tids(
    tids: &HashSet<[u8; 32]>,
    skip_tid: Option<[u8; 32]>,
) -> Vec<[u8; 32]> {
    if tids.is_empty() {
        return Vec::new();
    }
    let mut out: HashSet<[u8; 32]> = HashSet::new();
    if let Ok(m) = IB_SUBSCRIBED_THREADS.lock() {
        for (&t_inst, &(_, tid, _)) in m.iter() {
            if tids.contains(&tid) && skip_tid != Some(tid) {
                out.insert(t_inst);
            }
        }
    }
    for (&t_inst, ts) in IB_THREADS.peek().iter() {
        if let Some(tid) = ts.op.as_ref().map(|p| p.post_id) {
            if tids.contains(&tid) && skip_tid != Some(tid) {
                out.insert(t_inst);
            }
        }
    }
    out.into_iter().collect()
}

fn find_ib_thread_instances_for_board(
    board_inst: [u8; 32],
    skip_watched: bool,
) -> Vec<[u8; 32]> {
    let cur_board = resolve_current_board_instance(board_inst);
    let watched_tids: HashSet<[u8; 32]> = if skip_watched {
        IB_PREFS
            .peek()
            .watched_threads
            .keys()
            .filter_map(|k| decode_b58_32(k))
            .collect()
    } else {
        HashSet::new()
    };
    let mut out: HashSet<[u8; 32]> = HashSet::new();
    if let Ok(m) = IB_SUBSCRIBED_THREADS.lock() {
        for (&t_inst, &(b_inst, tid, _)) in m.iter() {
            if resolve_current_board_instance(b_inst) == cur_board
                && (!skip_watched || !watched_tids.contains(&tid))
            {
                out.insert(t_inst);
            }
        }
    }
    for (&t_inst, ts) in IB_THREADS.peek().iter() {
        let tid_opt = ts.op.as_ref().map(|p| p.post_id);
        if resolve_current_board_instance(ts.board_scope) == cur_board
            && (!skip_watched || tid_opt.is_none_or(|tid| !watched_tids.contains(&tid)))
        {
            out.insert(t_inst);
        }
    }
    out.into_iter().collect()
}

fn evict_excess_ib_board_subscriptions(protect_board: Option<[u8; 32]>) {
    let active_board = ACTIVE_IB_ROUTE.lock().ok().and_then(|r| r.0);
    let prefs = IB_PREFS.peek().clone();
    let mut protected: HashSet<[u8; 32]> = HashSet::new();
    if let Some(b) = protect_board {
        protected.insert(resolve_current_board_instance(b));
    }
    if let Some(b) = active_board {
        protected.insert(resolve_current_board_instance(b));
    }
    for fav in &prefs.favorites {
        if let Some(inst) = decode_b58_32(fav) {
            let cur = resolve_current_board_instance(inst);
            if prefs.show_nsfw || !is_ib_board_nsfw_peek(cur) {
                protected.insert(cur);
            }
        }
    }
    for w in prefs.watched_threads.values() {
        if let Some(inst) = decode_b58_32(&w.board_id) {
            let cur = resolve_current_board_instance(inst);
            if prefs.show_nsfw || (!w.is_nsfw && !is_ib_board_nsfw_peek(cur)) {
                protected.insert(cur);
            }
        }
    }

    let evicted: Vec<[u8; 32]> = {
        let Ok(m) = IB_SUBSCRIBED_BOARDS.lock() else {
            return;
        };
        let mut candidates: Vec<([u8; 32], u64)> = m
            .iter()
            .filter(|(inst, _)| !protected.contains(*inst))
            .map(|(&inst, &ts)| (inst, ts))
            .collect();
        if candidates.len() <= MAX_RECENT_IB_BOARD_SUBSCRIPTIONS {
            return;
        }
        candidates.sort_by_key(|(_, ts)| *ts);
        let overflow = candidates.len() - MAX_RECENT_IB_BOARD_SUBSCRIPTIONS;
        candidates.into_iter().take(overflow).map(|(inst, _)| inst).collect()
    };
    unsubscribe_ib_board_instances(evicted);
}

fn evict_excess_ib_thread_subscriptions(protect_tid: Option<[u8; 32]>) {
    let active_tid = ACTIVE_IB_ROUTE.lock().ok().and_then(|r| r.1);
    let prefs = IB_PREFS.peek().clone();
    let mut protected_tids: HashSet<[u8; 32]> = HashSet::new();
    if let Some(t) = protect_tid {
        protected_tids.insert(t);
    }
    if let Some(t) = active_tid {
        protected_tids.insert(t);
    }
    for (tid_b58, w) in &prefs.watched_threads {
        if let Some(tid) = decode_b58_32(tid_b58) {
            let board_nsfw = w.is_nsfw
                || decode_b58_32(&w.board_id).is_some_and(is_ib_board_nsfw_peek);
            if prefs.show_nsfw || !board_nsfw {
                protected_tids.insert(tid);
            }
        }
    }

    let evicted: Vec<[u8; 32]> = {
        let Ok(m) = IB_SUBSCRIBED_THREADS.lock() else {
            return;
        };
        let mut candidates: Vec<([u8; 32], u64)> = m
            .iter()
            .filter(|(_, (_, tid, _))| !protected_tids.contains(tid))
            .map(|(&t_inst, &(_, _, ts))| (t_inst, ts))
            .collect();
        if candidates.len() <= MAX_RECENT_IB_THREAD_SUBSCRIPTIONS {
            return;
        }
        candidates.sort_by_key(|(_, ts)| *ts);
        let overflow = candidates.len() - MAX_RECENT_IB_THREAD_SUBSCRIPTIONS;
        candidates.into_iter().take(overflow).map(|(inst, _)| inst).collect()
    };
    unsubscribe_ib_thread_instances(evicted);
}

fn note_ib_board_subscribed(board_inst: [u8; 32]) {
    let cur = resolve_current_board_instance(board_inst);
    if let Ok(mut m) = IB_SUBSCRIBED_BOARDS.lock() {
        m.insert(cur, now_ms());
    }
    evict_excess_ib_board_subscriptions(Some(cur));
}

fn note_ib_thread_subscribed(board_inst: [u8; 32], thread_id: [u8; 32], thread_inst: [u8; 32]) {
    let cur_board = resolve_current_board_instance(board_inst);
    if let Ok(mut m) = IB_SUBSCRIBED_THREADS.lock() {
        m.insert(thread_inst, (cur_board, thread_id, now_ms()));
    }
    evict_excess_ib_thread_subscriptions(Some(thread_id));
}

/// Record the currently active Imageboard route (`#/ib`, `#/ib/:board`, or
/// `#/ib/:board/thread/:tid`) and enforce Imageboard subscription LRU caps.
pub fn set_active_ib_route(board_inst: Option<[u8; 32]>, thread_id: Option<[u8; 32]>) {
    let norm_board = board_inst.map(resolve_current_board_instance);
    if let Ok(mut r) = ACTIVE_IB_ROUTE.lock() {
        *r = (norm_board, thread_id);
    }
    let ts = now_ms();
    if let Some(b) = norm_board {
        if let Ok(mut m) = IB_SUBSCRIBED_BOARDS.lock() {
            if let Some(entry) = m.get_mut(&b) {
                *entry = ts;
            }
        }
    }
    if let Some(tid) = thread_id {
        if let Ok(mut m) = IB_SUBSCRIBED_THREADS.lock() {
            for (_, (_, t, last_used)) in m.iter_mut() {
                if *t == tid {
                    *last_used = ts;
                }
            }
        }
    }
    evict_excess_ib_board_subscriptions(norm_board);
    evict_excess_ib_thread_subscriptions(thread_id);
}

/// Clear `ACTIVE_IB_ROUTE` when an Imageboard view unmounts, only if no newer
/// Imageboard view has already replaced it.
pub fn clear_active_ib_route_if_matches(
    board_inst: Option<[u8; 32]>,
    thread_id: Option<[u8; 32]>,
) {
    let norm_board = board_inst.map(resolve_current_board_instance);
    let cleared = if let Ok(mut r) = ACTIVE_IB_ROUTE.lock() {
        if *r == (norm_board, thread_id) {
            *r = (None, None);
            true
        } else {
            false
        }
    } else {
        false
    };
    if cleared {
        evict_excess_ib_board_subscriptions(None);
        evict_excess_ib_thread_subscriptions(None);
    }
}

fn unsubscribe_all_nsfw_ib_subscriptions() {
    let prefs = IB_PREFS.peek().clone();
    let nsfw_watched_tids: HashSet<[u8; 32]> = prefs
        .watched_threads
        .iter()
        .filter(|(_, w)| w.is_nsfw || decode_b58_32(&w.board_id).is_some_and(is_ib_board_nsfw_peek))
        .filter_map(|(k, _)| decode_b58_32(k))
        .collect();

    let nsfw_boards: Vec<[u8; 32]> = IB_SUBSCRIBED_BOARDS
        .lock()
        .ok()
        .map(|m| {
            m.keys()
                .copied()
                .filter(|&inst| is_ib_board_nsfw_peek(inst))
                .collect()
        })
        .unwrap_or_default();

    let mut nsfw_threads: HashSet<[u8; 32]> = HashSet::new();
    if let Ok(m) = IB_SUBSCRIBED_THREADS.lock() {
        for (&t_inst, &(b_inst, tid, _)) in m.iter() {
            if is_ib_board_nsfw_peek(b_inst) || nsfw_watched_tids.contains(&tid) {
                nsfw_threads.insert(t_inst);
            }
        }
    }
    for (&t_inst, ts) in IB_THREADS.peek().iter() {
        let tid_nsfw = ts
            .op
            .as_ref()
            .is_some_and(|p| nsfw_watched_tids.contains(&p.post_id));
        if is_ib_board_nsfw_peek(ts.board_scope) || tid_nsfw {
            nsfw_threads.insert(t_inst);
        }
    }

    unsubscribe_ib_board_instances(nsfw_boards);
    unsubscribe_ib_thread_instances(nsfw_threads.into_iter().collect());
}

#[cfg(all(target_arch = "wasm32", not(feature = "no-sync")))]
fn resubscribe_watched_nsfw_threads() {
    let targets: Vec<([u8; 32], [u8; 32])> = IB_PREFS
        .peek()
        .watched_threads
        .iter()
        .filter(|(_, w)| w.is_nsfw || decode_b58_32(&w.board_id).is_some_and(is_ib_board_nsfw_peek))
        .filter_map(|(tid_b58, w)| {
            let b_inst = resolve_current_board_instance(decode_b58_32(&w.board_id)?);
            let tid = decode_b58_32(tid_b58)?;
            Some((b_inst, tid))
        })
        .collect();
    if targets.is_empty() {
        return;
    }
    crate::util::safe_spawn_local(async move {
        let mut seen_boards: HashSet<[u8; 32]> = HashSet::new();
        for (b_inst, tid) in targets {
            if !IB_PREFS.peek().show_nsfw {
                break;
            }
            if seen_boards.insert(b_inst) {
                let _ = fetch_ib_board_with_migration(b_inst, true).await;
            }
            let _ = fetch_ib_thread_with_migration(b_inst, tid, true).await;
        }
    });
}

#[cfg(not(all(target_arch = "wasm32", not(feature = "no-sync"))))]
fn resubscribe_watched_nsfw_threads() {}

pub fn ib_board_instance_from_parts(
    owner_founding: [u8; 32],
    salt: [u8; 16],
    fork_of: Option<[u8; 32]>,
) -> [u8; 32] {
    ib_instance_bytes(&ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding,
        salt,
        fork_of,
    })
}

pub fn ib_instance_bytes_for_code_hash(code_hash: [u8; 32], params: &ImageboardParamsV1) -> [u8; 32] {
    let key = contract_key_from_code_hash(code_hash, &to_cbor_vec(params));
    key.id()
        .as_bytes()
        .try_into()
        .expect("32-byte contract instance id")
}

/// If `inst` is a legacy v1 board ID recorded in `LEGACY_BOARD_INSTANCE_MAP` or `known_boards`,
/// return its current v2 `board_instance`; otherwise return `inst` unchanged.
pub fn resolve_current_board_instance(inst: [u8; 32]) -> [u8; 32] {
    if let Ok(map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
        if let Some(&cur) = map.get(&inst) {
            return cur;
        }
    }
    let b58 = bs58::encode(inst).into_string();
    if let Some(rec) = IB_PREFS.peek().known_boards.get(&b58) {
        let cur = ib_board_instance_from_parts(rec.owner_founding, rec.salt, rec.fork_of);
        if cur != inst {
            if let Ok(mut map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
                map.insert(inst, cur);
            }
            return cur;
        }
    }
    inst
}

/// Remap any `known_boards`, `favorites`, `hidden_boards`, and `aliases` saved under
/// a legacy Imageboard WASM `board_instance` onto the active WASM `board_instance`
/// (while preserving `owner_seed` and recording `legacy_id -> current_id`).
fn migrate_ib_prefs_records_to_current_wasm(prefs: &mut LocalIbPrefs) -> bool {
    let mut changed = false;
    let snapshot: Vec<(String, LocalIbBoardRecord)> = prefs
        .known_boards
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (old_b58, rec) in snapshot {
        let cur_inst = ib_board_instance_from_parts(rec.owner_founding, rec.salt, rec.fork_of);
        if cur_inst == rec.board_instance {
            continue;
        }
        let cur_b58 = bs58::encode(cur_inst).into_string();
        if let Ok(mut map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
            map.insert(rec.board_instance, cur_inst);
        }
        let migrated_rec = LocalIbBoardRecord {
            board_instance: cur_inst,
            owner_founding: rec.owner_founding,
            salt: rec.salt,
            fork_of: rec.fork_of,
            owner_seed: rec.owner_seed,
            safety_mod_seed: rec.safety_mod_seed,
            slug: rec.slug.clone(),
        };
        if let Some(existing) = prefs.known_boards.get_mut(&cur_b58) {
            if merge_board_record(existing, &migrated_rec) {
                changed = true;
            }
        } else {
            prefs.known_boards.insert(cur_b58.clone(), migrated_rec);
            changed = true;
        }
        // Migrate favorites/hidden from `old_b58` -> `cur_b58` AND remove `old_b58`
        // so unfavoriting/unhiding `cur_b58` is never resurrected by a stale legacy ID.
        if let Some(&(old_active, old_ts)) = prefs.favorites_lww.get(&old_b58) {
            let take = match prefs.favorites_lww.get(&cur_b58) {
                Some(&(_, cur_ts)) => old_ts > cur_ts,
                None => true,
            };
            if take {
                prefs.favorites_lww.insert(cur_b58.clone(), (old_active, old_ts));
                if old_active {
                    prefs.favorites.insert(cur_b58.clone());
                } else {
                    prefs.favorites.remove(&cur_b58);
                }
                changed = true;
            }
        }
        if prefs.favorites.remove(&old_b58) {
            if !prefs.favorites_lww.contains_key(&cur_b58) {
                prefs.favorites.insert(cur_b58.clone());
            }
            changed = true;
        }
        if let Some(old_mode) = prefs.board_notify_modes.remove(&old_b58) {
            prefs.board_notify_modes.entry(cur_b58.clone()).or_insert(old_mode);
            changed = true;
        }
        if let Some(old_ts) = prefs.board_last_seen_activity.remove(&old_b58) {
            prefs
                .board_last_seen_activity
                .entry(cur_b58.clone())
                .and_modify(|v| *v = (*v).max(old_ts))
                .or_insert(old_ts);
            changed = true;
        }

        if let Some(&(old_active, old_ts)) = prefs.saved_boards_lww.get(&old_b58) {
            let take = match prefs.saved_boards_lww.get(&cur_b58) {
                Some(&(_, cur_ts)) => old_ts > cur_ts,
                None => true,
            };
            if take {
                prefs
                    .saved_boards_lww
                    .insert(cur_b58.clone(), (old_active, old_ts));
                if old_active {
                    prefs.saved_boards.insert(cur_b58.clone());
                } else {
                    prefs.saved_boards.remove(&cur_b58);
                }
                changed = true;
            }
        }
        if prefs.saved_boards.remove(&old_b58) {
            if !prefs.saved_boards_lww.contains_key(&cur_b58) {
                prefs.saved_boards.insert(cur_b58.clone());
            }
            changed = true;
        }

        if let Some(&(old_active, old_ts)) = prefs.hidden_lww.get(&old_b58) {
            let take = match prefs.hidden_lww.get(&cur_b58) {
                Some(&(_, cur_ts)) => old_ts > cur_ts,
                None => true,
            };
            if take {
                prefs.hidden_lww.insert(cur_b58.clone(), (old_active, old_ts));
                if old_active {
                    prefs.hidden_boards.insert(cur_b58.clone());
                } else {
                    prefs.hidden_boards.remove(&cur_b58);
                }
                changed = true;
            }
        }
        if prefs.hidden_boards.remove(&old_b58) {
            if !prefs.hidden_lww.contains_key(&cur_b58) {
                prefs.hidden_boards.insert(cur_b58.clone());
            }
            changed = true;
        }
        if let Some(alias) = prefs.aliases.get(&old_b58).cloned() {
            if !prefs.aliases.contains_key(&cur_b58) {
                prefs.aliases.insert(cur_b58.clone(), alias);
                changed = true;
            }
        }
        if let Some(slug) = prefs.board_slugs.get(&old_b58).cloned() {
            if !prefs.board_slugs.contains_key(&cur_b58) {
                prefs.board_slugs.insert(cur_b58.clone(), slug);
                changed = true;
            }
        }
    }
    changed
}

static PENDING_IB_GETS: LazyLock<
    Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<Result<Vec<u8>, String>>>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));
static PENDING_IB_PUTS: LazyLock<Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
/// Cache derived `KeySetId` per 32-byte signing seed so UI renders checking Owner /
/// Safety Mod permissions do not re-run ML-DSA-65 key derivation on every frame.
static KEY_SET_ID_CACHE: LazyLock<Mutex<HashMap<[u8; 32], [u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn cached_key_set_id_for_seed(seed: [u8; 32]) -> Option<[u8; 32]> {
    if let Ok(map) = KEY_SET_ID_CACHE.lock() {
        if let Some(&id) = map.get(&seed) {
            return Some(id);
        }
    }
    let sk = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT).ok()?;
    let id = identity_key_set_id(&sk.verifying_keys());
    if let Ok(mut map) = KEY_SET_ID_CACHE.lock() {
        map.insert(seed, id);
    }
    Some(id)
}

fn load_ib_prefs() -> LocalIbPrefs {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(IB_PREFS_STORAGE_KEY).ok().flatten())
        {
            if let Ok(mut parsed) =
                freenet_stdlib::prelude::serde_json::from_str::<LocalIbPrefs>(&raw)
            {
                parsed.pow_signal_filter = true;
                let _ = migrate_ib_prefs_records_to_current_wasm(&mut parsed);
                return parsed;
            }
        }
    }
    LocalIbPrefs::default()
}

/// Pure guard: delegate writes for `ib_prefs_v1` must be deferred until
/// `apply_persisted_ib_prefs` has loaded existing preferences, so an early
/// directory sync (`known_boards` population) never overwrites persisted
/// device-local preferences (`dir_layout`, `view_mode`, filters) with defaults.
pub(crate) const fn should_defer_ib_prefs_delegate_write(ib_prefs_loaded: bool) -> bool {
    !ib_prefs_loaded
}

pub fn save_ib_prefs(prefs: &LocalIbPrefs) {
    let mut to_save = prefs.clone();
    to_save.view_mode = *IB_VIEW_MODE.peek();
    to_save.pow_signal_filter = true;
    let json_bytes = freenet_stdlib::prelude::serde_json::to_vec(&to_save).ok();
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(ref bytes) = json_bytes {
            if let Ok(json_str) = std::str::from_utf8(bytes) {
                if let Some(storage) =
                    web_sys::window().and_then(|w| w.local_storage().ok().flatten())
                {
                    let _ = storage.set_item(IB_PREFS_STORAGE_KEY, json_str);
                }
            }
        }
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if should_defer_ib_prefs_delegate_write(IB_PREFS_LOADED.load(Ordering::SeqCst)) {
            IB_PREFS_PENDING_PERSIST.store(true, Ordering::SeqCst);
            return;
        }
        if let Some(bytes) = json_bytes {
            crate::util::safe_spawn_local(async move {
                crate::components::app::chat_delegate::store_auxiliary_key(
                    crate::components::app::chat_delegate::IB_PREFS_STORAGE_KEY,
                    bytes,
                )
                .await;
            });
        }
    }
    #[cfg(feature = "no-sync")]
    let _ = json_bytes;
}

fn save_ib_prefs_and_sync_vault(prefs: &LocalIbPrefs) {
    save_ib_prefs(prefs);
    #[cfg(not(feature = "no-sync"))]
    crate::components::app::vault_contract::schedule_vault_publish();
}

pub fn random_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    let _ = getrandom::getrandom(&mut out);
    out
}

pub fn random_16() -> [u8; 16] {
    let mut out = [0u8; 16];
    let _ = getrandom::getrandom(&mut out);
    out
}

pub fn now_ms() -> u64 {
    crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Ensure this device has a persistent Safety Mod identity (for delegating
/// Safety Mod rights across boards) and return `(seed, key_set_id_b58)`.
pub fn ensure_device_mod_identity() -> Result<([u8; 32], String), String> {
    let existing = IB_PREFS.peek().device_mod_seed;
    let seed = match existing {
        Some(s) => s,
        None => {
            let s = random_32();
            IB_PREFS.with_mut(|p| {
                p.device_mod_seed = Some(s);
                save_ib_prefs_and_sync_vault(p);
            });
            s
        }
    };
    let sk = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT)
        .map_err(|e| format!("mod key error: {e:?}"))?;
    let id = identity_key_set_id(&sk.verifying_keys());
    Ok((seed, bs58::encode(id).into_string()))
}

pub fn set_ib_view_mode(mode: IbViewMode) {
    IB_VIEW_MODE_TOUCHED.store(true, Ordering::SeqCst);
    if *IB_VIEW_MODE.peek() == mode {
        return;
    }
    *IB_VIEW_MODE.write() = mode;
    // Persist off the click frame without mutating `IB_PREFS` (avoids re-rendering
    // top bar and re-running board/directory network effects on tab switches).
    crate::util::defer(move || {
        let mut snap = IB_PREFS.peek().clone();
        snap.view_mode = mode;
        save_ib_prefs(&snap);
    });
}

pub fn set_ib_media_open_mode(mode: IbMediaOpenMode) {
    IB_MEDIA_OPEN_MODE_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.media_open_mode = mode;
        save_ib_prefs(p);
    });
}

pub fn set_ib_dir_layout(layout: IbDirLayout) {
    IB_DIR_LAYOUT_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.dir_layout = layout;
        save_ib_prefs(p);
    });
}

pub fn set_ib_pow_signal_filter(enabled: bool) {
    *IB_POW_SIGNAL_FILTER_ON.write() = enabled;
}

pub fn set_ib_pow_signal_engine(
    engine: crate::components::app::pow_signal_contract::PowSignalEngine,
) {
    IB_POW_SIGNAL_ENGINE_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.pow_signal_engine = engine;
        save_ib_prefs(p);
    });
}

pub fn set_ib_show_abandoned(show: bool) {
    IB_SHOW_ABANDONED_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.show_abandoned = show;
        save_ib_prefs(p);
    });
}

pub fn set_ib_show_spicy(show: bool) {
    IB_SHOW_SPICY_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.show_spicy = show;
        save_ib_prefs(p);
    });
}

pub fn set_ib_show_nsfw(show: bool) {
    IB_SHOW_NSFW_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.show_nsfw = show;
        save_ib_prefs(p);
    });
    if !show {
        unsubscribe_all_nsfw_ib_subscriptions();
    } else {
        resubscribe_watched_nsfw_threads();
    }
}

pub fn set_media_show_nsfw(show: bool) {
    IB_MEDIA_SHOW_NSFW_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.media_show_nsfw = show;
        save_ib_prefs(p);
    });
}

pub fn set_ib_unblur_nsfw_in_nsfw_boards(unblur: bool) {
    IB_UNBLUR_NSFW_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.unblur_nsfw_in_nsfw_boards = unblur;
        save_ib_prefs(p);
    });
}

pub fn set_ib_popular_threads_filter(filter: IbPopularThreadsFilter) {
    IB_POPULAR_FILTER_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        p.popular_threads_filter = filter;
        save_ib_prefs(p);
    });
}

pub fn set_ib_author_identity_mode(mode: IbAuthorIdentityMode) {
    IB_AUTHOR_MODE_TOUCHED.store(true, Ordering::SeqCst);
    if let Ok(mut guard) = LOCAL_THREAD_AUTHOR_IDS.lock() {
        guard.clear();
    }
    IB_PREFS.with_mut(|p| {
        p.author_identity_mode = mode;
        save_ib_prefs(p);
    });
}

/// Immediately clear the device-local and RAM-only anonymous posting salt so no
/// previous Imageboard posts or threads can be linked back as `(You)` on this device.
/// Optionally also clears local watched threads and unread history.
pub fn reset_ib_anonymous_identity(clear_history: bool) {
    IB_SALT_RESET_TOUCHED.store(true, Ordering::SeqCst);
    if let Ok(mut guard) = SESSION_THREAD_ID_SALT.lock() {
        *guard = None;
    }
    if let Ok(mut guard) = LOCAL_THREAD_AUTHOR_IDS.lock() {
        guard.clear();
    }
    let cleared_watched: HashSet<[u8; 32]> = if clear_history {
        IB_PREFS
            .peek()
            .watched_threads
            .keys()
            .filter_map(|k| decode_b58_32(k))
            .collect()
    } else {
        HashSet::new()
    };
    IB_PREFS.with_mut(|p| {
        p.device_thread_id_salt = None;
        if clear_history {
            p.watched_threads.clear();
            p.thread_last_seen.clear();
        }
        save_ib_prefs(p);
    });
    if !cleared_watched.is_empty() {
        let active_tid = ACTIVE_IB_ROUTE.lock().ok().and_then(|r| r.1);
        let t_insts = find_ib_thread_instances_for_tids(&cleared_watched, active_tid);
        unsubscribe_ib_thread_instances(t_insts);
    }
}

/// True if this device currently holds either a persisted or RAM-only anonymous posting salt.
pub fn has_active_ib_author_salt() -> bool {
    IB_PREFS.read().device_thread_id_salt.is_some()
        || SESSION_THREAD_ID_SALT
            .lock()
            .ok()
            .is_some_and(|g| g.is_some())
}

pub fn toggle_ib_favorite(board_id_b58: &str) {
    let ts = now_ms();
    let parsed_inst = bs58::decode(board_id_b58)
        .into_vec()
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok());
    let live_slug = parsed_inst.and_then(|inst| {
        IB_BOARDS
            .peek()
            .get(&inst)
            .map(|st| st.config.slug.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                IB_DIRECTORY
                    .peek()
                    .entries
                    .get(&inst)
                    .map(|e| e.slug.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
    });
    let discovered_rec = parsed_inst.and_then(|inst| {
        let cur = resolve_current_board_instance(inst);
        let disc = DISCOVERED_IB_BOARD_PARAMS.peek();
        disc.get(&cur).or_else(|| disc.get(&inst)).cloned()
    });
    IB_PREFS.with_mut(|p| {
        let next = !p.favorites.contains(board_id_b58);
        set_lww_flag(&mut p.favorites, &mut p.favorites_lww, board_id_b58, next, ts);
        if next {
            if let Some(mut rec) = discovered_rec {
                if rec.slug.is_none() {
                    rec.slug = live_slug.clone();
                }
                let rec_key = bs58::encode(rec.board_instance).into_string();
                if let Some(existing) = p.known_boards.get_mut(&rec_key) {
                    merge_board_record(existing, &rec);
                } else {
                    p.known_boards.insert(rec_key, rec);
                }
            }
            let resolved_slug = live_slug.or_else(|| {
                p.known_boards
                    .get(board_id_b58)
                    .and_then(|r| r.slug.as_deref())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
            if let Some(slug) = resolved_slug {
                p.board_slugs.insert(board_id_b58.to_string(), slug);
            }
        } else {
            for old_id in legacy_ids_for_board(p, board_id_b58) {
                set_lww_flag(&mut p.favorites, &mut p.favorites_lww, &old_id, false, ts);
            }
        }
        save_ib_prefs_and_sync_vault(p);
    });
}

/// Save or remove an unlisted/private imageboard in the user's dedicated Private Boards list
/// (independent from Favorites, persisted in the local delegate and E2E-synced via Personal Vault).
/// Returns `true` if the board is now saved, `false` if removed.
pub fn toggle_ib_saved_board(board_id_b58: &str) -> bool {
    let ts = now_ms();
    let parsed_inst = bs58::decode(board_id_b58)
        .into_vec()
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok());
    let canonical_b58 = parsed_inst
        .map(|inst| bs58::encode(resolve_current_board_instance(inst)).into_string())
        .unwrap_or_else(|| board_id_b58.to_string());
    let live_slug = parsed_inst.and_then(|inst| {
        let cur = resolve_current_board_instance(inst);
        let boards = IB_BOARDS.peek();
        boards
            .get(&cur)
            .or_else(|| boards.get(&inst))
            .map(|st| st.config.slug.trim().to_string())
            .filter(|s| !s.is_empty())
    });
    let discovered_rec = parsed_inst.and_then(|inst| {
        let cur = resolve_current_board_instance(inst);
        let disc = DISCOVERED_IB_BOARD_PARAMS.peek();
        disc.get(&cur).or_else(|| disc.get(&inst)).cloned()
    });
    let mut now_saved = false;
    IB_PREFS.with_mut(|p| {
        let already = p.saved_boards.contains(&canonical_b58) || p.saved_boards.contains(board_id_b58);
        let next = !already;
        now_saved = next;
        set_lww_flag(
            &mut p.saved_boards,
            &mut p.saved_boards_lww,
            &canonical_b58,
            next,
            ts,
        );
        if board_id_b58 != canonical_b58 {
            set_lww_flag(
                &mut p.saved_boards,
                &mut p.saved_boards_lww,
                board_id_b58,
                false,
                ts,
            );
        }
        if next {
            if let Some(mut rec) = discovered_rec {
                if rec.slug.is_none() {
                    rec.slug = live_slug.clone();
                }
                let rec_key = bs58::encode(rec.board_instance).into_string();
                if let Some(existing) = p.known_boards.get_mut(&rec_key) {
                    merge_board_record(existing, &rec);
                } else {
                    p.known_boards.insert(rec_key, rec);
                }
            }
            let resolved_slug = live_slug.or_else(|| {
                p.known_boards
                    .get(&canonical_b58)
                    .and_then(|r| r.slug.as_deref())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
            if let Some(slug) = resolved_slug {
                p.board_slugs.insert(canonical_b58.clone(), slug);
            }
        } else {
            for old_id in legacy_ids_for_board(p, &canonical_b58) {
                set_lww_flag(
                    &mut p.saved_boards,
                    &mut p.saved_boards_lww,
                    &old_id,
                    false,
                    ts,
                );
            }
        }
        save_ib_prefs_and_sync_vault(p);
    });
    now_saved
}

pub fn toggle_ib_hidden(board_id_b58: &str) {
    let ts = now_ms();
    let mut now_hidden = false;
    IB_PREFS.with_mut(|p| {
        let next = !p.hidden_boards.contains(board_id_b58);
        now_hidden = next;
        set_lww_flag(&mut p.hidden_boards, &mut p.hidden_lww, board_id_b58, next, ts);
        if next {
            set_lww_flag(&mut p.favorites, &mut p.favorites_lww, board_id_b58, false, ts);
            for old_id in legacy_ids_for_board(p, board_id_b58) {
                set_lww_flag(&mut p.favorites, &mut p.favorites_lww, &old_id, false, ts);
            }
        } else {
            for old_id in legacy_ids_for_board(p, board_id_b58) {
                set_lww_flag(&mut p.hidden_boards, &mut p.hidden_lww, &old_id, false, ts);
            }
        }
        save_ib_prefs_and_sync_vault(p);
    });
    if now_hidden {
        if let Some(raw_inst) = decode_b58_32(board_id_b58) {
            let cur_inst = resolve_current_board_instance(raw_inst);
            let thread_insts = find_ib_thread_instances_for_board(cur_inst, true);
            unsubscribe_ib_board_instances(vec![cur_inst]);
            unsubscribe_ib_thread_instances(thread_insts);
        }
    }
}

/// Permanently destroy any local/Vault `owner_seed` for `board_instance` and hide
/// the board completely from `/#/ib` (including `Favorites:`, `My unlisted boards:`,
/// `Hidden (N)`, and `Show abandoned`) using an opaque salted hash in the Vault
/// so no plaintext board ID or ownership key remains on disk or in Vault.
pub fn forget_ib_board_permanently(board_instance: [u8; 32]) {
    let cur_inst = resolve_current_board_instance(board_instance);
    let thread_insts = find_ib_thread_instances_for_board(cur_inst, false);
    IB_PREFS.with_mut(|p| {
        burn_and_forget_board_in_prefs(p, board_instance);
        save_ib_prefs_and_sync_vault(p);
    });
    IB_BOARDS.with_mut(|m| {
        m.remove(&board_instance);
        m.remove(&cur_inst);
    });
    IB_THREADS.with_mut(|m| {
        for t_inst in &thread_insts {
            m.remove(t_inst);
        }
    });
    unsubscribe_ib_board_instances(vec![cur_inst]);
    unsubscribe_ib_thread_instances(thread_insts);
    crate::components::app::ib_time_machine::forget_board_time_machine(board_instance);
}

/// Pure fail-closed decoder: parses CBOR `ImageboardParamsV1::Board` bytes from a
/// Freenet `ContractContainer::params()` and verifies that those exact parameters
/// hash to `expected_instance` (under either the active WASM or a recorded legacy
/// Imageboard WASM generation).
pub fn decode_verified_ib_board_params(
    expected_instance: [u8; 32],
    params_bytes: &[u8],
) -> Option<LocalIbBoardRecord> {
    if params_bytes.is_empty() {
        return None;
    }
    let decoded = fora_core::cbor_de::decode_slice::<ImageboardParamsV1>(params_bytes).ok()?;
    let ImageboardParamsV1::Board {
        owner_founding,
        salt,
        fork_of,
        ..
    } = decoded
    else {
        return None;
    };
    let cur_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding,
        salt,
        fork_of,
    };
    let cur_inst = ib_instance_bytes(&cur_params);
    let matches_active = cur_inst == expected_instance;
    let matches_legacy = !matches_active
        && LEGACY_IMAGEBOARD_CONTRACTS.iter().any(|gen| {
            ib_instance_bytes_for_code_hash(gen.code_hash, &decoded) == expected_instance
                || ib_instance_bytes_for_code_hash(gen.code_hash, &cur_params) == expected_instance
        });
    if !matches_active && !matches_legacy {
        return None;
    }
    Some(LocalIbBoardRecord {
        board_instance: cur_inst,
        owner_founding,
        salt,
        fork_of,
        owner_seed: None,
        safety_mod_seed: None,
        slug: None,
    })
}

fn cache_discovered_ib_board_params(instance: [u8; 32], params_bytes: &[u8]) {
    let Some(rec) = decode_verified_ib_board_params(instance, params_bytes) else {
        return;
    };
    let cur_inst = rec.board_instance;
    if cur_inst != instance {
        if let Ok(mut map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
            map.insert(instance, cur_inst);
        }
    }
    DISCOVERED_IB_BOARD_PARAMS.with_mut(|m| {
        m.insert(cur_inst, rec.clone());
        if instance != cur_inst {
            m.insert(instance, rec.clone());
        }
    });
    // If the user has already explicitly saved or favorited this board (e.g. synced via
    // Personal Vault onto a second device), persist the verified params into `known_boards`
    // so future sessions don't need a contract-code fetch before posting.
    let cur_b58 = bs58::encode(cur_inst).into_string();
    let inst_b58 = bs58::encode(instance).into_string();
    IB_PREFS.with_mut(|p| {
        let is_kept = p.saved_boards.contains(&cur_b58)
            || p.saved_boards.contains(&inst_b58)
            || p.favorites.contains(&cur_b58)
            || p.favorites.contains(&inst_b58);
        if is_kept && !p.known_boards.contains_key(&cur_b58) {
            let mut to_store = rec;
            if to_store.slug.is_none() {
                to_store.slug = p
                    .board_slugs
                    .get(&cur_b58)
                    .or_else(|| p.board_slugs.get(&inst_b58))
                    .cloned();
            }
            p.known_boards.insert(cur_b58, to_store);
            save_ib_prefs(p);
        }
    });
}

pub fn resolve_board_record_readonly(board_instance: [u8; 32]) -> Option<LocalIbBoardRecord> {
    let cur_inst = resolve_current_board_instance(board_instance);
    let board_b58 = bs58::encode(cur_inst).into_string();
    if let Some(rec) = IB_PREFS.peek().known_boards.get(&board_b58).cloned() {
        return Some(rec);
    }
    if cur_inst != board_instance {
        let orig_b58 = bs58::encode(board_instance).into_string();
        if let Some(rec) = IB_PREFS.peek().known_boards.get(&orig_b58).cloned() {
            return Some(rec);
        }
    }
    {
        let disc = DISCOVERED_IB_BOARD_PARAMS.peek();
        if let Some(rec) = disc.get(&cur_inst).or_else(|| disc.get(&board_instance)).cloned() {
            return Some(rec);
        }
    }
    let dir = IB_DIRECTORY.peek();
    dir.entries
        .get(&cur_inst)
        .or_else(|| dir.entries.get(&board_instance))
        .map(|entry| LocalIbBoardRecord {
            board_instance: cur_inst,
            owner_founding: entry.owner_founding,
            salt: entry.salt,
            fork_of: entry.fork_of,
            owner_seed: None,
            safety_mod_seed: None,
            slug: (!entry.slug.trim().is_empty()).then(|| entry.slug.clone()),
        })
}

/// Reactive variant of [`resolve_board_record_readonly`] for Dioxus render/effects so
/// thread loading and UI views re-run as soon as unlisted board parameters arrive.
pub fn resolve_board_record_reactive(board_instance: [u8; 32]) -> Option<LocalIbBoardRecord> {
    let cur_inst = resolve_current_board_instance(board_instance);
    let board_b58 = bs58::encode(cur_inst).into_string();
    if let Some(rec) = IB_PREFS.read().known_boards.get(&board_b58).cloned() {
        return Some(rec);
    }
    if cur_inst != board_instance {
        let orig_b58 = bs58::encode(board_instance).into_string();
        if let Some(rec) = IB_PREFS.read().known_boards.get(&orig_b58).cloned() {
            return Some(rec);
        }
    }
    {
        let disc = DISCOVERED_IB_BOARD_PARAMS.read();
        if let Some(rec) = disc.get(&cur_inst).or_else(|| disc.get(&board_instance)).cloned() {
            return Some(rec);
        }
    }
    let dir = IB_DIRECTORY.read();
    dir.entries
        .get(&cur_inst)
        .or_else(|| dir.entries.get(&board_instance))
        .map(|entry| LocalIbBoardRecord {
            board_instance: cur_inst,
            owner_founding: entry.owner_founding,
            salt: entry.salt,
            fork_of: entry.fork_of,
            owner_seed: None,
            safety_mod_seed: None,
            slug: (!entry.slug.trim().is_empty()).then(|| entry.slug.clone()),
        })
}

/// Resolve board parameters from local caches/directory, or fetch the contract container
/// (`return_contract_code: true`) once on demand so visitors to private/unlisted boards
/// can always load threads, post, reply, edit, delete, report, and fork seamlessly.
pub async fn resolve_board_record_or_fetch(
    board_instance: [u8; 32],
) -> Result<LocalIbBoardRecord, String> {
    let cur_inst = resolve_current_board_instance(board_instance);
    if let Some(rec) = resolve_board_record_readonly(cur_inst) {
        return Ok(rec);
    }
    let _ = get_ib_contract_with_timeout_opts(cur_inst, true, 12, true).await;
    resolve_board_record_readonly(cur_inst)
        .ok_or_else(|| "Board parameters not loaded yet.".to_string())
}

pub fn record_local_media_upload(
    media_instance: [u8; 32],
    owner_founding: [u8; 32],
    owner_current: [u8; 32],
    uploader_seed: [u8; 32],
) {
    let key = bs58::encode(media_instance).into_string();
    let ts = now_ms();
    IB_PREFS.with_mut(|p| {
        p.recent_media_uploads.insert(
            key,
            LocalMediaUploadRecord {
                owner_founding,
                owner_current,
                uploader_seed,
                created_at_ms: ts,
            },
        );
        // Keep the latest 50 upload keys on this device.
        while p.recent_media_uploads.len() > 50 {
            if let Some(oldest_k) = p
                .recent_media_uploads
                .iter()
                .min_by_key(|(_, r)| r.created_at_ms)
                .map(|(k, _)| k.clone())
            {
                p.recent_media_uploads.remove(&oldest_k);
            } else {
                break;
            }
        }
        save_ib_prefs(p);
    });
}

pub fn get_local_media_upload_record(media_instance: &[u8; 32]) -> Option<LocalMediaUploadRecord> {
    let key = bs58::encode(media_instance).into_string();
    IB_PREFS.read().recent_media_uploads.get(&key).cloned()
}

pub async fn repair_ib_media_from_file(
    media_ref: &MediaRefV2,
    bytes: Vec<u8>,
) -> Result<(), String> {
    let key = bs58::encode(media_ref.instance).into_string();
    let rec = IB_PREFS
        .peek()
        .recent_media_uploads
        .get(&key)
        .cloned()
        .ok_or_else(|| "Author upload key for this media is not present on this device.".to_string())?;
    let sk = SigningKeySet::from_seed(&rec.uploader_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to restore author key: {e:?}"))?;
    repair_media_v2_from_bytes(media_ref, rec.owner_founding, rec.owner_current, &sk, bytes).await
}

/// Wake any pending imageboard GET/PUT/UPDATE waiters immediately on Freenet `ClientError`.
pub fn fail_pending_by_error(err_str: &str) -> bool {
    let mut matched = false;
    if let Ok(mut map) = PENDING_IB_GETS.lock() {
        let keys: Vec<[u8; 32]> = map
            .keys()
            .copied()
            .filter(|k| err_str.contains(&bs58::encode(k).into_string()))
            .collect();
        for k in keys {
            if let Some(waiters) = map.remove(&k) {
                matched = true;
                for tx in waiters {
                    let _ = tx.send(Err(format!("Freenet error: {err_str}")));
                }
            }
        }
    }
    if let Ok(mut map) = PENDING_IB_PUTS.lock() {
        let keys: Vec<[u8; 32]> = map
            .keys()
            .copied()
            .filter(|k| err_str.contains(&bs58::encode(k).into_string()))
            .collect();
        for k in keys {
            if map.remove(&k).is_some() {
                matched = true;
            }
        }
    }
    matched
}

pub fn set_ib_alias(board_id_b58: &str, alias: String) {
    IB_PREFS.with_mut(|p| {
        let trimmed = alias.trim().to_string();
        if trimmed.is_empty() {
            p.aliases.remove(board_id_b58);
        } else {
            p.aliases.insert(board_id_b58.to_string(), trimmed);
        }
        save_ib_prefs_and_sync_vault(p);
    });
}

pub fn block_media_hash_locally(sha256: &[u8; 32]) {
    let b58 = bs58::encode(sha256).into_string();
    IB_PREFS.with_mut(|p| {
        p.local_blocked_hashes.insert(b58);
        save_ib_prefs_and_sync_vault(p);
    });
}

pub fn is_media_hash_locally_blocked(sha256: &[u8; 32]) -> bool {
    let b58 = bs58::encode(sha256).into_string();
    IB_PREFS.read().local_blocked_hashes.contains(&b58)
}

pub fn hide_reported_post_locally(post_id: &[u8; 32]) {
    let b58 = bs58::encode(post_id).into_string();
    IB_PREFS.with_mut(|p| {
        p.local_hidden_posts.insert(b58);
        save_ib_prefs(p);
    });
}

pub fn is_post_locally_hidden(post_id: &[u8; 32]) -> bool {
    let b58 = bs58::encode(post_id).into_string();
    IB_PREFS.read().local_hidden_posts.contains(&b58)
}

pub fn unhide_reported_post_locally(post_id: &[u8; 32], media_sha256: Option<&[u8; 32]>) {
    let pid_b58 = bs58::encode(post_id).into_string();
    let sha_b58 = media_sha256.map(|s| bs58::encode(s).into_string());
    IB_PREFS.with_mut(|p| {
        p.local_hidden_posts.remove(&pid_b58);
        if let Some(s) = sha_b58 {
            p.local_blocked_hashes.remove(&s);
        }
        save_ib_prefs_and_sync_vault(p);
    });
}

pub fn dismiss_ib_report_locally(report_id: &[u8; 32]) {
    let rid_b58 = bs58::encode(report_id).into_string();
    IB_PREFS.with_mut(|p| {
        p.dismissed_reports.insert(rid_b58);
        save_ib_prefs(p);
    });
}

fn cap_thread_last_seen(map: &mut BTreeMap<String, (u32, u64)>) {
    while map.len() > MAX_SEEN_IB_THREADS {
        if let Some(oldest_k) = map
            .iter()
            .min_by_key(|(_, (_, ts))| *ts)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_k);
        } else {
            break;
        }
    }
}

fn cap_watched_threads(map: &mut BTreeMap<String, WatchedIbThread>) {
    while map.len() > MAX_WATCHED_IB_THREADS {
        if let Some(oldest_k) = map
            .iter()
            .min_by_key(|(_, w)| w.watched_at_ms)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_k);
        } else {
            break;
        }
    }
}

/// Pure helper: resolve `inst` via `LEGACY_BOARD_INSTANCE_MAP` or `prefs.known_boards`
/// without touching global Dioxus signals (safe in unit tests and pure computations).
fn resolve_board_instance_in_prefs(prefs: &LocalIbPrefs, inst: [u8; 32]) -> [u8; 32] {
    if let Ok(map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
        if let Some(&cur) = map.get(&inst) {
            return cur;
        }
    }
    let b58 = bs58::encode(inst).into_string();
    if let Some(rec) = prefs.known_boards.get(&b58) {
        let cur = ib_board_instance_from_parts(rec.owner_founding, rec.salt, rec.fork_of);
        if cur != inst {
            if let Ok(mut map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
                map.insert(inst, cur);
            }
            return cur;
        }
    }
    inst
}

/// Pure helper: resolve the best compact display label for an imageboard ID
/// (`alias` -> live `IB_BOARDS` `/slug/` -> `IB_DIRECTORY` `/slug/` -> persisted
/// `prefs.board_slugs` `/slug/` -> persisted `prefs.known_boards[id].slug` `/slug/`).
/// Works even on a cold reload of `#/explore` when `IB_BOARDS` and `IB_DIRECTORY`
/// are still empty in WASM RAM.
pub fn resolve_ib_board_display_label(
    prefs: &LocalIbPrefs,
    boards: &HashMap<[u8; 32], IbBoardStateV1>,
    dir: &IbDirectoryStateV1,
    board_id_b58: &str,
) -> Option<String> {
    let raw_inst: Option<[u8; 32]> = bs58::decode(board_id_b58)
        .into_vec()
        .ok()
        .and_then(|v| v.try_into().ok());
    let cur_inst = raw_inst.map(|inst| resolve_board_instance_in_prefs(prefs, inst));
    let cur_b58 = cur_inst.map(|inst| bs58::encode(inst).into_string());

    if let Some(alias) = prefs
        .aliases
        .get(board_id_b58)
        .or_else(|| cur_b58.as_deref().and_then(|k| prefs.aliases.get(k)))
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
    {
        return Some(alias.to_string());
    }

    if let Some(slug) = cur_inst
        .and_then(|c| boards.get(&c))
        .or_else(|| raw_inst.and_then(|r| boards.get(&r)))
        .map(|b| b.config.slug.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(format!("/{slug}/"));
    }

    if let Some(slug) = cur_inst
        .and_then(|c| dir.entries.get(&c))
        .or_else(|| raw_inst.and_then(|r| dir.entries.get(&r)))
        .or_else(|| {
            let target = cur_inst.or(raw_inst)?;
            dir.entries.values().find(|e| {
                ib_board_instance_from_parts(e.owner_founding, e.salt, e.fork_of) == target
            })
        })
        .map(|e| e.slug.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(format!("/{slug}/"));
    }

    if let Some(slug) = prefs
        .board_slugs
        .get(board_id_b58)
        .or_else(|| cur_b58.as_deref().and_then(|k| prefs.board_slugs.get(k)))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(format!("/{slug}/"));
    }

    if let Some(slug) = prefs
        .known_boards
        .get(board_id_b58)
        .or_else(|| cur_b58.as_deref().and_then(|k| prefs.known_boards.get(k)))
        .and_then(|r| r.slug.as_deref())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(format!("/{slug}/"));
    }

    None
}

/// Resolve the effective notification mode for `board_inst`:
/// explicit user override first, otherwise `AllPosts` for Owner/Safety Mods and `Off` for others.
pub fn effective_ib_board_notify_mode(
    prefs: &LocalIbPrefs,
    board_inst: [u8; 32],
    is_presidio: bool,
) -> IbBoardNotificationMode {
    let b58 = bs58::encode(resolve_board_instance_in_prefs(prefs, board_inst)).into_string();
    if let Some(&mode) = prefs.board_notify_modes.get(&b58) {
        return mode;
    }
    if is_presidio {
        IbBoardNotificationMode::AllPosts
    } else {
        IbBoardNotificationMode::Off
    }
}

/// Set the device-local notification mode for an Imageboard and persist to delegate.
pub fn set_ib_board_notify_mode(board_inst: [u8; 32], mode: IbBoardNotificationMode) {
    let cur = resolve_current_board_instance(board_inst);
    let b58 = bs58::encode(cur).into_string();
    IB_PREFS.with_mut(|p| {
        if p.board_notify_modes.get(&b58).copied() != Some(mode) {
            p.board_notify_modes.insert(b58, mode);
            while p.board_notify_modes.len() > 200 {
                if let Some(first) = p.board_notify_modes.keys().next().cloned() {
                    p.board_notify_modes.remove(&first);
                } else {
                    break;
                }
            }
            save_ib_prefs(p);
        }
    });
}

/// Record that the user has viewed `board_inst` up to `latest_activity_ms`,
/// clearing board-level unread counts for all threads at or before that timestamp.
pub fn mark_ib_board_seen(board_inst: [u8; 32], latest_activity_ms: u64) {
    let cur = resolve_current_board_instance(board_inst);
    let b58 = bs58::encode(cur).into_string();
    let effective_ts = latest_activity_ms.max(1);
    let needs_update = IB_PREFS
        .peek()
        .board_last_seen_activity
        .get(&b58)
        .copied()
        .is_none_or(|prev| effective_ts > prev);
    if !needs_update {
        return;
    }
    IB_PREFS.with_mut(|p| {
        let entry = p.board_last_seen_activity.entry(b58).or_insert(0);
        if effective_ts > *entry {
            *entry = effective_ts;
            while p.board_last_seen_activity.len() > 200 {
                if let Some(first) = p.board_last_seen_activity.keys().next().cloned() {
                    p.board_last_seen_activity.remove(&first);
                } else {
                    break;
                }
            }
            save_ib_prefs(p);
        }
    });
}

/// Toggle automatic Presidio heartbeat renewal when this device (as Owner or
/// delegated Safety Mod) opens a clean imageboard.
pub fn set_ib_auto_renew_presidio(enabled: bool) {
    IB_AUTO_RENEW_TOUCHED.store(true, Ordering::SeqCst);
    IB_PREFS.with_mut(|p| {
        if p.auto_renew_presidio_on_visit != enabled {
            p.auto_renew_presidio_on_visit = enabled;
            save_ib_prefs(p);
        }
    });
}

/// Pure helper: true when a board's Presidio canary window has already elapsed.
pub fn is_ib_canary_expired(last_heartbeat_ms: u64, window_days: u16, now: u64) -> bool {
    let window_ms = (window_days.max(1) as u64).saturating_mul(86_400_000);
    now.saturating_sub(last_heartbeat_ms) > window_ms
}

/// Pure helper: true when a board's Presidio canary is NOT yet expired, but has
/// <= min(3 days, window / 3) remaining before expiry.
pub fn is_ib_canary_due_soon(last_heartbeat_ms: u64, window_days: u16, now: u64) -> bool {
    let window_ms = (window_days.max(1) as u64).saturating_mul(86_400_000);
    let elapsed = now.saturating_sub(last_heartbeat_ms);
    if elapsed > window_ms {
        return false;
    }
    let remaining = window_ms - elapsed;
    let warn_threshold = (3u64 * 86_400_000).min(window_ms / 3).max(12 * 3_600_000);
    remaining <= warn_threshold
}

/// Pure decision function for automatic Presidio heartbeat renewal on board visit.
#[allow(clippy::too_many_arguments)]
pub fn should_auto_renew_presidio_from_flags(
    last_heartbeat_ms: u64,
    window_days: u16,
    is_presidio: bool,
    auto_renew_enabled: bool,
    owner_stepped_down: bool,
    is_frozen_or_quarantined: bool,
    has_active_reports: bool,
    now: u64,
) -> bool {
    if !is_presidio || !auto_renew_enabled || owner_stepped_down || is_frozen_or_quarantined {
        return false;
    }
    if has_active_reports || is_ib_canary_expired(last_heartbeat_ms, window_days, now) {
        return false;
    }
    let window_ms = (window_days.max(1) as u64).saturating_mul(86_400_000);
    let min_elapsed = (window_ms / 2).max(24 * 3_600_000).min(window_ms);
    now.saturating_sub(last_heartbeat_ms) >= min_elapsed
}

/// Pure helper: decide whether opening a board should automatically renew its
/// Presidio heartbeat in the background.
///
/// Safety invariant: NEVER auto-renews when there are active Presidio reports,
/// when media are quarantined/frozen, when the Canary is already overdue (explicit
/// review click required), or before half the Canary window has elapsed.
pub fn should_auto_renew_presidio_on_visit(
    board: &IbBoardStateV1,
    is_presidio: bool,
    auto_renew_enabled: bool,
    dismissed_reports: &BTreeSet<String>,
    now: u64,
) -> bool {
    let has_active_reports = board
        .reports
        .values()
        .any(|rep| is_ib_report_active(board, rep, dismissed_reports));
    should_auto_renew_presidio_from_flags(
        board.presidio.last_heartbeat_ms,
        board.config.canary_window_days,
        is_presidio,
        auto_renew_enabled,
        board.config.owner_stepped_down,
        board.is_media_frozen() || board.is_media_quarantined(),
        has_active_reports,
        now,
    )
}

/// Aggregated global Imageboards notification counts across active Presidio
/// reports, Canary renewal alerts, Watched Threads, and `AllPosts` boards
/// (deduplicated so a watched thread on an owned board is never counted twice).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GlobalIbNotificationSummary {
    pub pending_reports: usize,
    pub canary_alerts: usize,
    pub watched_unread_messages: usize,
    pub watched_unread_threads: usize,
    pub board_unread_messages: usize,
    pub board_unread_boards: usize,
}

impl GlobalIbNotificationSummary {
    pub fn total_badge(&self) -> usize {
        self.pending_reports
            .saturating_add(self.canary_alerts)
            .saturating_add(self.watched_unread_messages)
            .saturating_add(self.board_unread_messages)
    }

    pub fn has_urgent(&self) -> bool {
        self.pending_reports > 0 || self.canary_alerts > 0
    }
}

/// Pure helper computing global Imageboard notification counters from a `LocalIbPrefs`
/// snapshot and loaded `IB_BOARDS` map (respects `show_nsfw`, Presidio removals,
/// dismissed/retracted reports, Canary alerts, and per-board notification modes).
pub fn compute_ib_notifications_from(
    prefs: &LocalIbPrefs,
    boards: &HashMap<[u8; 32], IbBoardStateV1>,
    presidio_boards: &HashSet<[u8; 32]>,
    now: u64,
) -> GlobalIbNotificationSummary {
    let mut out = GlobalIbNotificationSummary::default();
    let mut watched_counted_tids: HashSet<[u8; 32]> = HashSet::new();

    // 1. Watched threads unread replies
    for (tid_b58, w) in &prefs.watched_threads {
        let Some(tid) = decode_b58_32(tid_b58) else {
            continue;
        };
        let Some(raw_bid) = decode_b58_32(&w.board_id) else {
            continue;
        };
        let cur_bid = resolve_board_instance_in_prefs(prefs, raw_bid);
        let Some(board) = boards.get(&cur_bid) else {
            continue;
        };
        let is_nsfw_board = matches!(
            board.config.effective_content_rating(),
            fora_imageboard_core::ContentRatingV2::Nsfw
        );
        if !prefs.show_nsfw && (w.is_nsfw || is_nsfw_board) && !presidio_boards.contains(&cur_bid) {
            continue;
        }
        if board.presidio.removed_threads.contains(&tid) {
            continue;
        }
        if let Some(thr) = board.threads.get(&tid) {
            let seen_replies = prefs
                .thread_last_seen
                .get(tid_b58)
                .map(|(cnt, _)| (*cnt).max(w.last_seen_replies))
                .unwrap_or(w.last_seen_replies);
            let delta = thr.reply_count.saturating_sub(seen_replies) as usize;
            if delta > 0 {
                out.watched_unread_threads += 1;
                out.watched_unread_messages = out.watched_unread_messages.saturating_add(delta);
                watched_counted_tids.insert(tid);
            }
        }
    }

    // 2. Per-board Presidio reports & AllPosts unread messages
    for (&board_inst, board) in boards {
        let cur_bid = resolve_board_instance_in_prefs(prefs, board_inst);
        let b58 = bs58::encode(cur_bid).into_string();
        if prefs.hidden_boards.contains(&b58) {
            continue;
        }
        let is_presidio = presidio_boards.contains(&cur_bid);
        let mode = effective_ib_board_notify_mode(prefs, cur_bid, is_presidio);
        if mode == IbBoardNotificationMode::Off {
            continue;
        }
        let is_nsfw_board = matches!(
            board.config.effective_content_rating(),
            fora_imageboard_core::ContentRatingV2::Nsfw
        );
        if !prefs.show_nsfw && is_nsfw_board && !is_presidio {
            continue;
        }

        if is_presidio {
            let active_reports = board
                .reports
                .values()
                .filter(|rep| is_ib_report_active(board, rep, &prefs.dismissed_reports))
                .count();
            out.pending_reports = out.pending_reports.saturating_add(active_reports);
            if !board.config.owner_stepped_down
                && (board.is_media_frozen()
                    || board.is_media_quarantined()
                    || is_ib_canary_expired(
                        board.presidio.last_heartbeat_ms,
                        board.config.canary_window_days,
                        now,
                    )
                    || is_ib_canary_due_soon(
                        board.presidio.last_heartbeat_ms,
                        board.config.canary_window_days,
                        now,
                    ))
            {
                out.canary_alerts = out.canary_alerts.saturating_add(1);
            }
        }

        if mode == IbBoardNotificationMode::AllPosts {
            let board_seen_ms = prefs.board_last_seen_activity.get(&b58).copied().unwrap_or(0);
            let mut board_msgs = 0usize;
            for (&tid, thr) in &board.threads {
                if board.presidio.removed_threads.contains(&tid)
                    || watched_counted_tids.contains(&tid)
                {
                    continue;
                }
                let tid_b58 = bs58::encode(tid).into_string();
                if prefs.hidden_threads.contains(&tid_b58) {
                    continue;
                }
                let seen_entry = prefs.thread_last_seen.get(&tid_b58).copied();
                let unread = if let Some((prev_replies, prev_seen_ms)) = seen_entry {
                    if thr.reply_count > prev_replies
                        && (board_seen_ms == 0 || thr.last_bump_ms > board_seen_ms.max(prev_seen_ms))
                    {
                        (thr.reply_count - prev_replies) as usize
                    } else {
                        0
                    }
                } else if board_seen_ms > 0 && thr.last_bump_ms > board_seen_ms {
                    if thr.op.created_at_ms > board_seen_ms {
                        1usize.saturating_add(thr.reply_count as usize)
                    } else {
                        1
                    }
                } else {
                    0
                };
                board_msgs = board_msgs.saturating_add(unread);
            }
            if board_msgs > 0 {
                out.board_unread_boards += 1;
                out.board_unread_messages = out.board_unread_messages.saturating_add(board_msgs);
            }
        }
    }

    out
}

/// Reactively compute global Imageboards notification counts across `IB_PREFS` and `IB_BOARDS`.
pub fn compute_global_ib_notifications() -> GlobalIbNotificationSummary {
    let prefs = IB_PREFS.read();
    let boards = IB_BOARDS.read();
    let mut presidio_boards: HashSet<[u8; 32]> = HashSet::new();
    for (&board_inst, board) in boards.iter() {
        let cur = resolve_current_board_instance(board_inst);
        if resolve_presidio_role(cur, board).is_some() {
            presidio_boards.insert(cur);
        }
    }
    compute_ib_notifications_from(&prefs, &boards, &presidio_boards, now_ms())
}

/// Format a human-readable tooltip breakdown for the global `Imageboards` badge.
pub fn format_ib_notification_tooltip(summary: GlobalIbNotificationSummary) -> String {
    let mut parts: Vec<String> = Vec::new();
    if summary.pending_reports > 0 {
        parts.push(crate::i18n::tf(
            "{n} pending Presidio report(s)",
            &[("n", &summary.pending_reports.to_string())],
        ));
    }
    if summary.canary_alerts > 0 {
        parts.push(crate::i18n::tf(
            "{n} board(s) need Presidio review",
            &[("n", &summary.canary_alerts.to_string())],
        ));
    }
    if summary.watched_unread_messages > 0 {
        parts.push(crate::i18n::tf(
            "{messages} new reply(s) in {threads} watched thread(s)",
            &[
                ("messages", &summary.watched_unread_messages.to_string()),
                ("threads", &summary.watched_unread_threads.to_string()),
            ],
        ));
    }
    if summary.board_unread_messages > 0 {
        parts.push(crate::i18n::tf(
            "{messages} new post(s) in {boards} board(s)",
            &[
                ("messages", &summary.board_unread_messages.to_string()),
                ("boards", &summary.board_unread_boards.to_string()),
            ],
        ));
    }
    if parts.is_empty() {
        crate::i18n::t("Imageboards")
    } else {
        format!("{} · {}", crate::i18n::t("Imageboards"), parts.join(" · "))
    }
}

/// Background-subscribe ONLY to boards where this device holds Owner/Safety Mod
/// keys or has active Watched Threads (capped at 8 boards, strictly respecting
/// `show_nsfw` zero-fetch privacy), so live notifications work even while browsing Forums.
pub fn ensure_owned_and_watched_ib_boards_synced() {
    let prefs = IB_PREFS.peek().clone();
    let mut targets: Vec<[u8; 32]> = Vec::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();

    for (b58, rec) in &prefs.known_boards {
        if rec.owner_seed.is_none() && rec.safety_mod_seed.is_none() {
            continue;
        }
        if prefs.hidden_boards.contains(b58) {
            continue;
        }
        let cur = resolve_current_board_instance(rec.board_instance);
        if is_ib_board_burned(&prefs, cur) {
            continue;
        }
        if effective_ib_board_notify_mode(&prefs, cur, true) == IbBoardNotificationMode::Off {
            continue;
        }
        if seen.insert(cur) {
            targets.push(cur);
        }
    }

    for w in prefs.watched_threads.values() {
        let Some(raw) = decode_b58_32(&w.board_id) else {
            continue;
        };
        let cur = resolve_current_board_instance(raw);
        if !prefs.show_nsfw && (w.is_nsfw || is_ib_board_nsfw_peek(cur)) {
            continue;
        }
        if seen.insert(cur) {
            targets.push(cur);
        }
    }

    targets.truncate(8);
    for inst in targets {
        crate::util::safe_spawn_local(async move {
            let _ = fetch_ib_board_with_migration(inst, true).await;
        });
    }
}

/// Record that the user has viewed `reply_count` replies in `thread_id`.
/// Updates both `thread_last_seen` and any matching `watched_threads` entry.
/// Persists only when the stored count increases (or is newly created).
pub fn mark_ib_thread_seen(thread_id: &[u8; 32], reply_count: u32) {
    let tid_b58 = bs58::encode(thread_id).into_string();
    let ts = now_ms();
    let needs_update = {
        let p = IB_PREFS.peek();
        let seen_stale = p
            .thread_last_seen
            .get(&tid_b58)
            .is_none_or(|(cnt, _)| reply_count > *cnt);
        let watched_stale = p
            .watched_threads
            .get(&tid_b58)
            .is_some_and(|w| reply_count > w.last_seen_replies);
        seen_stale || watched_stale
    };
    if !needs_update {
        return;
    }
    IB_PREFS.with_mut(|p| {
        let entry = p.thread_last_seen.entry(tid_b58.clone()).or_insert((0, ts));
        entry.0 = entry.0.max(reply_count);
        entry.1 = ts;
        cap_thread_last_seen(&mut p.thread_last_seen);
        if let Some(w) = p.watched_threads.get_mut(&tid_b58) {
            w.last_seen_replies = w.last_seen_replies.max(reply_count);
        }
        save_ib_prefs(p);
    });
}

/// Toggle watching a thread in the device-local Thread Watcher. Returns `true` if now watched.
pub fn toggle_ib_watch_thread(
    board_inst: [u8; 32],
    thread_id: [u8; 32],
    slug: &str,
    title: &str,
    reply_count: u32,
    is_nsfw: bool,
) -> bool {
    let tid_b58 = bs58::encode(thread_id).into_string();
    let board_b58 = bs58::encode(board_inst).into_string();
    let ts = now_ms();
    let clean_title: String = title.trim().chars().take(80).collect();
    let mut now_watched = false;
    IB_PREFS.with_mut(|p| {
        if p.watched_threads.remove(&tid_b58).is_some() {
            now_watched = false;
        } else {
            let seen = p
                .thread_last_seen
                .get(&tid_b58)
                .map(|(c, _)| (*c).max(reply_count))
                .unwrap_or(reply_count);
            p.watched_threads.insert(
                tid_b58.clone(),
                WatchedIbThread {
                    board_id: board_b58,
                    slug: slug.trim().to_string(),
                    title: clean_title,
                    last_seen_replies: seen,
                    watched_at_ms: ts,
                    is_nsfw,
                },
            );
            cap_watched_threads(&mut p.watched_threads);
            now_watched = true;
        }
        save_ib_prefs(p);
    });
    if !now_watched {
        let active_tid = ACTIVE_IB_ROUTE.lock().ok().and_then(|r| r.1);
        if active_tid != Some(thread_id) {
            let mut tids = HashSet::new();
            tids.insert(thread_id);
            let t_insts = find_ib_thread_instances_for_tids(&tids, active_tid);
            unsubscribe_ib_thread_instances(t_insts);
        }
    }
    now_watched
}

/// Auto-watch a thread when the user posts or replies, if `auto_watch_on_post` is enabled.
pub fn auto_watch_ib_thread_if_enabled(
    board_inst: [u8; 32],
    thread_id: [u8; 32],
    slug: &str,
    title: &str,
    reply_count: u32,
    is_nsfw: bool,
) {
    if !IB_PREFS.peek().auto_watch_on_post {
        return;
    }
    let tid_b58 = bs58::encode(thread_id).into_string();
    let board_b58 = bs58::encode(board_inst).into_string();
    let ts = now_ms();
    let clean_title: String = title.trim().chars().take(80).collect();
    IB_PREFS.with_mut(|p| {
        let seen = p
            .thread_last_seen
            .entry(tid_b58.clone())
            .or_insert((reply_count, ts));
        seen.0 = seen.0.max(reply_count);
        seen.1 = ts;
        let seen_cnt = seen.0;
        cap_thread_last_seen(&mut p.thread_last_seen);
        p.watched_threads
            .entry(tid_b58)
            .and_modify(|w| {
                w.last_seen_replies = w.last_seen_replies.max(seen_cnt);
                if w.title.is_empty() && !clean_title.is_empty() {
                    w.title = clean_title.clone();
                }
                w.is_nsfw = w.is_nsfw || is_nsfw;
            })
            .or_insert(WatchedIbThread {
                board_id: board_b58,
                slug: slug.trim().to_string(),
                title: clean_title,
                last_seen_replies: seen_cnt,
                watched_at_ms: ts,
                is_nsfw,
            });
        cap_watched_threads(&mut p.watched_threads);
        save_ib_prefs(p);
    });
}

pub fn unwatch_ib_thread(tid_b58: &str) {
    let mut removed = false;
    IB_PREFS.with_mut(|p| {
        if p.watched_threads.remove(tid_b58).is_some() {
            save_ib_prefs(p);
            removed = true;
        }
    });
    if removed {
        if let Some(tid) = decode_b58_32(tid_b58) {
            let active_tid = ACTIVE_IB_ROUTE.lock().ok().and_then(|r| r.1);
            if active_tid != Some(tid) {
                let mut tids = HashSet::new();
                tids.insert(tid);
                let t_insts = find_ib_thread_instances_for_tids(&tids, active_tid);
                unsubscribe_ib_thread_instances(t_insts);
            }
        }
    }
}

pub fn prune_ib_watched_threads(tids_b58: &[String]) {
    if tids_b58.is_empty() {
        return;
    }
    let mut removed_tids: HashSet<[u8; 32]> = HashSet::new();
    IB_PREFS.with_mut(|p| {
        let mut changed = false;
        for tid in tids_b58 {
            if p.watched_threads.remove(tid).is_some() {
                changed = true;
                if let Some(decoded) = decode_b58_32(tid) {
                    removed_tids.insert(decoded);
                }
            }
        }
        if changed {
            save_ib_prefs(p);
        }
    });
    if !removed_tids.is_empty() {
        let active_tid = ACTIVE_IB_ROUTE.lock().ok().and_then(|r| r.1);
        let t_insts = find_ib_thread_instances_for_tids(&removed_tids, active_tid);
        unsubscribe_ib_thread_instances(t_insts);
    }
}

pub fn set_ib_auto_watch(enabled: bool) {
    IB_PREFS.with_mut(|p| {
        if p.auto_watch_on_post != enabled {
            p.auto_watch_on_post = enabled;
            save_ib_prefs(p);
        }
    });
}

pub fn toggle_ib_hidden_thread(thread_id: &[u8; 32]) -> bool {
    let tid_b58 = bs58::encode(thread_id).into_string();
    let mut hidden_now = false;
    IB_PREFS.with_mut(|p| {
        if p.hidden_threads.remove(&tid_b58) {
            hidden_now = false;
        } else {
            p.hidden_threads.insert(tid_b58);
            while p.hidden_threads.len() > MAX_HIDDEN_IB_THREADS {
                if let Some(first) = p.hidden_threads.iter().next().cloned() {
                    p.hidden_threads.remove(&first);
                } else {
                    break;
                }
            }
            hidden_now = true;
        }
        save_ib_prefs(p);
    });
    if hidden_now {
        let mut tids = HashSet::new();
        tids.insert(*thread_id);
        let t_insts = find_ib_thread_instances_for_tids(&tids, None);
        unsubscribe_ib_thread_instances(t_insts);
    }
    hidden_now
}

pub fn unhide_ib_threads_batch(tids_b58: &[String]) {
    if tids_b58.is_empty() {
        return;
    }
    IB_PREFS.with_mut(|p| {
        let mut changed = false;
        for tid in tids_b58 {
            if p.hidden_threads.remove(tid) {
                changed = true;
            }
        }
        if changed {
            save_ib_prefs(p);
        }
    });
}

/// Returns `true` if `rep` is still an active unresolved report for Owner/Safety Mods:
/// excludes reports whose thread or post was already removed by Presidio, or that were
/// explicitly dismissed locally.
pub fn is_ib_report_active(
    board: &IbBoardStateV1,
    rep: &IbReportV1,
    dismissed: &BTreeSet<String>,
) -> bool {
    if board.presidio.removed_threads.contains(&rep.thread_id)
        || board.presidio.removed_posts.contains(&rep.post_id)
    {
        return false;
    }
    if board
        .retracted_reports
        .get(&rep.report_id)
        .is_some_and(|ret| ret.matches_report(rep))
    {
        return false;
    }
    let rid_b58 = bs58::encode(rep.report_id).into_string();
    !dismissed.contains(&rid_b58)
}

pub fn has_cancelable_report_for_post(post_id: &[u8; 32]) -> bool {
    let pid_b58 = bs58::encode(post_id).into_string();
    IB_PREFS
        .read()
        .my_report_secrets
        .get(&pid_b58)
        .is_some_and(|v| !v.is_empty())
}

pub fn ib_contract_key(params: &ImageboardParamsV1) -> ContractKey {
    contract_key_for(
        WasmAsset::ImageboardContract,
        Parameters::from(to_cbor_vec(params)),
    )
}

pub fn ib_instance_bytes(params: &ImageboardParamsV1) -> [u8; 32] {
    let key = ib_contract_key(params);
    key.id()
        .as_bytes()
        .try_into()
        .expect("32-byte contract instance id")
}

pub fn is_imageboard_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. } => *key.id(),
        ContractResponse::PutResponse { key } => *key.id(),
        ContractResponse::UpdateResponse { key, .. } => *key.id(),
        ContractResponse::UpdateNotification { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    let Ok(bytes): Result<[u8; 32], _> = id.as_bytes().try_into() else {
        return false;
    };
    let in_gets = PENDING_IB_GETS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&bytes));
    let in_puts = PENDING_IB_PUTS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&bytes));
    let dir_id = ib_instance_bytes(&beta_directory_params());
    in_gets
        || in_puts
        || bytes == dir_id
        || IB_BOARDS.peek().contains_key(&bytes)
        || IB_THREADS.peek().contains_key(&bytes)
}

pub fn handle_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse {
            key,
            contract,
            state,
        } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            if let Some(container) = contract {
                cache_discovered_ib_board_params(bytes, container.params().as_ref());
            }
            let raw = state.as_ref().to_vec();
            apply_live_ib_state(bytes, &raw);
            if let Some(waiters) = PENDING_IB_GETS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes))
            {
                for tx in waiters {
                    let _ = tx.send(Ok(raw.clone()));
                }
            }
            true
        }
        ContractResponse::UpdateNotification { key, update } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            let raw = match update {
                freenet_stdlib::prelude::UpdateData::State(s) => s.as_ref().to_vec(),
                freenet_stdlib::prelude::UpdateData::Delta(d) => d.as_ref().to_vec(),
                freenet_stdlib::prelude::UpdateData::StateAndDelta { state, delta } => {
                    if !delta.as_ref().is_empty() {
                        delta.as_ref().to_vec()
                    } else {
                        state.as_ref().to_vec()
                    }
                }
                _ => return false,
            };
            apply_live_ib_state(bytes, &raw);
            true
        }
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            if let Some(waiters) = PENDING_IB_PUTS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes))
            {
                for tx in waiters {
                    let _ = tx.send(());
                }
            }
            true
        }
        ContractResponse::NotFound { instance_id } => {
            let Ok(bytes): Result<[u8; 32], _> = instance_id.as_bytes().try_into() else {
                return false;
            };
            if let Some(waiters) = PENDING_IB_GETS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes))
            {
                for tx in waiters {
                    let _ = tx.send(Err("Not found on Freenet.".to_string()));
                }
            }
            true
        }
        _ => false,
    }
}

/// Tracks `(thread_instance, reply_post_id)` pairs already pushed for background
/// Thread self-healing during this session so we never loop on repeated renders.
static HEALED_IB_THREAD_REPLIES: LazyLock<Mutex<HashSet<([u8; 32], [u8; 32])>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Return the immutable logical PoW signal target ID (`board_scope_id`) for an
/// Imageboard so community Contest/Defend votes survive future contract WASM upgrades.
/// Falls back to `board_inst` only when board parameters are not known yet.
pub fn ib_pow_signal_target_id(board_inst: [u8; 32]) -> [u8; 32] {
    let cur = resolve_current_board_instance(board_inst);
    if let Some(rec) = resolve_board_record_readonly(cur) {
        return board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    }
    let dir = IB_DIRECTORY.peek();
    for entry in dir.entries.values() {
        let live = ib_board_instance_from_parts(entry.owner_founding, entry.salt, entry.fork_of);
        if live == cur || live == board_inst {
            return board_scope_id(&entry.owner_founding, &entry.salt, entry.fork_of);
        }
    }
    cur
}

/// Build `(canonical_scope_id, alias_instance_ids)` for an Imageboard across the active
/// WASM plus all recorded historical `LEGACY_IMAGEBOARD_CONTRACTS` generations.
pub fn ib_pow_signal_aliases_for_parts(
    owner_founding: [u8; 32],
    salt: [u8; 16],
    fork_of: Option<[u8; 32]>,
) -> ([u8; 32], Vec<[u8; 32]>) {
    let canonical = board_scope_id(&owner_founding, &salt, fork_of);
    let params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding,
        salt,
        fork_of,
    };
    let mut aliases = Vec::with_capacity(1 + LEGACY_IMAGEBOARD_CONTRACTS.len());
    aliases.push(ib_instance_bytes(&params));
    for gen in LEGACY_IMAGEBOARD_CONTRACTS.iter() {
        let leg = ib_instance_bytes_for_code_hash(gen.code_hash, &params);
        if !aliases.contains(&leg) {
            aliases.push(leg);
        }
    }
    (canonical, aliases)
}

/// Read the Imageboards PoW signal snapshot with all historical `v1`/`v2`/`v3`+ board
/// instance IDs folded into each board's immutable `board_scope_id`, returning both
/// the folded snapshot and the deduplicated list of canonical directory target IDs.
pub fn read_ib_pow_signal_snapshot(
    engine: PowSignalEngine,
) -> (PowSignalReadSnapshot, Vec<[u8; 32]>) {
    let raw = read_pow_signal_snapshot(PowSignalScope::ImageboardsDirectory, engine);
    let dir = IB_DIRECTORY.read();
    let prefs = IB_PREFS.read();

    let mut groups_map: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
    let mut dir_targets: Vec<[u8; 32]> = Vec::with_capacity(dir.entries.len());
    let mut seen_dir: HashSet<[u8; 32]> = HashSet::new();

    for (&raw_inst, entry) in &dir.entries {
        let (canonical, mut aliases) =
            ib_pow_signal_aliases_for_parts(entry.owner_founding, entry.salt, entry.fork_of);
        if !aliases.contains(&raw_inst) {
            aliases.push(raw_inst);
        }
        let slot = groups_map.entry(canonical).or_default();
        for a in aliases {
            if !slot.contains(&a) {
                slot.push(a);
            }
        }
        if seen_dir.insert(canonical) {
            dir_targets.push(canonical);
        }
    }
    for rec in prefs.known_boards.values() {
        let (canonical, aliases) =
            ib_pow_signal_aliases_for_parts(rec.owner_founding, rec.salt, rec.fork_of);
        let slot = groups_map.entry(canonical).or_default();
        for a in aliases {
            if !slot.contains(&a) {
                slot.push(a);
            }
        }
        if !slot.contains(&rec.board_instance) {
            slot.push(rec.board_instance);
        }
    }
    drop(prefs);
    drop(dir);

    let groups: Vec<([u8; 32], Vec<[u8; 32]>)> = groups_map.into_iter().collect();
    (raw.with_alias_groups(&groups), dir_targets)
}

/// Compare two author self-delete records using the same precedence as `fora-imageboard-core`.
fn ib_author_delete_replaces(cur: &IbAuthorDeleteV1, incoming: &IbAuthorDeleteV1) -> bool {
    let cur_rank = (cur.kind, cur.deleted_at_ms);
    let inc_rank = (incoming.kind, incoming.deleted_at_ms);
    if inc_rank != cur_rank {
        return inc_rank > cur_rank;
    }
    to_cbor_vec(incoming) < to_cbor_vec(cur)
}

/// Resolve the strongest verified author self-delete for `post_id` across cached Board & Thread states.
pub fn effective_ib_author_delete<'a>(
    board: Option<&'a IbBoardStateV1>,
    thread: Option<&'a IbThreadStateV1>,
    post_id: &[u8; 32],
) -> Option<&'a IbAuthorDeleteV1> {
    let b_del = board.and_then(|b| b.author_deletes.get(post_id));
    let t_del = thread.and_then(|t| t.author_deletes.get(post_id));
    match (b_del, t_del) {
        (Some(bd), Some(td)) => {
            if ib_author_delete_replaces(bd, td) {
                Some(td)
            } else {
                Some(bd)
            }
        }
        (Some(bd), None) => Some(bd),
        (None, Some(td)) => Some(td),
        (None, None) => None,
    }
}

/// Compare two edits with the same precedence order enforced by `fora-imageboard-core`.
fn ib_edit_replaces(cur: &IbPostEditV1, incoming: &IbPostEditV1) -> bool {
    let cur_rank = (cur.kind, cur.version, cur.edited_at_ms);
    let inc_rank = (incoming.kind, incoming.version, incoming.edited_at_ms);
    if inc_rank != cur_rank {
        return inc_rank > cur_rank;
    }
    to_cbor_vec(incoming) < to_cbor_vec(cur)
}

/// Resolve the winning edit for `post_id` across cached Thread and Board states.
pub fn effective_ib_post_edit<'a>(
    board: Option<&'a IbBoardStateV1>,
    thread: Option<&'a IbThreadStateV1>,
    post_id: &[u8; 32],
) -> Option<&'a IbPostEditV1> {
    let b_edit = board.and_then(|b| b.post_edits.get(post_id));
    let t_edit = thread.and_then(|t| t.edits.get(post_id));
    match (b_edit, t_edit) {
        (Some(be), Some(te)) => {
            if ib_edit_replaces(be, te) {
                Some(te)
            } else {
                Some(be)
            }
        }
        (Some(be), None) => Some(be),
        (None, Some(te)) => Some(te),
        (None, None) => None,
    }
}

/// Return the effective `(subject, body)` for a post after applying an optional verified edit.
pub fn effective_ib_post_text(post: &IbPostV1, edit: Option<&IbPostEditV1>) -> (String, String) {
    match edit {
        Some(ed) => (
            ed.subject.clone().unwrap_or_else(|| post.subject.clone()),
            ed.body.clone(),
        ),
        None => (post.subject.clone(), post.body.clone()),
    }
}

/// Pure CRDT merge of two `IbBoardStateV1` snapshots for client live cache:
/// never discards newer local replies or threads when an older Freenet snapshot arrives.
pub(crate) fn merge_live_board_state(
    cur: &mut IbBoardStateV1,
    incoming: IbBoardStateV1,
    board_rec: Option<&LocalIbBoardRecord>,
) {
    if let Some(rec) = board_rec {
        if cur
            .merge(rec.owner_founding, rec.salt, rec.fork_of, &incoming)
            .is_ok()
        {
            return;
        }
    }
    // Fallback lossless union if board parameters aren't hydrated yet.
    if incoming.config_version > cur.config_version {
        cur.config = incoming.config;
        cur.config_version = incoming.config_version;
        cur.config_owner_keys = incoming.config_owner_keys;
        cur.config_signature = incoming.config_signature;
    }
    let prev_epoch = cur.presidio.epoch;
    let inc_epoch = incoming.presidio.epoch;
    if (
        incoming.presidio.epoch,
        incoming.presidio.last_heartbeat_ms,
        incoming.presidio.last_signer,
    ) > (
        cur.presidio.epoch,
        cur.presidio.last_heartbeat_ms,
        cur.presidio.last_signer,
    ) {
        cur.presidio = incoming.presidio;
    }
    if inc_epoch > prev_epoch {
        cur.epoch_media_ids = incoming.epoch_media_ids;
    } else if inc_epoch == prev_epoch {
        cur.epoch_media_ids.extend(incoming.epoch_media_ids);
    }
    cur.created_at_ms = cur.created_at_ms.min(incoming.created_at_ms);
    for (tid, ot) in incoming.threads {
        match cur.threads.get_mut(&tid) {
            None => {
                cur.threads.insert(tid, ot);
            }
            Some(existing) => {
                existing.reply_count = existing.reply_count.max(ot.reply_count);
                existing.media_count = existing.media_count.max(ot.media_count);
                existing.last_bump_ms = existing.last_bump_ms.max(ot.last_bump_ms);
                existing.locked = existing.locked || ot.locked;
                let mut by_id: BTreeMap<[u8; 32], IbPostV1> = BTreeMap::new();
                for r in existing
                    .last_replies
                    .iter()
                    .chain(ot.last_replies.iter())
                {
                    by_id.entry(r.post_id).or_insert_with(|| r.clone());
                }
                let mut merged_reps: Vec<IbPostV1> = by_id.into_values().collect();
                merged_reps.sort_by_key(|r| (r.created_at_ms, r.post_id));
                if merged_reps.len() > MAX_PREVIEW_REPLIES {
                    let drop_n = merged_reps.len() - MAX_PREVIEW_REPLIES;
                    merged_reps.drain(0..drop_n);
                }
                existing.last_replies = merged_reps;
            }
        }
    }
    for (pid, inc_edit) in incoming.post_edits {
        match cur.post_edits.get(&pid) {
            None => {
                cur.post_edits.insert(pid, inc_edit);
            }
            Some(existing_edit) => {
                if ib_edit_replaces(existing_edit, &inc_edit) {
                    cur.post_edits.insert(pid, inc_edit);
                }
            }
        }
    }
    for (pid, inc_del) in incoming.author_deletes {
        match cur.author_deletes.get(&pid) {
            None => {
                cur.author_deletes.insert(pid, inc_del);
            }
            Some(existing_del) => {
                if ib_author_delete_replaces(existing_del, &inc_del) {
                    cur.author_deletes.insert(pid, inc_del);
                }
            }
        }
    }
    for (rid, ret) in incoming.retracted_reports {
        cur.retracted_reports.entry(rid).or_insert(ret);
    }
    for (rid, rep) in incoming.reports {
        cur.reports.entry(rid).or_insert(rep);
    }
    cur.enforce_caps();
}

/// Pure CRDT merge of two `IbThreadStateV1` snapshots for client live cache:
/// preserves the union of all non-removed replies and adopts newer moderation/PoW state.
pub(crate) fn merge_live_thread_state(cur: &mut IbThreadStateV1, incoming: IbThreadStateV1) {
    if cur.fork_origin_scope.is_none() && incoming.fork_origin_scope.is_some() {
        cur.fork_origin_scope = incoming.fork_origin_scope;
    }
    if cur.op.is_none() && incoming.op.is_some() {
        cur.op = incoming.op;
    }
    cur.pow_bits_reply = cur.pow_bits_reply.max(incoming.pow_bits_reply);
    cur.pow_bits_media = cur.pow_bits_media.max(incoming.pow_bits_media);
    if let Some(op_pol) = incoming.pow_policy {
        let take = match &cur.pow_policy {
            None => true,
            Some(cp) => op_pol.version > cp.version,
        };
        if take {
            cur.pow_policy = Some(op_pol);
        }
    }
    if let Some(om) = incoming.moderation {
        let take = match &cur.moderation {
            None => true,
            Some(cm) => om.version > cm.version,
        };
        if take {
            cur.moderation = Some(om);
        }
    }
    for (pid, rep) in incoming.replies {
        cur.replies.entry(pid).or_insert(rep);
    }
    for (pid, inc_edit) in incoming.edits {
        match cur.edits.get(&pid) {
            None => {
                cur.edits.insert(pid, inc_edit);
            }
            Some(existing_edit) => {
                if ib_edit_replaces(existing_edit, &inc_edit) {
                    cur.edits.insert(pid, inc_edit);
                }
            }
        }
    }
    for (pid, inc_del) in incoming.author_deletes {
        match cur.author_deletes.get(&pid) {
            None => {
                cur.author_deletes.insert(pid, inc_del);
            }
            Some(existing_del) => {
                if ib_author_delete_replaces(existing_del, &inc_del) {
                    cur.author_deletes.insert(pid, inc_del);
                }
            }
        }
    }
    if let Some(m) = &cur.moderation {
        cur.replies.retain(|pid, _| !m.removed_posts.contains(pid));
    }
    if cur.replies.len() > MAX_REPLIES_PER_THREAD {
        let mut order: Vec<(u64, [u8; 32])> = cur
            .replies
            .iter()
            .map(|(pid, r)| (r.created_at_ms, *pid))
            .collect();
        order.sort();
        for (_, pid) in order.into_iter().skip(MAX_REPLIES_PER_THREAD) {
            cur.replies.remove(&pid);
        }
    }
    let op_ref = cur.op.as_ref();
    let replies_ref = &cur.replies;
    cur.edits.retain(|pid, edit| {
        if let Some(op) = op_ref {
            if op.post_id == *pid {
                if edit.kind == IbPostEditKindV1::AuthorQuickEdit {
                    let next_ts = replies_ref.values().map(|r| r.created_at_ms).min();
                    return next_ts.is_none_or(|t| edit.edited_at_ms < t);
                }
                return true;
            }
        }
        if let Some(rep) = replies_ref.get(pid) {
            if edit.kind == IbPostEditKindV1::AuthorQuickEdit {
                let next_ts = replies_ref
                    .values()
                    .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                    .map(|o| o.created_at_ms)
                    .min();
                return next_ts.is_none_or(|t| edit.edited_at_ms < t);
            }
            return true;
        }
        false
    });
    let op_ref_del = cur.op.as_ref();
    let replies_ref_del = &cur.replies;
    cur.author_deletes.retain(|pid, del| {
        if pid != &del.post_id {
            return false;
        }
        op_ref_del.is_some_and(|op| op.post_id == *pid) || replies_ref_del.contains_key(pid)
    });
}

/// Minimum value for deterministic 7-digit 4chan-style post numbers (`1_000_000..=9_999_999`).
/// Staying `>= 1_000_000` avoids colliding with legacy small sequential quotes (`>>1`, `>>2`, …).
pub const STABLE_POST_NO_MIN: u64 = 1_000_000;
const STABLE_POST_NO_SPAN: u64 = 9_000_000;

/// Derive a permanent, 7-digit 4chan-style post number (`1_000_000..=9_999_999`)
/// directly from `post_id: [u8; 32]`.
///
/// Because `post_id` is cryptographically fixed at authoring time, a post's number
/// never shifts when earlier posts are removed by moderation or when replies arrive
/// out-of-order across Freenet nodes.
pub fn stable_post_no(post_id: &[u8; 32]) -> u64 {
    let raw = u64::from_be_bytes([
        post_id[0], post_id[1], post_id[2], post_id[3],
        post_id[4], post_id[5], post_id[6], post_id[7],
    ]);
    STABLE_POST_NO_MIN + (raw % STABLE_POST_NO_SPAN)
}

/// Assemble deterministic ordered posts (OP + chronological replies, each keyed by its
/// immutable 7-digit `stable_post_no`) for a thread by union-merging the standalone
/// `Thread` contract with `Board.threads[tid].last_replies` (deduplicated by `post_id`
/// and respecting both Board presidio and Thread moderation removals).
/// Also returns any valid non-removed preview replies present on `Board` that are missing
/// from `Thread`, enabling silent background self-healing of split-brain threads.
pub fn assemble_thread_posts(
    board: &IbBoardStateV1,
    thread_state: Option<&IbThreadStateV1>,
    tid: [u8; 32],
) -> (Vec<(u64, IbPostV1)>, Vec<IbPostV1>) {
    if board.presidio.removed_threads.contains(&tid) {
        return (Vec::new(), Vec::new());
    }
    let mut ordered_posts: Vec<(u64, IbPostV1)> = Vec::new();
    let op_opt = thread_state
        .and_then(|ts| ts.op.clone())
        .or_else(|| board.threads.get(&tid).map(|s| s.op.clone()));
    if let Some(op) = op_opt {
        ordered_posts.push((stable_post_no(&op.post_id), op));
    }

    let thread_removed = thread_state
        .and_then(|ts| ts.moderation.as_ref())
        .map(|m| &m.removed_posts);
    let board_removed = &board.presidio.removed_posts;
    let blocked_hashes = &board.presidio.blocked_media_hashes;

    let is_removed = |rep: &IbPostV1| -> bool {
        board_removed.contains(&rep.post_id)
            || thread_removed.is_some_and(|s| s.contains(&rep.post_id))
            || rep
                .media
                .as_ref()
                .is_some_and(|m| blocked_hashes.contains(&m.sha256))
    };

    let mut by_id: BTreeMap<[u8; 32], IbPostV1> = BTreeMap::new();
    if let Some(ts) = thread_state {
        for (pid, rep) in &ts.replies {
            if !is_removed(rep) {
                by_id.insert(*pid, rep.clone());
            }
        }
    }

    let mut missing_from_thread: Vec<IbPostV1> = Vec::new();
    if let Some(summary) = board.threads.get(&tid) {
        for rep in &summary.last_replies {
            if is_removed(rep) {
                continue;
            }
            if thread_state.is_some_and(|ts| !ts.replies.contains_key(&rep.post_id)) {
                missing_from_thread.push(rep.clone());
            }
            by_id.entry(rep.post_id).or_insert_with(|| rep.clone());
        }
    }

    let mut reps: Vec<IbPostV1> = by_id.into_values().collect();
    reps.sort_by_key(|r| (r.created_at_ms, r.post_id));
    for r in reps {
        ordered_posts.push((stable_post_no(&r.post_id), r));
    }

    (ordered_posts, missing_from_thread)
}

/// Background self-heal: when a loaded standalone `Thread` contract is missing valid
/// replies that already exist in `Board.threads[tid].last_replies` (e.g. from an earlier
/// cross-node inline reply whose Thread `Update` missed), merge and republish them once.
pub async fn heal_ib_thread_from_board_preview(board_instance: [u8; 32], thread_id: [u8; 32]) {
    let Some(rec) = resolve_board_record_readonly(board_instance) else {
        return;
    };
    let Some(board) = IB_BOARDS.peek().get(&board_instance).cloned() else {
        return;
    };
    let thread_params = ImageboardParamsV1::Thread {
        protocol_version: PROTOCOL_VERSION,
        board_instance,
        owner_founding: rec.owner_founding,
        thread_id,
    };
    let thread_inst = ib_instance_bytes(&thread_params);
    let Some(mut ts) = IB_THREADS.peek().get(&thread_inst).cloned() else {
        return;
    };
    let (_, missing) = assemble_thread_posts(&board, Some(&ts), thread_id);
    if missing.is_empty() {
        return;
    }

    let mut to_push: Vec<IbPostV1> = Vec::new();
    if let Ok(mut healed) = HEALED_IB_THREAD_REPLIES.lock() {
        for rep in missing {
            if healed.insert((thread_inst, rep.post_id)) {
                to_push.push(rep);
            }
        }
    }
    if to_push.is_empty() {
        return;
    }

    for rep in to_push {
        ts.replies.entry(rep.post_id).or_insert(rep);
    }
    if ts.op.is_none() {
        ts.op = board.threads.get(&thread_id).map(|s| s.op.clone());
    }
    IB_THREADS.with_mut(|m| {
        if let Some(cur) = m.get_mut(&thread_inst) {
            merge_live_thread_state(cur, ts.clone());
        } else {
            m.insert(thread_inst, ts.clone());
        }
    });
    let _ = update_ib_contract(&thread_params, &ImageboardStateV1::Thread(ts)).await;
}

fn apply_live_ib_state(instance: [u8; 32], raw: &[u8]) {
    if raw.is_empty() {
        return;
    }
    let Ok(decoded) = fora_core::cbor_de::decode_slice::<ImageboardStateV1>(raw) else {
        return;
    };
    match decoded {
        ImageboardStateV1::BetaDirectory(dir) => {
            IB_DIRECTORY.with_mut(|cur| {
                let _ = cur.merge(&dir);
            });
            *IB_DIRECTORY_SYNCED.write() = true;
            // Keep known_boards populated with directory metadata (mapped to current WASM IDs)
            // so URLs and v1->v2 legacy links work seamlessly.
            IB_PREFS.with_mut(|p| {
                let mut changed = false;
                for (inst, entry) in &dir.entries {
                    let cur_inst =
                        ib_board_instance_from_parts(entry.owner_founding, entry.salt, entry.fork_of);
                    if *inst != cur_inst {
                        if let Ok(mut map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
                            map.insert(*inst, cur_inst);
                        }
                    }
                    if is_inst_burned(&p.burn_salts, &p.burned_owner_hashes, cur_inst)
                        || is_inst_burned(&p.burn_salts, &p.burned_owner_hashes, *inst)
                    {
                        continue;
                    }
                    let key = bs58::encode(cur_inst).into_string();
                    let entry_slug = entry.slug.trim();
                    if !entry_slug.is_empty()
                        && (p.favorites.contains(&key) || p.saved_boards.contains(&key))
                        && p.board_slugs.get(&key).map(|s| s.as_str()) != Some(entry_slug)
                    {
                        p.board_slugs.insert(key.clone(), entry_slug.to_string());
                        changed = true;
                    }
                    if let Some(existing) = p.known_boards.get_mut(&key) {
                        if existing.slug.as_deref() != Some(entry.slug.as_str())
                            && !entry.slug.trim().is_empty()
                        {
                            existing.slug = Some(entry.slug.clone());
                            changed = true;
                        }
                    } else {
                        p.known_boards.insert(
                            key,
                            LocalIbBoardRecord {
                                board_instance: cur_inst,
                                owner_founding: entry.owner_founding,
                                salt: entry.salt,
                                fork_of: entry.fork_of,
                                owner_seed: None,
                                safety_mod_seed: None,
                                slug: (!entry.slug.trim().is_empty()).then(|| entry.slug.clone()),
                            },
                        );
                        changed = true;
                    }
                }
                if changed {
                    save_ib_prefs(p);
                }
            });
        }
        ImageboardStateV1::Board(board) => {
            let board_b58 = bs58::encode(instance).into_string();
            let rec_opt = resolve_board_record_readonly(instance);
            let mut merged_for_tm: Option<IbBoardStateV1> = None;
            IB_BOARDS.with_mut(|m| {
                if let Some(cur) = m.get_mut(&instance) {
                    merge_live_board_state(cur, board, rec_opt.as_ref());
                    merged_for_tm = Some(cur.clone());
                } else {
                    merged_for_tm = Some(board.clone());
                    m.insert(instance, board);
                }
            });
            if let Some(snapshot) = merged_for_tm {
                if !snapshot.config.slug.trim().is_empty() {
                    let slug = snapshot.config.slug.trim().to_string();
                    IB_PREFS.with_mut(|p| {
                        let mut changed = false;
                        let mut vault_changed = false;
                        if let Some(rec) = p.known_boards.get_mut(&board_b58) {
                            if rec.slug.as_deref() != Some(slug.as_str()) {
                                rec.slug = Some(slug.clone());
                                changed = true;
                            }
                        }
                        if (p.favorites.contains(&board_b58)
                            || p.saved_boards.contains(&board_b58)
                            || p.known_boards.contains_key(&board_b58))
                            && p.board_slugs.get(&board_b58).map(|s| s.as_str())
                                != Some(slug.as_str())
                        {
                            p.board_slugs.insert(board_b58.clone(), slug);
                            changed = true;
                            vault_changed = true;
                        }
                        if vault_changed {
                            save_ib_prefs_and_sync_vault(p);
                        } else if changed {
                            save_ib_prefs(p);
                        }
                    });
                }
                crate::components::app::ib_time_machine::record_board_observation(
                    instance, &snapshot,
                );
            }
        }
        ImageboardStateV1::Thread(thread) => {
            IB_THREADS.with_mut(|m| {
                if let Some(cur) = m.get_mut(&instance) {
                    merge_live_thread_state(cur, thread);
                } else {
                    m.insert(instance, thread);
                }
            });
        }
    }
}

#[cfg(not(feature = "no-sync"))]
async fn put_ib_contract(
    params: &ImageboardParamsV1,
    state: &ImageboardStateV1,
    subscribe: bool,
) -> Result<[u8; 32], String> {
    let key = ib_contract_key(params);
    let instance: [u8; 32] = key.id().as_bytes().try_into().unwrap();
    let code = load_contract_code(WasmAsset::ImageboardContract).await?;
    let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        Parameters::from(to_cbor_vec(params)),
    )));
    let (tx, rx) = oneshot::channel();
    if let Ok(mut m) = PENDING_IB_PUTS.lock() {
        m.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Put {
        contract: container,
        state: WrappedState::new(to_cbor_vec(state)),
        related_contracts: Default::default(),
        subscribe,
        blocking_subscribe: false,
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut m) = PENDING_IB_PUTS.lock() {
            m.remove(&instance);
        }
        return Err(err.to_string());
    }
    if subscribe {
        match params {
            ImageboardParamsV1::Board { .. } => note_ib_board_subscribed(instance),
            ImageboardParamsV1::Thread {
                board_instance,
                thread_id,
                ..
            } => note_ib_thread_subscribed(*board_instance, *thread_id, instance),
            _ => {}
        }
    }
    let timeout = crate::util::sleep(std::time::Duration::from_secs(30));
    futures::pin_mut!(rx, timeout);
    let _ = futures::future::select(rx, timeout).await;
    if let Ok(mut m) = PENDING_IB_PUTS.lock() {
        m.remove(&instance);
    }
    Ok(instance)
}

#[cfg(feature = "no-sync")]
async fn put_ib_contract(
    params: &ImageboardParamsV1,
    _state: &ImageboardStateV1,
    _subscribe: bool,
) -> Result<[u8; 32], String> {
    Ok(ib_instance_bytes(params))
}

#[cfg(not(feature = "no-sync"))]
async fn update_ib_contract(
    params: &ImageboardParamsV1,
    state: &ImageboardStateV1,
) -> Result<(), String> {
    let key = ib_contract_key(params);
    let instance: [u8; 32] = key.id().as_bytes().try_into().unwrap();
    let (tx, rx) = oneshot::channel();
    if let Ok(mut m) = PENDING_IB_PUTS.lock() {
        m.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Update {
        key,
        data: UpdateData::State(to_cbor_vec(state).into()),
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut m) = PENDING_IB_PUTS.lock() {
            m.remove(&instance);
        }
        // Fallback to PUT if node doesn't hold the contract yet.
        let _ = put_ib_contract(params, state, true).await;
        return Err(err.to_string());
    }
    let timeout = crate::util::sleep(std::time::Duration::from_secs(10));
    futures::pin_mut!(rx, timeout);
    let confirmed = matches!(
        futures::future::select(rx, timeout).await,
        futures::future::Either::Left((Ok(()), _))
    );
    if !confirmed {
        if let Ok(mut m) = PENDING_IB_PUTS.lock() {
            m.remove(&instance);
        }
        // If Update wasn't acknowledged (e.g. node didn't hold the contract locally yet),
        // fall back to PUT so Freenet fetches/merges the CRDT state on the network.
        let _ = put_ib_contract(params, state, true).await;
    }
    Ok(())
}

#[cfg(feature = "no-sync")]
async fn update_ib_contract(
    _params: &ImageboardParamsV1,
    _state: &ImageboardStateV1,
) -> Result<(), String> {
    Ok(())
}

#[cfg(not(feature = "no-sync"))]
pub async fn get_ib_contract(instance: [u8; 32], subscribe: bool) -> Result<Vec<u8>, String> {
    get_ib_contract_with_timeout(instance, subscribe, 20).await
}

#[cfg(not(feature = "no-sync"))]
async fn get_ib_contract_with_timeout(
    instance: [u8; 32],
    subscribe: bool,
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    get_ib_contract_with_timeout_opts(instance, subscribe, timeout_secs, false).await
}

#[cfg(not(feature = "no-sync"))]
async fn get_ib_contract_with_timeout_opts(
    instance: [u8; 32],
    subscribe: bool,
    timeout_secs: u64,
    return_contract_code: bool,
) -> Result<Vec<u8>, String> {
    let (tx, rx) = oneshot::channel();
    if let Ok(mut m) = PENDING_IB_GETS.lock() {
        m.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: ContractInstanceId::new(instance),
        return_contract_code,
        subscribe,
        blocking_subscribe: false,
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut m) = PENDING_IB_GETS.lock() {
            m.remove(&instance);
        }
        return Err(err.to_string());
    }
    let timeout = crate::util::sleep(std::time::Duration::from_secs(timeout_secs));
    futures::pin_mut!(rx, timeout);
    match futures::future::select(rx, timeout).await {
        futures::future::Either::Left((Ok(res), _)) => res,
        _ => {
            if let Ok(mut m) = PENDING_IB_GETS.lock() {
                m.remove(&instance);
            }
            Err("Timed out fetching imageboard from Freenet.".to_string())
        }
    }
}

#[cfg(feature = "no-sync")]
pub async fn get_ib_contract(_instance: [u8; 32], _subscribe: bool) -> Result<Vec<u8>, String> {
    Err("Offline preview mode.".to_string())
}

#[cfg(feature = "no-sync")]
async fn get_ib_contract_with_timeout(
    _instance: [u8; 32],
    _subscribe: bool,
    _timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    Err("Offline preview mode.".to_string())
}

#[cfg(feature = "no-sync")]
async fn get_ib_contract_with_timeout_opts(
    _instance: [u8; 32],
    _subscribe: bool,
    _timeout_secs: u64,
    _return_contract_code: bool,
) -> Result<Vec<u8>, String> {
    Err("Offline preview mode.".to_string())
}

struct BetaDirFetchGuard;
impl Drop for BetaDirFetchGuard {
    fn drop(&mut self) {
        BETA_DIR_FETCH_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

struct InFlightBoardGuard([u8; 32]);
impl Drop for InFlightBoardGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = IN_FLIGHT_IB_BOARD_FETCH.lock() {
            s.remove(&self.0);
        }
    }
}

pub async fn fetch_beta_directory() {
    let now = now_ms();
    let has_cached = !IB_DIRECTORY.peek().entries.is_empty();
    let recent = LAST_BETA_DIR_FETCH_MS
        .lock()
        .ok()
        .is_some_and(|last| *last > 0 && now.saturating_sub(*last) < BETA_DIR_FETCH_COOLDOWN_MS);
    if has_cached && recent {
        return;
    }
    if BETA_DIR_FETCH_IN_FLIGHT.swap(true, Ordering::SeqCst) {
        return;
    }
    let _guard = BetaDirFetchGuard;
    struct IbDirLoadingGuard;
    impl Drop for IbDirLoadingGuard {
        fn drop(&mut self) {
            #[cfg(target_arch = "wasm32")]
            crate::util::defer(|| {
                *IB_DIRECTORY_LOADING.write() = false;
            });
        }
    }
    struct IbDirMigratingGuard;
    impl Drop for IbDirMigratingGuard {
        fn drop(&mut self) {
            #[cfg(target_arch = "wasm32")]
            crate::util::defer(|| {
                *IB_DIRECTORY_MIGRATING.write() = false;
            });
        }
    }
    *IB_DIRECTORY_LOADING.write() = true;
    let _loading_guard = IbDirLoadingGuard;

    let dir_params = beta_directory_params();
    let dir_id = ib_instance_bytes(&dir_params);
    let active_code_hash_b58 =
        bs58::encode(WasmAsset::ImageboardContract.code_hash_bytes()).into_string();
    let already_probed = LEGACY_DIR_PROBED.load(Ordering::SeqCst)
        || IB_PREFS.peek().legacy_dir_probed_code_hash.as_deref()
            == Some(active_code_hash_b58.as_str());
    // Use a shorter initial timeout when legacy generations exist and have not
    // yet been probed, so a post-upgrade carry-forward starts within ~7s rather
    // than waiting 15s on a brand-new contract key.
    let initial_timeout_secs = if !LEGACY_IMAGEBOARD_CONTRACTS.is_empty() && !already_probed {
        7
    } else {
        15
    };
    let live_ok = get_ib_contract_with_timeout(dir_id, true, initial_timeout_secs)
        .await
        .is_ok();
    if live_ok {
        *IB_DIRECTORY_SYNCED.write() = true;
        if let Ok(mut last) = LAST_BETA_DIR_FETCH_MS.lock() {
            *last = now_ms();
        }
    }

    // On a cold direct link, WebSocket connection often becomes ready before
    // `IB_PREFS` finishes loading from `chat_delegate`. Wait briefly for prefs
    // before deciding whether legacy directory probes are needed, so already-
    // migrated nodes do not spend seconds probing legacy generations unnecessarily.
    let mut already_probed_now = already_probed;
    if !LEGACY_IMAGEBOARD_CONTRACTS.is_empty() && !already_probed_now {
        if !*IB_PREFS_LOADED_SIGNAL.peek() {
            for _ in 0..16 {
                crate::util::sleep(std::time::Duration::from_millis(150)).await;
                if *IB_PREFS_LOADED_SIGNAL.peek() {
                    break;
                }
            }
        }
        already_probed_now = LEGACY_DIR_PROBED.load(Ordering::SeqCst)
            || IB_PREFS.peek().legacy_dir_probed_code_hash.as_deref()
                == Some(active_code_hash_b58.as_str());
    }

    // Lazy backward probe across legacy Imageboard WASM generations (e.g. v1..v5)
    // once per active contract code hash so existing Beta Directory boards carry
    // forward automatically without re-showing the migration banner on every reload.
    if !LEGACY_IMAGEBOARD_CONTRACTS.is_empty() && !already_probed_now {
        let show_migrating_banner = !live_ok || IB_DIRECTORY.peek().entries.is_empty();
        let _migrating_guard = if show_migrating_banner {
            *IB_DIRECTORY_MIGRATING.write() = true;
            Some(IbDirMigratingGuard)
        } else {
            None
        };
        let legacy_ids: Vec<[u8; 32]> = LEGACY_IMAGEBOARD_CONTRACTS
            .iter()
            .rev()
            .take(5)
            .map(|gen| ib_instance_bytes_for_code_hash(gen.code_hash, &dir_params))
            .filter(|&legacy_dir_id| legacy_dir_id != dir_id)
            .collect();
        let probe_results = futures::future::join_all(
            legacy_ids
                .into_iter()
                .map(|legacy_dir_id| get_ib_contract_with_timeout(legacy_dir_id, false, 7)),
        )
        .await;
        let mut carried_any = false;
        for res in probe_results {
            if let Ok(raw) = res {
                if let Ok(ImageboardStateV1::BetaDirectory(mut legacy_dir)) =
                    fora_core::cbor_de::decode_slice::<ImageboardStateV1>(&raw)
                {
                    if legacy_dir.validate().is_ok() && !legacy_dir.entries.is_empty() {
                        // Drop legacy entries whose active board is already delisted
                        // or already represented in the live directory (prevents delisted
                        // test boards or stepped-down boards from resurrecting across reloads).
                        let live_snapshot = IB_DIRECTORY.peek().clone();
                        legacy_dir.entries.retain(|raw_inst, entry| {
                            let cur_inst = ib_board_instance_from_parts(
                                entry.owner_founding,
                                entry.salt,
                                entry.fork_of,
                            );
                            !live_snapshot.delisted.contains_key(raw_inst)
                                && !live_snapshot.delisted.contains_key(&cur_inst)
                                && !live_snapshot.entries.contains_key(&cur_inst)
                        });
                        if !legacy_dir.entries.is_empty() {
                            IB_DIRECTORY.with_mut(|cur| {
                                if cur.merge(&legacy_dir).is_ok() {
                                    carried_any = true;
                                }
                            });
                            // Populate known_boards + legacy map from carried-forward entries
                            apply_live_ib_state(
                                dir_id,
                                &to_cbor_vec(&ImageboardStateV1::BetaDirectory(legacy_dir)),
                            );
                        }
                    }
                }
            }
        }
        LEGACY_DIR_PROBED.store(true, Ordering::SeqCst);
        if live_ok || carried_any || !IB_DIRECTORY.peek().entries.is_empty() {
            let mut updated_prefs = IB_PREFS.peek().clone();
            if updated_prefs.legacy_dir_probed_code_hash.as_deref()
                != Some(active_code_hash_b58.as_str())
            {
                updated_prefs.legacy_dir_probed_code_hash = Some(active_code_hash_b58);
                *IB_PREFS.write() = updated_prefs.clone();
                save_ib_prefs(&updated_prefs);
            }
        }
        if carried_any {
            let merged = IB_DIRECTORY.peek().clone();
            let _ = put_ib_contract(&dir_params, &ImageboardStateV1::BetaDirectory(merged), true).await;
            if let Ok(mut last) = LAST_BETA_DIR_FETCH_MS.lock() {
                *last = now_ms();
            }
        }
        *IB_DIRECTORY_SYNCED.write() = true;
    } else if !live_ok {
        *IB_DIRECTORY_SYNCED.write() = true;
    }
}

struct IbActiveMigrationGuard;
impl IbActiveMigrationGuard {
    fn enter() -> Self {
        #[cfg(target_arch = "wasm32")]
        crate::util::defer(|| {
            let cur = *IB_ACTIVE_MIGRATIONS.peek();
            *IB_ACTIVE_MIGRATIONS.write() = cur.saturating_add(1);
        });
        Self
    }
}
impl Drop for IbActiveMigrationGuard {
    fn drop(&mut self) {
        #[cfg(target_arch = "wasm32")]
        crate::util::defer(|| {
            let cur = *IB_ACTIVE_MIGRATIONS.peek();
            *IB_ACTIVE_MIGRATIONS.write() = cur.saturating_sub(1);
        });
    }
}

/// Fetch a board contract on the active WASM; on `NotFound` / miss, lazily probe
/// legacy Imageboard WASM generations (`v1..v4`), validate fail-closed, and carry
/// forward onto the active contract key automatically!
pub async fn fetch_ib_board_with_migration(
    board_instance: [u8; 32],
    subscribe: bool,
) -> Result<Vec<u8>, String> {
    let cur_inst = resolve_current_board_instance(board_instance);
    let now = now_ms();
    let has_cached = IB_BOARDS.peek().contains_key(&cur_inst);
    let has_params = resolve_board_record_readonly(cur_inst).is_some();
    let recent = LAST_IB_BOARD_FETCH_MS.lock().ok().is_some_and(|m| {
        m.get(&cur_inst)
            .is_some_and(|&ts| now.saturating_sub(ts) < IB_BOARD_FETCH_COOLDOWN_MS)
    });
    let already_subscribed = !subscribe
        || crate::components::app::unsubscribe::is_subscribed(&ContractInstanceId::new(cur_inst));
    if has_cached && has_params && recent && already_subscribed {
        if subscribe {
            note_ib_board_subscribed(cur_inst);
        }
        return Ok(Vec::new());
    }
    let acquired = IN_FLIGHT_IB_BOARD_FETCH
        .lock()
        .ok()
        .is_some_and(|mut s| s.insert(cur_inst));
    if !acquired {
        return Ok(Vec::new());
    }
    let _guard = InFlightBoardGuard(cur_inst);
    let res = fetch_ib_board_with_migration_inner(cur_inst, subscribe).await;
    if res.is_ok() {
        if let Ok(mut m) = LAST_IB_BOARD_FETCH_MS.lock() {
            m.insert(cur_inst, now_ms());
        }
        if subscribe {
            note_ib_board_subscribed(cur_inst);
        }
    }
    res
}

async fn fetch_ib_board_with_migration_inner(
    cur_inst: [u8; 32],
    subscribe: bool,
) -> Result<Vec<u8>, String> {
    let need_params = resolve_board_record_readonly(cur_inst).is_none();
    if let Ok(raw) =
        get_ib_contract_with_timeout_opts(cur_inst, subscribe, 10, need_params).await
    {
        if !raw.is_empty() {
            return Ok(raw);
        }
    }
    if LEGACY_IMAGEBOARD_CONTRACTS.is_empty() {
        return Err("Imageboard not found on Freenet.".to_string());
    }
    let already = LEGACY_BOARD_PROBED
        .lock()
        .ok()
        .is_some_and(|s| s.contains(&cur_inst));
    if already {
        return Err("Imageboard not found on Freenet.".to_string());
    }
    let cur_b58 = bs58::encode(cur_inst).into_string();
    let Some(rec) = IB_PREFS.peek().known_boards.get(&cur_b58).cloned() else {
        return Err("Imageboard parameters not found for migration.".to_string());
    };
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ib_mig_guard = subscribe.then(IbActiveMigrationGuard::enter);
    let legacy_candidates: Vec<[u8; 32]> = LEGACY_IMAGEBOARD_CONTRACTS
        .iter()
        .rev()
        .take(5)
        .map(|gen| ib_instance_bytes_for_code_hash(gen.code_hash, &board_params))
        .filter(|&legacy_inst| legacy_inst != cur_inst)
        .collect();
    let probe_results = futures::future::join_all(legacy_candidates.into_iter().map(
        |legacy_inst| async move {
            (
                legacy_inst,
                get_ib_contract_with_timeout(legacy_inst, false, 8).await,
            )
        },
    ))
    .await;
    for (legacy_inst, res) in probe_results {
        if let Ok(raw) = res {
            if let Ok(ImageboardStateV1::Board(board)) =
                fora_core::cbor_de::decode_slice::<ImageboardStateV1>(&raw)
            {
                if board
                    .validate(rec.owner_founding, rec.salt, rec.fork_of)
                    .is_ok()
                {
                    if let Ok(mut map) = LEGACY_BOARD_INSTANCE_MAP.lock() {
                        map.insert(legacy_inst, cur_inst);
                    }
                    IB_BOARDS.with_mut(|m| {
                        if let Some(cur) = m.get_mut(&cur_inst) {
                            merge_live_board_state(cur, board.clone(), Some(&rec));
                        } else {
                            m.insert(cur_inst, board.clone());
                        }
                    });
                    let _ = put_ib_contract(
                        &board_params,
                        &ImageboardStateV1::Board(board),
                        subscribe,
                    )
                    .await;
                    if let Ok(mut s) = LEGACY_BOARD_PROBED.lock() {
                        s.insert(cur_inst);
                    }
                    return Ok(raw);
                }
            }
        }
    }
    if let Ok(mut s) = LEGACY_BOARD_PROBED.lock() {
        s.insert(cur_inst);
    }
    Err("Imageboard not found on Freenet.".to_string())
}

/// Fetch a standalone Thread contract on the active WASM; on miss, lazily probe
/// legacy Imageboard WASM generations (`v1..v4`), attach `legacy_board_instance`
/// to any legacy moderation signature, validate fail-closed, and carry forward!
pub async fn fetch_ib_thread_with_migration(
    board_instance: [u8; 32],
    thread_id: [u8; 32],
    subscribe: bool,
) -> Result<Vec<u8>, String> {
    let cur_board = resolve_current_board_instance(board_instance);
    let rec = resolve_board_record_or_fetch(cur_board).await?;
    let cur_t_params = ImageboardParamsV1::Thread {
        protocol_version: PROTOCOL_VERSION,
        board_instance: cur_board,
        owner_founding: rec.owner_founding,
        thread_id,
    };
    let cur_t_inst = ib_instance_bytes(&cur_t_params);
    if let Ok(raw) = get_ib_contract_with_timeout(cur_t_inst, subscribe, 10).await {
        if !raw.is_empty() {
            if subscribe {
                note_ib_thread_subscribed(cur_board, thread_id, cur_t_inst);
            }
            return Ok(raw);
        }
    }
    if LEGACY_IMAGEBOARD_CONTRACTS.is_empty() {
        return Err("Thread not found on Freenet.".to_string());
    }
    let already = LEGACY_THREAD_PROBED
        .lock()
        .ok()
        .is_some_and(|s| s.contains(&cur_t_inst));
    if already {
        return Err("Thread not found on Freenet.".to_string());
    }
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ib_mig_guard = subscribe.then(IbActiveMigrationGuard::enter);
    let legacy_candidates: Vec<([u8; 32], [u8; 32])> = LEGACY_IMAGEBOARD_CONTRACTS
        .iter()
        .rev()
        .take(5)
        .filter_map(|gen| {
            let legacy_board_inst = ib_instance_bytes_for_code_hash(gen.code_hash, &board_params);
            if legacy_board_inst == cur_board {
                return None;
            }
            let legacy_t_params = ImageboardParamsV1::Thread {
                protocol_version: PROTOCOL_VERSION,
                board_instance: legacy_board_inst,
                owner_founding: rec.owner_founding,
                thread_id,
            };
            let legacy_t_inst = ib_instance_bytes_for_code_hash(gen.code_hash, &legacy_t_params);
            Some((legacy_board_inst, legacy_t_inst))
        })
        .collect();
    let probe_results = futures::future::join_all(legacy_candidates.into_iter().map(
        |(legacy_board_inst, legacy_t_inst)| async move {
            (
                legacy_board_inst,
                get_ib_contract_with_timeout(legacy_t_inst, false, 8).await,
            )
        },
    ))
    .await;
    for (legacy_board_inst, res) in probe_results {
        if let Ok(raw) = res {
            if let Ok(ImageboardStateV1::Thread(mut ts)) =
                fora_core::cbor_de::decode_slice::<ImageboardStateV1>(&raw)
            {
                if let Some(m) = ts.moderation.as_mut() {
                    if m.legacy_board_instance.is_none() {
                        m.legacy_board_instance = Some(legacy_board_inst);
                    }
                }
                if ts.validate(cur_board, rec.owner_founding, thread_id).is_ok() {
                    IB_THREADS.with_mut(|m| {
                        if let Some(cur) = m.get_mut(&cur_t_inst) {
                            merge_live_thread_state(cur, ts.clone());
                        } else {
                            m.insert(cur_t_inst, ts.clone());
                        }
                    });
                    let _ = put_ib_contract(
                        &cur_t_params,
                        &ImageboardStateV1::Thread(ts),
                        subscribe,
                    )
                    .await;
                    if let Ok(mut s) = LEGACY_THREAD_PROBED.lock() {
                        s.insert(cur_t_inst);
                    }
                    return Ok(raw);
                }
            }
        }
    }
    if let Ok(mut s) = LEGACY_THREAD_PROBED.lock() {
        s.insert(cur_t_inst);
    }
    Err("Thread not found on Freenet.".to_string())
}

/// Create a brand-new Imageboard (or full Fork if `fork_of` is `Some`),
/// publish its contract, optionally inherit all parent threads + thread contracts,
/// and optionally register it in the Beta Directory.
#[allow(clippy::too_many_arguments)]
pub async fn create_imageboard(
    config: BoardConfigV1,
    fork_of: Option<[u8; 32]>,
    initial_threads: BTreeMap<[u8; 32], IbThreadSummaryV1>,
    publish_to_directory: bool,
) -> Result<String, String> {
    create_imageboard_with_replies(
        config,
        fork_of,
        initial_threads,
        BTreeMap::new(),
        publish_to_directory,
    )
    .await
}

/// Like [`create_imageboard`], additionally seeding forked standalone Thread
/// contracts with locally preserved replies (e.g. from the local Time Machine
/// snapshot when rescuing a board wiped by a rogue owner).
#[allow(clippy::too_many_arguments)]
pub async fn create_imageboard_with_replies(
    mut config: BoardConfigV1,
    fork_of: Option<[u8; 32]>,
    initial_threads: BTreeMap<[u8; 32], IbThreadSummaryV1>,
    extra_replies: BTreeMap<[u8; 32], Vec<IbPostV1>>,
    publish_to_directory: bool,
) -> Result<String, String> {
    let owner_seed = random_32();
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner keygen failed: {e:?}"))?;
    let owner_vk = owner_sk.verifying_keys();
    let owner_founding = identity_key_set_id(&owner_vk);
    let salt = random_16();

    // When forking, bind `fork_origin_scope` to the parent board's exact scope so
    // inherited threads & replies remain cryptographically verifiable!
    let mut parent_rec_opt: Option<LocalIbBoardRecord> = None;
    let mut fork_origin_scope: Option<[u8; 32]> = None;
    if let Some(parent_inst) = fork_of {
        if let Some(prec) = resolve_board_record_readonly(parent_inst) {
            let pscope = board_scope_id(&prec.owner_founding, &prec.salt, prec.fork_of);
            fork_origin_scope = Some(pscope);
            parent_rec_opt = Some(prec);
        }
    }
    config.owner_stepped_down = false;
    config.fork_origin_scope = fork_origin_scope;
    config.safety_mods.clear(); // New fork starts with the new Owner's own moderation team

    let params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding,
        salt,
        fork_of,
    };
    let mut board = IbBoardStateV1::sign_new(
        owner_founding,
        salt,
        fork_of,
        config,
        now_ms(),
        owner_vk.clone(),
        &owner_sk,
    )?;

    // 5A: Copy all verifiable pre-fork threads into the new fork!
    if fork_origin_scope.is_some() && !initial_threads.is_empty() {
        for (tid, summary) in &initial_threads {
            board.threads.insert(*tid, summary.clone());
        }
        board.enforce_caps();
        // Verify locally before publishing so we never submit an invalid fork state.
        board.validate(owner_founding, salt, fork_of)?;
    }

    let board_instance =
        put_ib_contract(&params, &ImageboardStateV1::Board(board.clone()), true).await?;
    let board_b58 = bs58::encode(board_instance).into_string();

    // 5A: Publish standalone Thread contracts for every inherited thread on the fork
    // (including full replies fetched from parent when available!) so users can
    // open and reply directly to inherited threads on the fork!
    if let (Some(parent_inst), Some(prec), Some(pscope)) =
        (fork_of, parent_rec_opt, fork_origin_scope)
    {
        let fork_scope = board_scope_id(&owner_founding, &salt, fork_of);
        for (tid, summary) in &board.threads {
            let parent_t_params = ImageboardParamsV1::Thread {
                protocol_version: PROTOCOL_VERSION,
                board_instance: parent_inst,
                owner_founding: prec.owner_founding,
                thread_id: *tid,
            };
            let parent_t_inst = ib_instance_bytes(&parent_t_params);
            let mut replies_map: BTreeMap<[u8; 32], IbPostV1> = BTreeMap::new();
            // Seed from preview replies + any Time Machine rescued full replies first,
            // then merge live parent thread replies if cached/reachable.
            for r in &summary.last_replies {
                replies_map.insert(r.post_id, r.clone());
            }
            if let Some(rescued) = extra_replies.get(tid) {
                for r in rescued {
                    replies_map.insert(r.post_id, r.clone());
                }
            }
            if !IB_THREADS.peek().contains_key(&parent_t_inst) {
                let _ = get_ib_contract(parent_t_inst, false).await;
            }
            if let Some(parent_ts) = IB_THREADS.peek().get(&parent_t_inst).cloned() {
                for (pid, rep) in parent_ts.replies {
                    replies_map.insert(pid, rep);
                }
            }
            let fork_t_params = ImageboardParamsV1::Thread {
                protocol_version: PROTOCOL_VERSION,
                board_instance,
                owner_founding,
                thread_id: *tid,
            };
            let fork_ts = IbThreadStateV1 {
                board_scope: fork_scope,
                fork_origin_scope: Some(pscope),
                pow_bits_reply: board.config.pow_bits_reply,
                pow_bits_media: board.config.pow_bits_media,
                op: Some(summary.op.clone()),
                replies: replies_map,
                moderation: None,
                pow_policy: None,
                edits: BTreeMap::new(),
                author_deletes: BTreeMap::new(),
            };
            if let Ok(fork_t_inst) = put_ib_contract(
                &fork_t_params,
                &ImageboardStateV1::Thread(fork_ts.clone()),
                true,
            )
            .await
            {
                IB_THREADS.with_mut(|m| {
                    m.insert(fork_t_inst, fork_ts);
                });
            }
        }
    }

    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board.clone());
    });
    IB_PREFS.with_mut(|p| {
        let slug_opt = (!board.config.slug.trim().is_empty())
            .then(|| board.config.slug.trim().to_string());
        if let Some(ref s) = slug_opt {
            p.board_slugs.insert(board_b58.clone(), s.clone());
        }
        p.known_boards.insert(
            board_b58.clone(),
            LocalIbBoardRecord {
                board_instance,
                owner_founding,
                salt,
                fork_of,
                owner_seed: Some(owner_seed),
                safety_mod_seed: None,
                slug: slug_opt,
            },
        );
        p.board_last_seen_activity.insert(board_b58.clone(), now_ms());
        // Only auto-favorite boards published to the public directory.
        // Unlisted boards appear in the dedicated "My unlisted boards" bar on `/#/ib`
        // so Favorites stays clean unless explicitly starred.
        if publish_to_directory {
            set_lww_flag(&mut p.favorites, &mut p.favorites_lww, &board_b58, true, now_ms());
        }
        save_ib_prefs_and_sync_vault(p);
    });

    // Publish to Beta Directory when requested
    if publish_to_directory {
        let dir_params = beta_directory_params();
        let entry = IbDirectoryEntryV1::sign_and_mine(
            board_instance,
            owner_founding,
            salt,
            fork_of,
            &board,
            now_ms(),
            owner_vk,
            &owner_sk,
        )?;
        let mut dir = IB_DIRECTORY.peek().clone();
        dir.delisted.remove(&board_instance);
        dir.entries.insert(board_instance, entry);
        *IB_DIRECTORY.write() = dir.clone();
        let _ = put_ib_contract(&dir_params, &ImageboardStateV1::BetaDirectory(dir), true).await;
    }

    Ok(board_b58)
}

/// 6: Automatically refresh the Beta Directory listing counters when the Owner
/// has newer live thread/reply counts than what is currently in `IB_DIRECTORY`.
pub async fn sync_directory_entry_if_owner(board_instance: [u8; 32]) {
    let board_b58 = bs58::encode(board_instance).into_string();
    let Some(rec) = IB_PREFS.peek().known_boards.get(&board_b58).cloned() else {
        return;
    };
    let Some(owner_seed) = rec.owner_seed else {
        return;
    };
    let Some(board) = IB_BOARDS.peek().get(&board_instance).cloned() else {
        return;
    };
    // Refresh if this board is listed in the Beta Directory under either its current v2 ID
    // or a legacy v1 ID (so Owner upgrades the directory entry to the live v2 board_instance).
    let existing = {
        let dir = IB_DIRECTORY.peek();
        dir.entries.get(&board_instance).cloned().or_else(|| {
            dir.entries
                .values()
                .find(|e| {
                    e.owner_founding == rec.owner_founding
                        && e.salt == rec.salt
                        && e.fork_of == rec.fork_of
                })
                .cloned()
        })
    };
    let Some(cur_entry) = existing else {
        return;
    };
    let live_threads = board.threads.len() as u32;
    let live_replies: u32 = board.threads.values().map(|t| t.reply_count).sum();
    let live_new = board.new_posts_count(rec.owner_founding, rec.salt, rec.fork_of);
    let live_has_rules = !board.config.rules.trim().is_empty();
    if cur_entry.board_instance == board_instance
        && cur_entry.thread_count == live_threads
        && cur_entry.reply_count == live_replies
        && cur_entry.new_posts_since_creation == live_new
        && cur_entry.owner_stepped_down == board.config.owner_stepped_down
        && cur_entry.title == board.config.title
        && cur_entry.description == board.config.description
        && cur_entry.pow_bits_reply == board.config.pow_bits_reply
        && cur_entry.pow_bits_thread == board.config.pow_bits_thread
        && cur_entry.content_rating == board.config.content_rating
        && cur_entry.has_rules == live_has_rules
    {
        return;
    }
    let Ok(owner_sk) = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT) else {
        return;
    };
    if let Ok(entry) = IbDirectoryEntryV1::sign_and_mine(
        board_instance,
        rec.owner_founding,
        rec.salt,
        rec.fork_of,
        &board,
        now_ms(),
        owner_sk.verifying_keys(),
        &owner_sk,
    ) {
        let mut dir = IB_DIRECTORY.peek().clone();
        dir.entries.insert(board_instance, entry);
        *IB_DIRECTORY.write() = dir.clone();
        let _ = update_ib_contract(
            &beta_directory_params(),
            &ImageboardStateV1::BetaDirectory(dir),
        )
        .await;
    }
}

/// Owner action: publish an unlisted board to the public Beta Directory.
pub async fn publish_ib_board_to_directory(board_instance: [u8; 32]) -> Result<(), String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let owner_seed = rec
        .owner_seed
        .ok_or_else(|| "Only the board Owner can publish this board to the directory.".to_string())?;
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner key error: {e:?}"))?;
    let owner_vk = owner_sk.verifying_keys();
    let board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded.".to_string())?;

    let new_posts = board.new_posts_count(rec.owner_founding, rec.salt, rec.fork_of);
    let was_delisted = {
        let dir = IB_DIRECTORY.peek();
        dir.delisted.contains_key(&board_instance)
    };
    if was_delisted && new_posts == 0 {
        return Err(
            "This board was previously unlisted with 0 posts. Post at least one thread before re-listing it in the public directory."
                .to_string(),
        );
    }

    let entry = IbDirectoryEntryV1::sign_and_mine(
        board_instance,
        rec.owner_founding,
        rec.salt,
        rec.fork_of,
        &board,
        now_ms(),
        owner_vk,
        &owner_sk,
    )?;
    let mut dir = IB_DIRECTORY.peek().clone();
    dir.delisted.remove(&board_instance);
    dir.entries.insert(board_instance, entry);
    *IB_DIRECTORY.write() = dir.clone();
    update_ib_contract(
        &beta_directory_params(),
        &ImageboardStateV1::BetaDirectory(dir),
    )
    .await?;
    Ok(())
}

/// Owner action: remove an empty (0 community posts) board from the public Beta Directory
/// so it becomes unlisted again while keeping `owner_seed` intact.
pub async fn delist_ib_board_keep_owner(board_instance: [u8; 32]) -> Result<(), String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let owner_seed = rec
        .owner_seed
        .ok_or_else(|| "Only the board Owner can unlist this board.".to_string())?;
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner key error: {e:?}"))?;
    let owner_vk = owner_sk.verifying_keys();
    let board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded.".to_string())?;

    let new_posts = board.new_posts_count(rec.owner_founding, rec.salt, rec.fork_of);
    let dir_entry_posts = IB_DIRECTORY
        .peek()
        .entries
        .get(&board_instance)
        .map(|e| e.new_posts_since_creation)
        .unwrap_or(0);
    if new_posts > 0 || dir_entry_posts > 0 {
        return Err(
            "Boards with community posts cannot be removed from the public directory (anti-destruction protection)."
                .to_string(),
        );
    }

    let ts = now_ms();
    let tomb = IbDirectoryDelistTombstoneV1::sign(
        board_instance,
        rec.owner_founding,
        ts,
        owner_vk.clone(),
        &owner_sk,
    )?;
    let mut dir = IB_DIRECTORY.peek().clone();
    let matching_legacy: Vec<[u8; 32]> = dir
        .entries
        .iter()
        .filter(|(k, e)| {
            **k != board_instance
                && e.owner_founding == rec.owner_founding
                && e.salt == rec.salt
                && e.fork_of == rec.fork_of
        })
        .map(|(k, _)| *k)
        .collect();
    dir.entries.remove(&board_instance);
    dir.delisted.insert(board_instance, tomb);
    for leg_inst in matching_legacy {
        if let Ok(leg_tomb) = IbDirectoryDelistTombstoneV1::sign(
            leg_inst,
            rec.owner_founding,
            ts,
            owner_vk.clone(),
            &owner_sk,
        ) {
            dir.entries.remove(&leg_inst);
            dir.delisted.insert(leg_inst, leg_tomb);
        }
    }
    *IB_DIRECTORY.write() = dir.clone();
    update_ib_contract(
        &beta_directory_params(),
        &ImageboardStateV1::BetaDirectory(dir),
    )
    .await?;
    Ok(())
}

/// Irreversible Owner step-down & key destruction:
/// - If `new_posts_count == 0` (empty board): delists from `BetaDirectory` if listed (`Ok(false)`).
/// - If `new_posts_count > 0` (active community): marks `owner_stepped_down = true` on `Board`
///   (and on `BetaDirectory` ONLY if already publicly listed, preserving anti-destruction 4B) (`Ok(true)`).
/// - In ALL cases: cryptographically destroys `owner_seed` locally and across Vault via an opaque
///   salted burn hash, and removes the board completely from the user's page (Favorites, Unlisted,
///   Hidden, and Abandoned).
pub async fn step_down_and_burn_imageboard(board_instance: [u8; 32]) -> Result<bool, String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let owner_seed = rec
        .owner_seed
        .ok_or_else(|| "Only the board Owner can perform this action.".to_string())?;
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner key error: {e:?}"))?;
    let owner_vk = owner_sk.verifying_keys();
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded.".to_string())?;

    let new_posts = board.new_posts_count(rec.owner_founding, rec.salt, rec.fork_of);
    let (is_listed, dir_entry_posts) = {
        let dir = IB_DIRECTORY.peek();
        let entry = dir.entries.get(&board_instance).or_else(|| {
            dir.entries.values().find(|e| {
                e.owner_founding == rec.owner_founding
                    && e.salt == rec.salt
                    && e.fork_of == rec.fork_of
            })
        });
        (
            entry.is_some(),
            entry.map(|e| e.new_posts_since_creation).unwrap_or(0),
        )
    };

    let marked_abandoned = if new_posts == 0 && dir_entry_posts == 0 {
        if is_listed {
            let ts = now_ms();
            let tomb = IbDirectoryDelistTombstoneV1::sign(
                board_instance,
                rec.owner_founding,
                ts,
                owner_vk.clone(),
                &owner_sk,
            )?;
            let mut dir = IB_DIRECTORY.peek().clone();
            let matching_legacy: Vec<[u8; 32]> = dir
                .entries
                .iter()
                .filter(|(k, e)| {
                    **k != board_instance
                        && e.owner_founding == rec.owner_founding
                        && e.salt == rec.salt
                        && e.fork_of == rec.fork_of
                })
                .map(|(k, _)| *k)
                .collect();
            dir.entries.remove(&board_instance);
            dir.delisted.insert(board_instance, tomb);
            for leg_inst in matching_legacy {
                if let Ok(leg_tomb) = IbDirectoryDelistTombstoneV1::sign(
                    leg_inst,
                    rec.owner_founding,
                    ts,
                    owner_vk.clone(),
                    &owner_sk,
                ) {
                    dir.entries.remove(&leg_inst);
                    dir.delisted.insert(leg_inst, leg_tomb);
                }
            }
            *IB_DIRECTORY.write() = dir.clone();
            update_ib_contract(
                &beta_directory_params(),
                &ImageboardStateV1::BetaDirectory(dir),
            )
            .await?;
        }
        false
    } else {
        let ts = now_ms();
        let mut new_cfg = board.config.clone();
        new_cfg.owner_stepped_down = true;
        board.sign_config_update(
            rec.owner_founding,
            rec.salt,
            rec.fork_of,
            new_cfg,
            owner_vk.clone(),
            &owner_sk,
        )?;
        let board_params = ImageboardParamsV1::Board {
            protocol_version: PROTOCOL_VERSION,
            owner_founding: rec.owner_founding,
            salt: rec.salt,
            fork_of: rec.fork_of,
        };
        let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;

        // Only update BetaDirectory if this board was ALREADY publicly listed;
        // never leak an unlisted board into the public directory on step-down!
        if is_listed {
            if let Ok(entry) = IbDirectoryEntryV1::sign_and_mine(
                board_instance,
                rec.owner_founding,
                rec.salt,
                rec.fork_of,
                &board,
                ts,
                owner_vk,
                &owner_sk,
            ) {
                let mut dir = IB_DIRECTORY.peek().clone();
                dir.entries.insert(board_instance, entry);
                *IB_DIRECTORY.write() = dir.clone();
                let _ = update_ib_contract(
                    &beta_directory_params(),
                    &ImageboardStateV1::BetaDirectory(dir),
                )
                .await;
            }
        }
        true
    };

    // Irreversibly destroy owner_seed and scrub all traces locally + across Vault.
    forget_ib_board_permanently(board_instance);
    Ok(marked_abandoned)
}

/// Input for attaching media to an Imageboard thread or reply: either fresh bytes
/// to upload to Freenet Media v2, or an existing `MediaRefV2` already stored on
/// Freenet under the same `owner_founding` (0-byte instant reuse).
#[derive(Clone, Debug)]
pub enum IbMediaUploadInput {
    Fresh {
        filename: String,
        mime: String,
        width: u32,
        height: u32,
        nsfw: bool,
        thumb_webp: Option<Vec<u8>>,
        bytes: Vec<u8>,
    },
    Reuse(MediaRefV2),
}

/// Publish a new anonymous thread (with optional Media v2 attachment + WebP thumbnail) on `board_instance`.
#[allow(clippy::too_many_arguments)]
pub async fn publish_ib_thread(
    board_instance: [u8; 32],
    subject: String,
    body: String,
    tripcode: Option<String>,
    media_input: Option<IbMediaUploadInput>,
) -> Result<String, String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded yet.".to_string())?;

    if board.config.require_media_for_thread && media_input.is_none() {
        return Err("This board requires an image or video to start a new thread.".to_string());
    }
    if media_input.is_some() && board.is_media_frozen() {
        return Err(
            "Media uploads are frozen on this board until Owner or a Safety Mod renews presidio."
                .to_string(),
        );
    }

    // Deterministic per-thread ephemeral signing key derived from this device's local
    // salt + thread_id (same colored ID for OP & all replies in this thread, completely
    // unlinkable across different threads!).
    let thread_id = random_32();
    let eph_seed = new_post_ephemeral_seed(&thread_id);
    let eph_sk = SigningKeySet::from_seed(&eph_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Ephemeral keygen failed: {e:?}"))?;

    let media_ref: Option<MediaRefV2> = match media_input {
        Some(IbMediaUploadInput::Fresh {
            filename,
            mime,
            width,
            height,
            nsfw,
            thumb_webp,
            bytes,
        }) => {
            let mref = upload_media_v2(
                rec.owner_founding,
                rec.owner_founding,
                &eph_sk,
                filename,
                mime,
                width,
                height,
                nsfw,
                thumb_webp,
                bytes,
                |_, _| {},
            )
            .await?;
            record_local_media_upload(mref.instance, rec.owner_founding, rec.owner_founding, eph_seed);
            Some(mref)
        }
        Some(IbMediaUploadInput::Reuse(mref)) => Some(mref),
        None => None,
    };

    let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    let pow_bits = board.required_pow_for_post(true, media_ref.is_some());
    let created = now_ms();
    let btc_anchor = crate::components::app::freenet_bitcoin::fresh_anchor_block();
    let btc_block_hash = btc_anchor.as_ref().map(|b| b.hash);
    let btc_block_height = btc_anchor.as_ref().map(|b| u64::from(b.height));
    let op = IbPostV1::sign_and_mine_with_anchor(
        scope,
        thread_id,
        true,
        tripcode,
        subject,
        body,
        media_ref.clone(),
        board.presidio.epoch,
        false,
        created,
        pow_bits,
        board.config.pow_epoch_nonce,
        btc_block_hash,
        btc_block_height,
        &eph_sk,
    )?;

    // 1. Put standalone Thread contract
    let thread_params = ImageboardParamsV1::Thread {
        protocol_version: PROTOCOL_VERSION,
        board_instance,
        owner_founding: rec.owner_founding,
        thread_id,
    };
    let thread_state = IbThreadStateV1 {
        board_scope: scope,
        fork_origin_scope: board.config.fork_origin_scope,
        pow_bits_reply: board.config.pow_bits_reply,
        pow_bits_media: board.config.pow_bits_media,
        op: Some(op.clone()),
        replies: BTreeMap::new(),
        moderation: None,
        pow_policy: None,
        edits: BTreeMap::new(),
        author_deletes: BTreeMap::new(),
    };
    let thread_inst = put_ib_contract(
        &thread_params,
        &ImageboardStateV1::Thread(thread_state.clone()),
        true,
    )
    .await?;

    // 2. Update Board Index contract BEFORE publishing into local UI signals so the
    // new thread never appears below the still-open composer while posting is in progress.
    let op_post_id = op.post_id;
    let op_media_epoch = op.media_epoch;
    let summary = IbThreadSummaryV1 {
        thread_id,
        op,
        last_replies: Vec::new(),
        reply_count: 0,
        media_count: if media_ref.is_some() { 1 } else { 0 },
        last_bump_ms: created,
        locked: false,
    };
    board.threads.insert(thread_id, summary);
    if media_ref.is_some() {
        board.record_epoch_media(op_post_id, op_media_epoch);
    }
    board.enforce_caps();
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;
    IB_THREADS.with_mut(|m| {
        m.insert(thread_inst, thread_state);
    });
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board);
    });
    // Refresh owner directory thread/reply counters asynchronously without holding the composer open.
    crate::util::safe_spawn_local(async move {
        sync_directory_entry_if_owner(board_instance).await;
    });

    Ok(bs58::encode(thread_id).into_string())
}

/// Pure deterministic PRF deriving a 32-byte per-thread anonymous signing seed
/// from `(device_thread_id_salt, thread_id)`.
/// Same device + same thread => identical seed and colored `ID:xxxxxx`.
/// Same device + different thread => cryptographically unlinkable seed and color.
pub fn derive_thread_ephemeral_seed(device_salt: &[u8; 32], thread_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fora-ib-thread-seed-v1");
    hasher.update(device_salt);
    hasher.update(thread_id);
    *hasher.finalize().as_bytes()
}

/// Ensure this device has a persistent local `device_thread_id_salt` stored in
/// `IB_PREFS` (in-memory + local Freenet chat delegate, never synced to Vault).
fn ensure_device_thread_id_salt() -> [u8; 32] {
    if let Some(existing) = IB_PREFS.peek().device_thread_id_salt {
        return existing;
    }
    let fresh = random_32();
    IB_PREFS.with_mut(|p| {
        if p.device_thread_id_salt.is_none() {
            p.device_thread_id_salt = Some(fresh);
            save_ib_prefs(p);
        }
    });
    IB_PREFS.peek().device_thread_id_salt.unwrap_or(fresh)
}

/// Strictly in-memory salt used when `author_identity_mode == SessionOnly`.
/// Never serialized to `IB_PREFS`, delegate, or Vault; cleared on reload/close or Reset.
static SESSION_THREAD_ID_SALT: LazyLock<Mutex<Option<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(None));

fn ensure_session_thread_id_salt() -> [u8; 32] {
    if let Ok(mut guard) = SESSION_THREAD_ID_SALT.lock() {
        if let Some(existing) = *guard {
            return existing;
        }
        let fresh = random_32();
        *guard = Some(fresh);
        return fresh;
    }
    random_32()
}

/// Active salt for ownership checks (`(You)`, quick-edit, self-delete) according to
/// the user's selected `IbAuthorIdentityMode`.
fn active_thread_id_salt() -> Option<[u8; 32]> {
    let prefs = IB_PREFS.peek();
    match prefs.author_identity_mode {
        IbAuthorIdentityMode::Persistent => prefs.device_thread_id_salt,
        IbAuthorIdentityMode::SessionOnly => SESSION_THREAD_ID_SALT.lock().ok().and_then(|g| *g),
        IbAuthorIdentityMode::BurnerPerPost => None,
    }
}

/// Derive or mint the signing seed for a brand-new thread or reply according to the
/// active `IbAuthorIdentityMode`.
fn new_post_ephemeral_seed(thread_id: &[u8; 32]) -> [u8; 32] {
    let mode = IB_PREFS.peek().author_identity_mode;
    match mode {
        IbAuthorIdentityMode::Persistent => {
            let salt = ensure_device_thread_id_salt();
            derive_thread_ephemeral_seed(&salt, thread_id)
        }
        IbAuthorIdentityMode::SessionOnly => {
            let salt = ensure_session_thread_id_salt();
            derive_thread_ephemeral_seed(&salt, thread_id)
        }
        IbAuthorIdentityMode::BurnerPerPost => random_32(),
    }
}

/// Derive the signing seed for modifying/deleting an already-published post, without
/// creating a fresh salt or burner key.
fn existing_post_ephemeral_seed(thread_id: &[u8; 32]) -> Option<[u8; 32]> {
    let salt = active_thread_id_salt()?;
    Some(derive_thread_ephemeral_seed(&salt, thread_id))
}

static LOCAL_THREAD_AUTHOR_IDS: LazyLock<Mutex<HashMap<([u8; 32], [u8; 32]), [u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Return this device's deterministic ephemeral `author_ephemeral_id` for `thread_id`
/// if an active salt exists for the current `IbAuthorIdentityMode`. Cached in RAM so
/// render-time ownership checks never repeat PQ keygen.
pub fn local_ephemeral_author_id_for_thread(thread_id: &[u8; 32]) -> Option<[u8; 32]> {
    let salt = active_thread_id_salt()?;
    let cache_key = (salt, *thread_id);
    if let Ok(guard) = LOCAL_THREAD_AUTHOR_IDS.lock() {
        if let Some(id) = guard.get(&cache_key) {
            return Some(*id);
        }
    }
    let seed = derive_thread_ephemeral_seed(&salt, thread_id);
    let sk = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT).ok()?;
    let id = identity_key_set_id(&sk.verifying_keys());
    if let Ok(mut guard) = LOCAL_THREAD_AUTHOR_IDS.lock() {
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(cache_key, id);
    }
    Some(id)
}

/// True when this device authored `post` in `thread_id`, no subsequent reply exists,
/// and the 5-minute quick-edit window is still open.
pub fn can_author_quick_edit_ib_post(
    thread_id: &[u8; 32],
    post: &IbPostV1,
    has_later_reply: bool,
    now_ms_val: u64,
) -> bool {
    if has_later_reply {
        return false;
    }
    if now_ms_val > post.created_at_ms.saturating_add(AUTHOR_EDIT_WINDOW_MS) {
        return false;
    }
    local_ephemeral_author_id_for_thread(thread_id) == Some(post.author_ephemeral_id)
}

/// Submit an anonymous 5-minute author quick edit (only valid before any subsequent reply).
pub async fn edit_ib_post_as_author(
    board_instance: [u8; 32],
    thread_id: [u8; 32],
    post_id: [u8; 32],
    new_subject: Option<String>,
    new_body: String,
) -> Result<(), String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded yet.".to_string())?;
    let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    let thread_params = ImageboardParamsV1::Thread {
        protocol_version: PROTOCOL_VERSION,
        board_instance,
        owner_founding: rec.owner_founding,
        thread_id,
    };
    let thread_inst = ib_instance_bytes(&thread_params);
    let mut thread_state = IB_THREADS.peek().get(&thread_inst).cloned();
    if thread_state.is_none() {
        if let Ok(raw) = get_ib_contract(thread_inst, false).await {
            if let Ok(ImageboardStateV1::Thread(ts)) =
                fora_core::cbor_de::decode_slice::<ImageboardStateV1>(&raw)
            {
                thread_state = Some(ts);
            }
        }
    }
    let target_post = thread_state
        .as_ref()
        .and_then(|ts| {
            if ts.op.as_ref().is_some_and(|op| op.post_id == post_id) {
                ts.op.clone()
            } else {
                ts.replies.get(&post_id).cloned()
            }
        })
        .or_else(|| {
            board.threads.get(&thread_id).and_then(|s| {
                if s.op.post_id == post_id {
                    Some(s.op.clone())
                } else {
                    s.last_replies.iter().find(|r| r.post_id == post_id).cloned()
                }
            })
        })
        .ok_or_else(|| "Post not found.".to_string())?;

    let has_later_reply = if target_post.is_op {
        thread_state
            .as_ref()
            .is_some_and(|ts| !ts.replies.is_empty())
            || board
                .threads
                .get(&thread_id)
                .is_some_and(|s| s.reply_count > 0 || !s.last_replies.is_empty())
    } else {
        let later_in_thread = thread_state.as_ref().is_some_and(|ts| {
            ts.replies.values().any(|o| {
                (o.created_at_ms, o.post_id) > (target_post.created_at_ms, target_post.post_id)
            })
        });
        let later_in_board = board.threads.get(&thread_id).is_some_and(|s| {
            s.last_replies.iter().any(|o| {
                (o.created_at_ms, o.post_id) > (target_post.created_at_ms, target_post.post_id)
            })
        });
        later_in_thread || later_in_board
    };
    if has_later_reply {
        return Err("Cannot edit: someone has already replied after this post.".to_string());
    }

    let edited_at = now_ms();
    if edited_at > target_post.created_at_ms.saturating_add(AUTHOR_EDIT_WINDOW_MS) {
        return Err("The 5-minute edit window has expired.".to_string());
    }

    let eph_seed = existing_post_ephemeral_seed(&thread_id)
        .ok_or_else(|| "Only the original author can edit this post.".to_string())?;
    let eph_sk = SigningKeySet::from_seed(&eph_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Ephemeral keygen failed: {e:?}"))?;
    if identity_key_set_id(&eph_sk.verifying_keys()) != target_post.author_ephemeral_id {
        return Err("Only the original author can edit this post.".to_string());
    }

    let prev_ver = effective_ib_post_edit(Some(&board), thread_state.as_ref(), &post_id)
        .map(|e| e.version)
        .unwrap_or(0);
    let subject_opt = if target_post.is_op {
        new_subject
    } else {
        None
    };
    let edit = IbPostEditV1::sign_author_edit(
        scope,
        &target_post,
        prev_ver.saturating_add(1),
        subject_opt,
        new_body,
        edited_at,
        &eph_sk,
    )?;

    // 1. Update Thread contract
    let mut ts = thread_state.unwrap_or_else(|| IbThreadStateV1 {
        board_scope: scope,
        fork_origin_scope: board.config.fork_origin_scope,
        pow_bits_reply: board.config.pow_bits_reply,
        pow_bits_media: board.config.pow_bits_media,
        op: board.threads.get(&thread_id).map(|s| s.op.clone()),
        replies: board
            .threads
            .get(&thread_id)
            .map(|s| {
                s.last_replies
                    .iter()
                    .map(|r| (r.post_id, r.clone()))
                    .collect()
            })
            .unwrap_or_default(),
        moderation: None,
        pow_policy: None,
        edits: BTreeMap::new(),
        author_deletes: BTreeMap::new(),
    });
    ts.edits.insert(post_id, edit.clone());
    let _ = update_ib_contract(&thread_params, &ImageboardStateV1::Thread(ts.clone())).await;
    IB_THREADS.with_mut(|m| {
        match m.get_mut(&thread_inst) {
            Some(cur) => merge_live_thread_state(cur, ts),
            None => {
                m.insert(thread_inst, ts);
            }
        }
    });

    // 2. Update Board contract if post is OP or in preview replies
    let on_board = board.threads.get(&thread_id).is_some_and(|s| {
        s.op.post_id == post_id || s.last_replies.iter().any(|r| r.post_id == post_id)
    });
    if on_board {
        board.post_edits.insert(post_id, edit);
        board.enforce_caps_with_scope(scope, board.config.fork_origin_scope);
        let board_params = ImageboardParamsV1::Board {
            protocol_version: PROTOCOL_VERSION,
            owner_founding: rec.owner_founding,
            salt: rec.salt,
            fork_of: rec.fork_of,
        };
        let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;
        IB_BOARDS.with_mut(|m| {
            m.insert(board_instance, board);
        });
    }
    Ok(())
}

/// Submit an Owner-signed edit of a pinned thread OP (unlimited time, preserves replies).
pub async fn edit_ib_pinned_op_as_owner(
    board_instance: [u8; 32],
    thread_id: [u8; 32],
    new_subject: Option<String>,
    new_body: String,
) -> Result<(), String> {
    let rec = resolve_board_record_readonly(board_instance)
        .ok_or_else(|| "Board parameters not loaded yet.".to_string())?;
    let owner_seed = rec
        .owner_seed
        .ok_or_else(|| "Only the board owner can update a pinned thread OP.".to_string())?;
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner keygen failed: {e:?}"))?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded yet.".to_string())?;
    if !board.config.pinned_threads.contains(&thread_id) {
        return Err("Pin this thread first to update its OP as board owner.".to_string());
    }
    let summary = board
        .threads
        .get(&thread_id)
        .cloned()
        .ok_or_else(|| "Thread not found on board.".to_string())?;
    let op = summary.op.clone();
    let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    let thread_params = ImageboardParamsV1::Thread {
        protocol_version: PROTOCOL_VERSION,
        board_instance,
        owner_founding: rec.owner_founding,
        thread_id,
    };
    let thread_inst = ib_instance_bytes(&thread_params);
    let mut thread_state = IB_THREADS.peek().get(&thread_inst).cloned();
    if thread_state.is_none() {
        if let Ok(raw) = get_ib_contract(thread_inst, false).await {
            if let Ok(ImageboardStateV1::Thread(ts)) =
                fora_core::cbor_de::decode_slice::<ImageboardStateV1>(&raw)
            {
                thread_state = Some(ts);
            }
        }
    }

    let prev_ver = effective_ib_post_edit(Some(&board), thread_state.as_ref(), &op.post_id)
        .filter(|e| e.kind == IbPostEditKindV1::OwnerPinnedOpEdit)
        .map(|e| e.version)
        .unwrap_or(0);
    let edit = IbPostEditV1::sign_owner_pinned_op_edit(
        scope,
        &op,
        prev_ver.saturating_add(1),
        new_subject,
        new_body,
        now_ms(),
        &owner_sk,
    )?;

    // 1. Update Thread contract
    let mut ts = thread_state.unwrap_or_else(|| IbThreadStateV1 {
        board_scope: scope,
        fork_origin_scope: board.config.fork_origin_scope,
        pow_bits_reply: board.config.pow_bits_reply,
        pow_bits_media: board.config.pow_bits_media,
        op: Some(op.clone()),
        replies: summary
            .last_replies
            .iter()
            .map(|r| (r.post_id, r.clone()))
            .collect(),
        moderation: None,
        pow_policy: None,
        edits: BTreeMap::new(),
        author_deletes: BTreeMap::new(),
    });
    ts.edits.insert(op.post_id, edit.clone());
    let _ = update_ib_contract(&thread_params, &ImageboardStateV1::Thread(ts.clone())).await;
    IB_THREADS.with_mut(|m| {
        match m.get_mut(&thread_inst) {
            Some(cur) => merge_live_thread_state(cur, ts),
            None => {
                m.insert(thread_inst, ts);
            }
        }
    });

    // 2. Update Board contract
    board.post_edits.insert(op.post_id, edit);
    board.enforce_caps_with_scope(scope, board.config.fork_origin_scope);
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board);
    });
    Ok(())
}

/// True when this device holds the ephemeral author key for `post` in `thread_id`.
pub fn is_local_author_of_ib_post(thread_id: &[u8; 32], post: &IbPostV1) -> bool {
    local_ephemeral_author_id_for_thread(thread_id) == Some(post.author_ephemeral_id)
}

/// Author-signed self-delete (`FileOnly`, `Post`, or `ThreadIfEmpty` for an empty OP).
/// Also physically retires the attached Media v2 contract on Freenet using the author's
/// ephemeral uploader key (`DirectRetirementRole::Uploader`) in the background.
/// Never decrements `epoch_media_ids`.
pub async fn self_delete_ib_post(
    board_instance: [u8; 32],
    thread_id: [u8; 32],
    post_id: [u8; 32],
    file_only: bool,
) -> Result<bool, String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded yet.".to_string())?;
    let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    let thread_params = ImageboardParamsV1::Thread {
        protocol_version: PROTOCOL_VERSION,
        board_instance,
        owner_founding: rec.owner_founding,
        thread_id,
    };
    let thread_inst = ib_instance_bytes(&thread_params);
    let mut thread_state = IB_THREADS.peek().get(&thread_inst).cloned();
    if thread_state.is_none() {
        if let Ok(raw) = get_ib_contract(thread_inst, false).await {
            if let Ok(ImageboardStateV1::Thread(ts)) =
                fora_core::cbor_de::decode_slice::<ImageboardStateV1>(&raw)
            {
                thread_state = Some(ts);
            }
        }
    }
    let target_post = thread_state
        .as_ref()
        .and_then(|ts| {
            if ts.op.as_ref().is_some_and(|op| op.post_id == post_id) {
                ts.op.clone()
            } else {
                ts.replies.get(&post_id).cloned()
            }
        })
        .or_else(|| {
            board.threads.get(&thread_id).and_then(|s| {
                if s.op.post_id == post_id {
                    Some(s.op.clone())
                } else {
                    s.last_replies.iter().find(|r| r.post_id == post_id).cloned()
                }
            })
        })
        .ok_or_else(|| "Post not found.".to_string())?;

    if file_only && target_post.media.is_none() {
        return Err("This post has no attached file to delete.".to_string());
    }

    let eph_seed = existing_post_ephemeral_seed(&thread_id)
        .ok_or_else(|| "Only the original author can delete this post.".to_string())?;
    let eph_sk = SigningKeySet::from_seed(&eph_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Ephemeral keygen failed: {e:?}"))?;
    if identity_key_set_id(&eph_sk.verifying_keys()) != target_post.author_ephemeral_id {
        return Err("Only the original author can delete this post.".to_string());
    }

    let has_replies = thread_state
        .as_ref()
        .is_some_and(|ts| !ts.replies.is_empty())
        || board
            .threads
            .get(&thread_id)
            .is_some_and(|s| s.reply_count > 0 || !s.last_replies.is_empty());
    let is_pinned = board.config.pinned_threads.contains(&thread_id);
    let kind = if file_only {
        IbAuthorDeleteKindV1::FileOnly
    } else if target_post.is_op && !has_replies && !is_pinned {
        IbAuthorDeleteKindV1::ThreadIfEmpty
    } else {
        IbAuthorDeleteKindV1::Post
    };
    let hides_whole_thread = kind == IbAuthorDeleteKindV1::ThreadIfEmpty;

    let del = IbAuthorDeleteV1::sign(scope, &target_post, kind, now_ms(), &eph_sk)?;

    // 1. Update Thread contract
    let mut ts = thread_state.unwrap_or_else(|| IbThreadStateV1 {
        board_scope: scope,
        fork_origin_scope: board.config.fork_origin_scope,
        pow_bits_reply: board.config.pow_bits_reply,
        pow_bits_media: board.config.pow_bits_media,
        op: board.threads.get(&thread_id).map(|s| s.op.clone()),
        replies: board
            .threads
            .get(&thread_id)
            .map(|s| {
                s.last_replies
                    .iter()
                    .map(|r| (r.post_id, r.clone()))
                    .collect()
            })
            .unwrap_or_default(),
        moderation: None,
        pow_policy: None,
        edits: BTreeMap::new(),
        author_deletes: BTreeMap::new(),
    });
    ts.author_deletes.insert(post_id, del.clone());
    let _ = update_ib_contract(&thread_params, &ImageboardStateV1::Thread(ts.clone())).await;
    IB_THREADS.with_mut(|m| {
        match m.get_mut(&thread_inst) {
            Some(cur) => merge_live_thread_state(cur, ts),
            None => {
                m.insert(thread_inst, ts);
            }
        }
    });

    // 2. Update Board contract if post is OP or in preview replies
    let on_board = board.threads.get(&thread_id).is_some_and(|s| {
        s.op.post_id == post_id || s.last_replies.iter().any(|r| r.post_id == post_id)
    });
    if on_board {
        board.author_deletes.insert(post_id, del);
        board.enforce_caps_with_scope(scope, board.config.fork_origin_scope);
        let board_params = ImageboardParamsV1::Board {
            protocol_version: PROTOCOL_VERSION,
            owner_founding: rec.owner_founding,
            salt: rec.salt,
            fork_of: rec.fork_of,
        };
        let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;
        IB_BOARDS.with_mut(|m| {
            m.insert(board_instance, board);
        });
    }

    // 3. Physically retire Media v2 contract in background using author's ephemeral uploader key
    if let Some(mref) = target_post.media {
        let owner_founding = rec.owner_founding;
        crate::util::safe_spawn_local(async move {
            let _ = retire_media_v2_as_uploader(&mref, owner_founding, &eph_sk).await;
        });
    }

    Ok(hides_whole_thread)
}

/// Publish an anonymous reply to an imageboard thread (supporting `sage`, tripcode, and Media v2).
#[allow(clippy::too_many_arguments)]
pub async fn publish_ib_reply(
    board_instance: [u8; 32],
    thread_id: [u8; 32],
    body: String,
    tripcode: Option<String>,
    sage: bool,
    media_input: Option<IbMediaUploadInput>,
) -> Result<(), String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded yet.".to_string())?;
    if media_input.is_some() && board.is_media_frozen() {
        return Err(
            "Media uploads are frozen on this board until Owner or a Safety Mod renews presidio."
                .to_string(),
        );
    }

    let eph_seed = new_post_ephemeral_seed(&thread_id);
    let eph_sk = SigningKeySet::from_seed(&eph_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Ephemeral keygen failed: {e:?}"))?;

    let media_ref: Option<MediaRefV2> = match media_input {
        Some(IbMediaUploadInput::Fresh {
            filename,
            mime,
            width,
            height,
            nsfw,
            thumb_webp,
            bytes,
        }) => {
            let mref = upload_media_v2(
                rec.owner_founding,
                rec.owner_founding,
                &eph_sk,
                filename,
                mime,
                width,
                height,
                nsfw,
                thumb_webp,
                bytes,
                |_, _| {},
            )
            .await?;
            record_local_media_upload(mref.instance, rec.owner_founding, rec.owner_founding, eph_seed);
            Some(mref)
        }
        Some(IbMediaUploadInput::Reuse(mref)) => Some(mref),
        None => None,
    };

    let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    let thread_params = ImageboardParamsV1::Thread {
        protocol_version: PROTOCOL_VERSION,
        board_instance,
        owner_founding: rec.owner_founding,
        thread_id,
    };
    let thread_inst = ib_instance_bytes(&thread_params);
    let mut thread_cached_on_node = IB_THREADS.peek().contains_key(&thread_inst);
    if !thread_cached_on_node {
        thread_cached_on_node = get_ib_contract_with_timeout(thread_inst, true, 8)
            .await
            .is_ok();
        if thread_cached_on_node {
            note_ib_thread_subscribed(board_instance, thread_id, thread_inst);
        }
    }
    let existing_ts_opt = IB_THREADS.peek().get(&thread_inst).cloned();
    let board_pow_bits = board.required_pow_for_post(false, media_ref.is_some());
    let thread_pow_bits = existing_ts_opt
        .as_ref()
        .map(|ts| {
            if media_ref.is_some() {
                ts.effective_pow_reply().max(ts.effective_pow_media())
            } else {
                ts.effective_pow_reply()
            }
        })
        .unwrap_or(0);
    let pow_bits = board_pow_bits.max(thread_pow_bits);
    let epoch_nonce = board
        .config
        .pow_epoch_nonce
        .or_else(|| existing_ts_opt.as_ref().and_then(|ts| ts.effective_pow_epoch_nonce()));
    let created = now_ms();
    let btc_anchor = crate::components::app::freenet_bitcoin::fresh_anchor_block();
    let btc_block_hash = btc_anchor.as_ref().map(|b| b.hash);
    let btc_block_height = btc_anchor.as_ref().map(|b| u64::from(b.height));
    let reply = IbPostV1::sign_and_mine_with_anchor(
        scope,
        thread_id,
        false,
        tripcode,
        String::new(),
        body,
        media_ref.clone(),
        board.presidio.epoch,
        sage,
        created,
        pow_bits,
        epoch_nonce,
        btc_block_hash,
        btc_block_height,
        &eph_sk,
    )?;

    // 1. Update Thread contract
    let mut thread_state = existing_ts_opt.unwrap_or_else(|| {
        let mut seeded_replies = BTreeMap::new();
        if let Some(summary) = board.threads.get(&thread_id) {
            for prev in &summary.last_replies {
                if !board.presidio.removed_posts.contains(&prev.post_id) {
                    seeded_replies.insert(prev.post_id, prev.clone());
                }
            }
        }
        IbThreadStateV1 {
            board_scope: scope,
            fork_origin_scope: board.config.fork_origin_scope,
            pow_bits_reply: board.config.pow_bits_reply,
            pow_bits_media: board.config.pow_bits_media,
            op: board.threads.get(&thread_id).map(|s| s.op.clone()),
            replies: seeded_replies,
            moderation: None,
            pow_policy: None,
            edits: BTreeMap::new(),
            author_deletes: BTreeMap::new(),
        }
    });
    if thread_state.op.is_none() {
        thread_state.op = board.threads.get(&thread_id).map(|s| s.op.clone());
    }
    thread_state.replies.insert(reply.post_id, reply.clone());
    if thread_cached_on_node {
        let _ =
            update_ib_contract(&thread_params, &ImageboardStateV1::Thread(thread_state.clone()))
                .await;
    } else {
        let _ = put_ib_contract(
            &thread_params,
            &ImageboardStateV1::Thread(thread_state.clone()),
            true,
        )
        .await;
    }

    // 2. Update Board Index summary (preview last 3 replies + bump if !sage and < bump_limit)
    let reply_post_id = reply.post_id;
    let reply_media_epoch = reply.media_epoch;
    if let Some(summary) = board.threads.get_mut(&thread_id) {
        summary.reply_count = summary.reply_count.saturating_add(1);
        if media_ref.is_some() {
            summary.media_count = summary.media_count.saturating_add(1);
        }
        if !sage && summary.reply_count <= board.config.bump_limit as u32 {
            summary.last_bump_ms = summary.last_bump_ms.max(created);
        }
        summary.last_replies.push(reply);
        summary
            .last_replies
            .sort_by_key(|r| (r.created_at_ms, r.post_id));
        if summary.last_replies.len() > MAX_PREVIEW_REPLIES {
            let drop_n = summary.last_replies.len() - MAX_PREVIEW_REPLIES;
            summary.last_replies.drain(0..drop_n);
        }
    }
    if media_ref.is_some() {
        board.record_epoch_media(reply_post_id, reply_media_epoch);
    }
    board.enforce_caps();
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;
    // Commit into local UI signals only after network updates complete so the reply
    // appears in the exact same frame the composer clears.
    IB_THREADS.with_mut(|m| {
        if let Some(cur) = m.get_mut(&thread_inst) {
            merge_live_thread_state(cur, thread_state);
        } else {
            m.insert(thread_inst, thread_state);
        }
    });
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board);
    });
    crate::util::safe_spawn_local(async move {
        sync_directory_entry_if_owner(board_instance).await;
    });
    Ok(())
}

/// Submit an anonymous PoW-gated report to the Owner / Safety Mod priority queue.
/// Immediately hides the post and blocks any attached media SHA-256 on this device;
/// NEVER auto-deletes from the contract.
pub async fn submit_ib_report(
    board_instance: [u8; 32],
    thread_id: [u8; 32],
    post_id: [u8; 32],
    media_sha256: Option<[u8; 32]>,
    reason: String,
) -> Result<(), String> {
    hide_reported_post_locally(&post_id);
    if let Some(sha) = media_sha256 {
        block_media_hash_locally(&sha);
    }
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded yet.".to_string())?;
    let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    let retract_secret = random_32();
    let retract_hash = compute_retract_hash(&retract_secret);
    let report = IbReportV1::create_and_mine_with_retract(
        scope,
        thread_id,
        post_id,
        media_sha256,
        reason,
        now_ms(),
        Some(retract_hash),
    )?;
    let report_id = report.report_id;
    board.reports.insert(report_id, report);
    board.enforce_caps();
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board.clone());
    });
    // Persist anonymous retraction secret locally so this reporter can cancel on-chain.
    let pid_b58 = bs58::encode(post_id).into_string();
    IB_PREFS.with_mut(|p| {
        let entry = p.my_report_secrets.entry(pid_b58).or_default();
        entry.push((report_id, retract_secret));
        if entry.len() > 8 {
            entry.drain(0..entry.len() - 8);
        }
        save_ib_prefs(p);
    });
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board)).await;
    sync_directory_entry_if_owner(board_instance).await;
    Ok(())
}

/// Anonymously cancel your own prior report on-chain via commit-reveal (`IbReportRetractionV2`)
/// AND unhide the post locally!
pub async fn cancel_ib_report(
    board_instance: [u8; 32],
    post_id: [u8; 32],
    media_sha256: Option<[u8; 32]>,
) -> Result<usize, String> {
    let pid_b58 = bs58::encode(post_id).into_string();
    let secrets = IB_PREFS
        .peek()
        .my_report_secrets
        .get(&pid_b58)
        .cloned()
        .unwrap_or_default();
    if secrets.is_empty() {
        unhide_reported_post_locally(&post_id, media_sha256.as_ref());
        return Ok(0);
    }
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded yet.".to_string())?;
    let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
    let ts = now_ms();
    let mut retracted_count = 0usize;
    for (report_id, secret) in &secrets {
        let ret = IbReportRetractionV2::create_and_mine(*report_id, *secret, ts);
        board.retracted_reports.insert(*report_id, ret);
        retracted_count += 1;
    }
    board.enforce_caps_with_scope(scope, board.config.fork_origin_scope);
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board.clone());
    });
    IB_PREFS.with_mut(|p| {
        p.my_report_secrets.remove(&pid_b58);
        p.local_hidden_posts.remove(&pid_b58);
        if let Some(sha) = media_sha256 {
            p.local_blocked_hashes
                .remove(&bs58::encode(sha).into_string());
        }
        save_ib_prefs_and_sync_vault(p);
    });
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board)).await;
    Ok(retracted_count)
}

/// Owner-only v2 action: update board settings (title, description, optional rules,
/// 3-tier content rating, independent anonymity toggles, media/canary/bump/max_threads caps,
/// and dynamic PoW / Raid Mode!).
/// Automatically grandfathers existing posts when PoW or media requirements increase,
/// updates the Beta Directory entry if listed, and pushes `ThreadPowPolicyV2` to loaded threads!
pub async fn update_ib_board_settings(
    board_instance: [u8; 32],
    mut next_cfg: BoardConfigV1,
) -> Result<(), String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let owner_seed = rec
        .owner_seed
        .ok_or_else(|| "Only the board Owner can change board settings.".to_string())?;
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner key error: {e:?}"))?;
    let owner_vk = owner_sk.verifying_keys();
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded.".to_string())?;

    // Preserve immutable / managed fields
    next_cfg.slug = board.config.slug.clone();
    next_cfg.safety_mods = board.config.safety_mods.clone();
    next_cfg.safety_mod_quorum = board.config.safety_mod_quorum;
    next_cfg.owner_stepped_down = board.config.owner_stepped_down;
    next_cfg.fork_origin_scope = board.config.fork_origin_scope;
    next_cfg.pinned_threads = board.config.pinned_threads.clone();
    next_cfg.nsfw = matches!(next_cfg.effective_content_rating(), ContentRatingV2::Nsfw);

    let pow_raised = next_cfg.pow_bits_thread > board.config.pow_bits_thread
        || next_cfg.pow_bits_reply > board.config.pow_bits_reply
        || next_cfg.pow_bits_media > board.config.pow_bits_media;
    let pow_changed = next_cfg.pow_bits_thread != board.config.pow_bits_thread
        || next_cfg.pow_bits_reply != board.config.pow_bits_reply
        || next_cfg.pow_bits_media != board.config.pow_bits_media;
    let media_req_tightened =
        next_cfg.require_media_for_thread && !board.config.require_media_for_thread;

    if pow_raised || media_req_tightened {
        next_cfg.pow_epoch = board.config.pow_epoch.saturating_add(1);
        next_cfg.pow_epoch_nonce = Some(
            crate::components::app::freenet_bitcoin::mix_raid_epoch_nonce(random_16()),
        );
        let mut gf = board.config.grandfathered_post_prefixes.clone();
        for p in board.collect_current_post_prefixes() {
            if gf.len() >= MAX_GRANDFATHERED_PREFIXES {
                break;
            }
            gf.insert(p);
        }
        next_cfg.grandfathered_post_prefixes = gf;
    } else if pow_changed {
        // Owner lowered PoW: end active Raid Mode epoch nonce while still grandfathering
        // any current posts whose PoW might still differ from the new baseline.
        next_cfg.pow_epoch = 0;
        next_cfg.pow_epoch_nonce = None;
        let mut gf = board.config.grandfathered_post_prefixes.clone();
        for p in board.collect_current_post_prefixes() {
            if gf.len() >= MAX_GRANDFATHERED_PREFIXES {
                break;
            }
            gf.insert(p);
        }
        next_cfg.grandfathered_post_prefixes = gf;
    } else {
        next_cfg.pow_epoch = board.config.pow_epoch;
        next_cfg.pow_epoch_nonce = board.config.pow_epoch_nonce;
        next_cfg.grandfathered_post_prefixes = board.config.grandfathered_post_prefixes.clone();
    }

    let reply_or_media_pow_changed = next_cfg.pow_bits_reply != board.config.pow_bits_reply
        || next_cfg.pow_bits_media != board.config.pow_bits_media
        || next_cfg.pow_epoch_nonce != board.config.pow_epoch_nonce;

    board.sign_config_update(
        rec.owner_founding,
        rec.salt,
        rec.fork_of,
        next_cfg.clone(),
        owner_vk.clone(),
        &owner_sk,
    )?;

    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board.clone());
    });
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;

    // Push Owner-signed `ThreadPowPolicyV2` to loaded threads on this board when reply/media PoW changed.
    if reply_or_media_pow_changed {
        let scope = board_scope_id(&rec.owner_founding, &rec.salt, rec.fork_of);
        let thread_ids: Vec<[u8; 32]> = board.threads.keys().copied().collect();
        for tid in thread_ids {
            let t_params = ImageboardParamsV1::Thread {
                protocol_version: PROTOCOL_VERSION,
                board_instance,
                owner_founding: rec.owner_founding,
                thread_id: tid,
            };
            let t_inst = ib_instance_bytes(&t_params);
            let existing_thread = IB_THREADS.peek().get(&t_inst).cloned();
            if let Some(mut ts) = existing_thread {
                let next_ver = ts
                    .pow_policy
                    .as_ref()
                    .map(|p| p.version.saturating_add(1))
                    .unwrap_or(1);
                let gf = ts.collect_current_post_prefixes();
                if let Ok(pol) = ThreadPowPolicyV2::sign(
                    scope,
                    tid,
                    next_ver,
                    next_cfg.pow_bits_reply,
                    next_cfg.pow_bits_media,
                    next_cfg.pow_epoch_nonce,
                    gf,
                    owner_vk.clone(),
                    &owner_sk,
                ) {
                    ts.pow_policy = Some(pol);
                    IB_THREADS.with_mut(|m| {
                        m.insert(t_inst, ts.clone());
                    });
                    let _ = update_ib_contract(&t_params, &ImageboardStateV1::Thread(ts)).await;
                }
            }
        }
    }

    sync_directory_entry_if_owner(board_instance).await;
    Ok(())
}

/// Owner-only v2 action: pin or unpin a thread (max `MAX_PINNED_THREADS` = 3,
/// immune to `max_threads` catalog rotation).
pub async fn toggle_pin_ib_thread(
    board_instance: [u8; 32],
    thread_id: [u8; 32],
) -> Result<bool, String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let owner_seed = rec
        .owner_seed
        .ok_or_else(|| "Only the board Owner can pin threads.".to_string())?;
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner key error: {e:?}"))?;
    let owner_vk = owner_sk.verifying_keys();
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded.".to_string())?;

    let mut new_cfg = board.config.clone();
    let now_pinned = if let Some(pos) = new_cfg.pinned_threads.iter().position(|id| id == &thread_id)
    {
        new_cfg.pinned_threads.remove(pos);
        false
    } else {
        // Drop any stale pins whose threads no longer exist on the board before checking the cap.
        new_cfg
            .pinned_threads
            .retain(|id| board.threads.contains_key(id));
        if new_cfg.pinned_threads.len() >= MAX_PINNED_THREADS {
            return Err(format!(
                "You can pin at most {MAX_PINNED_THREADS} threads. Unpin one first."
            ));
        }
        new_cfg.pinned_threads.push(thread_id);
        true
    };
    board.sign_config_update(
        rec.owner_founding,
        rec.salt,
        rec.fork_of,
        new_cfg,
        owner_vk,
        &owner_sk,
    )?;
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board.clone());
    });
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board)).await;
    Ok(now_pinned)
}

/// Lightweight cached role check for UI rendering (avoids running ML-DSA-65
/// key derivation on every frame). Returns `Some(true)` for Owner, `Some(false)`
/// for delegated Safety Mod, or `None` if this device cannot moderate the board.
pub fn resolve_presidio_role(
    board_instance: [u8; 32],
    board: &IbBoardStateV1,
) -> Option<bool> {
    let board_b58 = bs58::encode(board_instance).into_string();
    let (owner_candidate, mod_seed) = {
        let prefs = IB_PREFS.peek();
        let owner = prefs
            .known_boards
            .get(&board_b58)
            .and_then(|rec| rec.owner_seed.map(|seed| (seed, rec.owner_founding)));
        (owner, prefs.device_mod_seed)
    };
    if let Some((seed, owner_founding)) = owner_candidate {
        if cached_key_set_id_for_seed(seed) == Some(owner_founding) {
            return Some(true);
        }
    }
    if let Some(mod_seed) = mod_seed {
        if let Some(mod_id) = cached_key_set_id_for_seed(mod_seed) {
            if board
                .config
                .safety_mods
                .iter()
                .any(|d| d.payload.mod_id == mod_id)
            {
                return Some(false);
            }
        }
    }
    None
}

/// Resolve whether this device can act as Owner or delegated Safety Mod for `board_instance`.
pub fn resolve_presidio_signer(
    board_instance: [u8; 32],
    board: &IbBoardStateV1,
) -> Option<(SigningKeySet, Option<SafetyModDelegationV1>, bool)> {
    let board_b58 = bs58::encode(board_instance).into_string();
    let prefs = IB_PREFS.peek();
    if let Some(rec) = prefs.known_boards.get(&board_b58) {
        if let Some(seed) = rec.owner_seed {
            if let Ok(sk) = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT) {
                if identity_key_set_id(&sk.verifying_keys()) == rec.owner_founding {
                    return Some((sk, None, true));
                }
            }
        }
    }
    if let Some(mod_seed) = prefs.device_mod_seed {
        if let Ok(sk) = SigningKeySet::from_seed(&mod_seed, HYBRID_DEFAULT) {
            let mod_id = identity_key_set_id(&sk.verifying_keys());
            if let Some(del) = board
                .config
                .safety_mods
                .iter()
                .find(|d| d.payload.mod_id == mod_id)
                .cloned()
            {
                return Some((sk, Some(del), false));
            }
        }
    }
    None
}

/// Owner or delegated Safety Mod: advance `presidio_epoch`, optionally remove
/// threads/posts, block media SHA-256 hashes, AND trigger physical `MediaV2`
/// retirement on Freenet for selected media!
pub async fn presidio_advance_and_cleanup(
    board_instance: [u8; 32],
    remove_threads: Vec<[u8; 32]>,
    remove_posts: Vec<([u8; 32], [u8; 32])>, // (thread_id, post_id)
    retire_media: Vec<MediaRefV2>,
) -> Result<u64, String> {
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded.".to_string())?;
    let (signer_sk, delegation, is_owner) = resolve_presidio_signer(board_instance, &board)
        .ok_or_else(|| "Only the board Owner or a delegated Safety Mod can perform this action.".to_string())?;

    // 1. Update local Thread states for removed posts & drop removed threads locally first.
    //    NOTE: Always drop the `IB_THREADS.peek()` guard before `IB_THREADS.with_mut(...)`
    //    or `.await` — holding it in `if let ... = IB_THREADS.peek()...` causes a RefCell
    //    BorrowMutError panic (`RuntimeError: unreachable` in WASM).
    let mut by_thread: BTreeMap<[u8; 32], Vec<[u8; 32]>> = BTreeMap::new();
    for (tid, pid) in &remove_posts {
        by_thread.entry(*tid).or_default().push(*pid);
    }
    let mut thread_updates_to_push: Vec<(ImageboardParamsV1, IbThreadStateV1)> = Vec::new();
    for (tid, pids) in by_thread {
        let t_params = ImageboardParamsV1::Thread {
            protocol_version: PROTOCOL_VERSION,
            board_instance,
            owner_founding: rec.owner_founding,
            thread_id: tid,
        };
        let t_inst = ib_instance_bytes(&t_params);
        let existing_thread = IB_THREADS.peek().get(&t_inst).cloned();
        if let Some(mut ts) = existing_thread {
            let mut removed = ts
                .moderation
                .as_ref()
                .map(|m| m.removed_posts.clone())
                .unwrap_or_default();
            for pid in pids {
                removed.insert(pid);
            }
            let next_ver = ts
                .moderation
                .as_ref()
                .map(|m| m.version.saturating_add(1))
                .unwrap_or(1);
            let locked = ts.moderation.as_ref().is_some_and(|m| m.locked);
            let mod_st = ThreadModerationStateV1::sign(
                board_instance,
                tid,
                next_ver,
                locked,
                removed.clone(),
                delegation.clone(),
                signer_sk.verifying_keys(),
                &signer_sk,
            )?;
            ts.moderation = Some(mod_st);
            ts.replies.retain(|pid, _| !removed.contains(pid));
            IB_THREADS.with_mut(|m| {
                m.insert(t_inst, ts.clone());
            });
            thread_updates_to_push.push((t_params, ts));
        }
    }
    if !remove_threads.is_empty() {
        let removed_t_insts: Vec<[u8; 32]> = remove_threads
            .iter()
            .map(|tid| {
                ib_instance_bytes(&ImageboardParamsV1::Thread {
                    protocol_version: PROTOCOL_VERSION,
                    board_instance,
                    owner_founding: rec.owner_founding,
                    thread_id: *tid,
                })
            })
            .collect();
        IB_THREADS.with_mut(|m| {
            for t_inst in removed_t_insts {
                m.remove(&t_inst);
            }
        });
    }

    // 2. Advance presidio epoch + tombstones + blocked hashes on Board state immediately
    //    so the removed post/thread disappears from UI right away without blocking on media chunks.
    let mut removed_threads = board.presidio.removed_threads.clone();
    for tid in remove_threads {
        removed_threads.insert(tid);
    }
    let mut removed_posts = board.presidio.removed_posts.clone();
    for (_, pid) in remove_posts {
        removed_posts.insert(pid);
    }
    let mut blocked_hashes = board.presidio.blocked_media_hashes.clone();
    for mref in &retire_media {
        blocked_hashes.insert(mref.sha256);
    }
    let next_epoch = board.presidio.epoch.saturating_add(1);
    board.presidio = PresidioStateV1::sign(
        rec.owner_founding,
        rec.salt,
        next_epoch,
        now_ms(),
        removed_threads,
        removed_posts,
        blocked_hashes,
        signer_sk.verifying_keys(),
        &signer_sk,
    )?;
    board.epoch_media_ids.clear();
    board.enforce_caps();
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board.clone());
    });

    // 3. Push signed Thread & Board state updates to Freenet
    for (t_params, ts) in thread_updates_to_push {
        let _ = update_ib_contract(&t_params, &ImageboardStateV1::Thread(ts)).await;
    }
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board.clone())).await;

    // 4. Run physical Media v2 retirement and (if listed) Beta Directory refresh in background
    //    so slow media chunk updates or directory PoW mining never freeze or stall moderation.
    let can_physically_retire = is_owner
        || delegation
            .as_ref()
            .is_some_and(|d| d.payload.quorum_required == 1);
    let bg_retire = if can_physically_retire {
        retire_media
    } else {
        Vec::new()
    };
    let is_listed_in_dir = is_owner && IB_DIRECTORY.peek().entries.contains_key(&board_instance);
    if !bg_retire.is_empty() || is_listed_in_dir {
        crate::util::safe_spawn_local(async move {
            for mref in &bg_retire {
                let _ = retire_media_v2_physical(
                    mref,
                    rec.owner_founding,
                    &signer_sk,
                    delegation.clone(),
                )
                .await;
            }
            if is_listed_in_dir {
                if let Ok(entry) = IbDirectoryEntryV1::sign_and_mine(
                    board_instance,
                    rec.owner_founding,
                    rec.salt,
                    rec.fork_of,
                    &board,
                    now_ms(),
                    signer_sk.verifying_keys(),
                    &signer_sk,
                ) {
                    let mut dir = IB_DIRECTORY.peek().clone();
                    dir.entries.insert(board_instance, entry);
                    *IB_DIRECTORY.write() = dir.clone();
                    let _ = update_ib_contract(
                        &beta_directory_params(),
                        &ImageboardStateV1::BetaDirectory(dir),
                    )
                    .await;
                }
            }
        });
    }

    Ok(next_epoch)
}

/// Owner action: add a delegated Safety Mod by base58 KeySetId (issues a signed
/// `SafetyModDelegationV1` valid for BOTH board presidio AND Media v2 physical retirement!).
pub async fn add_safety_mod_to_board(
    board_instance: [u8; 32],
    mod_id_b58: &str,
    label: String,
    quorum: u8,
) -> Result<(), String> {
    let raw_mod = bs58::decode(mod_id_b58.trim())
        .into_vec()
        .map_err(|_| "Invalid base58 Safety Mod ID.".to_string())?;
    let mod_id: [u8; 32] = raw_mod
        .try_into()
        .map_err(|_| "Safety Mod ID must decode to 32 bytes.".to_string())?;
    let rec = resolve_board_record_or_fetch(board_instance).await?;
    let owner_seed = rec
        .owner_seed
        .ok_or_else(|| "Only the board Owner can appoint Safety Mods.".to_string())?;
    let owner_sk = SigningKeySet::from_seed(&owner_seed, HYBRID_DEFAULT)
        .map_err(|e| format!("Owner key error: {e:?}"))?;
    let owner_vk = owner_sk.verifying_keys();
    let mut board = IB_BOARDS
        .peek()
        .get(&board_instance)
        .cloned()
        .ok_or_else(|| "Board state not loaded.".to_string())?;

    let del = SafetyModDelegationV1::sign(
        SafetyModDelegationPayloadV1 {
            board_owner_founding: rec.owner_founding,
            mod_id,
            quorum_required: quorum.clamp(1, 5),
            issued_epoch: board.presidio.epoch,
            label: label.trim().chars().take(64).collect(),
        },
        OwnerDelegatorRole::OwnerFounding,
        owner_vk.clone(),
        &owner_sk,
    )?;

    let mut new_cfg = board.config.clone();
    new_cfg.safety_mod_quorum = quorum.clamp(1, 5);
    new_cfg.safety_mods.retain(|d| d.payload.mod_id != mod_id);
    new_cfg.safety_mods.push(del);
    board.sign_config_update(
        rec.owner_founding,
        rec.salt,
        rec.fork_of,
        new_cfg,
        owner_vk,
        &owner_sk,
    )?;
    IB_BOARDS.with_mut(|m| {
        m.insert(board_instance, board.clone());
    });
    let board_params = ImageboardParamsV1::Board {
        protocol_version: PROTOCOL_VERSION,
        owner_founding: rec.owner_founding,
        salt: rec.salt,
        fork_of: rec.fork_of,
    };
    let _ = update_ib_contract(&board_params, &ImageboardStateV1::Board(board)).await;
    sync_directory_entry_if_owner(board_instance).await;
    Ok(())
}

/// Deterministic CSS color dot for distinguishing homonymous boards (e.g. multiple `/random/`).
pub fn board_color_hex(board_instance: &[u8; 32]) -> &'static str {
    const PALETTE: &[&str] = &[
        "#10b981", "#3b82f6", "#f59e0b", "#ec4899", "#8b5cf6", "#06b6d4", "#f97316", "#84cc16",
    ];
    PALETTE[(board_instance[0] as usize) % PALETTE.len()]
}

pub fn short_id_b58(bytes: &[u8; 32]) -> String {
    let full = bs58::encode(bytes).into_string();
    if full.len() > 10 {
        format!("#{}…{}", &full[..4], &full[full.len() - 3..])
    } else {
        format!("#{full}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_vault_ib_prefs_preserves_owner_seeds_from_both_devices() {
        let mut dev_a = VaultIbPrefsV1::default();
        dev_a.device_mod_seed = Some([1u8; 32]);
        dev_a.favorites.insert("boardA".to_string());
        dev_a.owned_boards.insert(
            "boardA".to_string(),
            LocalIbBoardRecord {
                board_instance: [10u8; 32],
                owner_founding: [11u8; 32],
                salt: [12u8; 16],
                fork_of: None,
                owner_seed: Some([13u8; 32]),
                safety_mod_seed: None,
                slug: Some("privA".to_string()),
            },
        );

        let mut dev_b = VaultIbPrefsV1::default();
        dev_b.device_mod_seed = Some([2u8; 32]);
        dev_b.view_mode = IbViewMode::Feed;
        dev_b.show_abandoned = true;
        dev_b.favorites.insert("boardB".to_string());
        dev_b.owned_boards.insert(
            "boardB".to_string(),
            LocalIbBoardRecord {
                board_instance: [20u8; 32],
                owner_founding: [21u8; 32],
                salt: [22u8; 16],
                fork_of: Some([10u8; 32]),
                owner_seed: Some([23u8; 32]),
                safety_mod_seed: None,
                slug: Some("privB".to_string()),
            },
        );

        let merged = merge_vault_ib_prefs(Some(&dev_a), Some(&dev_b)).expect("merged");
        assert_eq!(merged.device_mod_seed, Some([1u8; 32]));
        // Local device view_mode & show_abandoned must NOT be overwritten by remote Vault!
        assert_eq!(merged.view_mode, IbViewMode::Classic);
        assert!(!merged.show_abandoned);
        assert!(merged.favorites.contains("boardA"));
        assert!(merged.favorites.contains("boardB"));
        assert_eq!(
            merged.owned_boards.get("boardA").and_then(|r| r.owner_seed),
            Some([13u8; 32])
        );
        assert_eq!(
            merged.owned_boards.get("boardA").and_then(|r| r.slug.as_deref()),
            Some("privA")
        );
        assert_eq!(
            merged.owned_boards.get("boardB").and_then(|r| r.owner_seed),
            Some([23u8; 32])
        );
        assert_eq!(
            merged.owned_boards.get("boardB").and_then(|r| r.slug.as_deref()),
            Some("privB")
        );
    }

    #[test]
    fn merge_vault_ib_prefs_honors_unfavorite_and_unhide_lww_tombstones() {
        // Older remote vault still has `boardA` favorited (legacy snapshot without LWW).
        let mut remote_legacy = VaultIbPrefsV1::default();
        remote_legacy.favorites.insert("boardA".to_string());
        remote_legacy.hidden_boards.insert("boardH".to_string());

        // Local user explicitly unfavorited `boardA` and unhid `boardH`.
        let mut local = VaultIbPrefsV1::default();
        set_lww_flag(&mut local.favorites, &mut local.favorites_lww, "boardA", false, 5_000);
        set_lww_flag(&mut local.hidden_boards, &mut local.hidden_lww, "boardH", false, 5_000);

        let merged = merge_vault_ib_prefs(Some(&local), Some(&remote_legacy)).unwrap();
        assert!(!merged.favorites.contains("boardA"));
        assert!(!merged.hidden_boards.contains("boardH"));

        // Re-favoriting later with a higher timestamp wins over the older tombstone.
        let mut remote_refav = merged.clone();
        set_lww_flag(&mut remote_refav.favorites, &mut remote_refav.favorites_lww, "boardA", true, 9_000);
        let merged2 = merge_vault_ib_prefs(Some(&merged), Some(&remote_refav)).unwrap();
        assert!(merged2.favorites.contains("boardA"));
    }

    #[test]
    fn migrate_ib_prefs_removes_legacy_favorite_so_unfavorite_persists() {
        let mut prefs = LocalIbPrefs::default();
        let owner_founding = [7u8; 32];
        let salt = [9u8; 16];
        let cur_inst = ib_board_instance_from_parts(owner_founding, salt, None);
        let cur_b58 = bs58::encode(cur_inst).into_string();
        let old_inst = [55u8; 32];
        let old_b58 = bs58::encode(old_inst).into_string();

        prefs.known_boards.insert(
            old_b58.clone(),
            LocalIbBoardRecord {
                board_instance: old_inst,
                owner_founding,
                salt,
                fork_of: None,
                owner_seed: Some([3u8; 32]),
                safety_mod_seed: None,
                slug: Some("migrated".to_string()),
            },
        );
        prefs.favorites.insert(old_b58.clone());
        assert!(migrate_ib_prefs_records_to_current_wasm(&mut prefs));
        assert!(prefs.favorites.contains(&cur_b58));
        assert!(!prefs.favorites.contains(&old_b58));
        assert_eq!(
            prefs.known_boards.get(&cur_b58).and_then(|r| r.slug.as_deref()),
            Some("migrated")
        );

        // Now unfavorite `cur_b58` and run migration again (e.g. after a stale Vault merge):
        // `cur_b58` must stay unfavorited!
        set_lww_flag(&mut prefs.favorites, &mut prefs.favorites_lww, &cur_b58, false, 10_000);
        prefs.favorites.insert(old_b58.clone()); // simulated stale legacy favorite
        let _ = migrate_ib_prefs_records_to_current_wasm(&mut prefs);
        assert!(!prefs.favorites.contains(&cur_b58));
        assert!(!prefs.favorites.contains(&old_b58));
    }

    #[test]
    fn assemble_thread_posts_unions_board_preview_replies_and_flags_missing_for_self_heal() {
        let owner_sk = SigningKeySet::from_seed(&[7u8; 32], HYBRID_DEFAULT).unwrap();
        let owner_vk = owner_sk.verifying_keys();
        let owner_founding = identity_key_set_id(&owner_vk);
        let salt = [8u8; 16];
        let scope = board_scope_id(&owner_founding, &salt, None);

        let cfg = BoardConfigV1 {
            slug: "test".to_string(),
            title: "Testing".to_string(),
            description: String::new(),
            nsfw: false,
            max_threads: 100,
            bump_limit: 200,
            require_media_for_thread: false,
            anonymity_mode: fora_imageboard_core::AnonymityMode::PerThreadId,
            pow_bits_reply: 0,
            pow_bits_thread: 0,
            pow_bits_media: 0,
            quarantine_after_media: 20,
            freeze_after_media: 40,
            canary_window_days: 14,
            safety_mod_quorum: 1,
            safety_mods: Vec::new(),
            owner_stepped_down: false,
            fork_origin_scope: None,
            rules: String::new(),
            content_rating: ContentRatingV2::Unset,
            allow_tripcodes: None,
            per_thread_ids: None,
            pinned_threads: Vec::new(),
            pow_epoch: 0,
            pow_epoch_nonce: None,
            grandfathered_post_prefixes: BTreeSet::new(),
        };
        let mut board = IbBoardStateV1::sign_new(
            owner_founding,
            salt,
            None,
            cfg,
            1_000,
            owner_vk,
            &owner_sk,
        )
        .unwrap();

        let tid = [42u8; 32];
        let eph_a = SigningKeySet::from_seed(&[1u8; 32], HYBRID_DEFAULT).unwrap();
        let eph_b = SigningKeySet::from_seed(&[2u8; 32], HYBRID_DEFAULT).unwrap();
        let op = IbPostV1::sign_and_mine(
            scope,
            tid,
            true,
            None,
            "Testing the video files".to_string(),
            "OP body".to_string(),
            None,
            0,
            false,
            2_000,
            0,
            &eph_a,
        )
        .unwrap();
        let rep_from_other_node = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            "Sent from a different node".to_string(),
            None,
            0,
            false,
            3_000,
            0,
            &eph_b,
        )
        .unwrap();

        board.threads.insert(
            tid,
            IbThreadSummaryV1 {
                thread_id: tid,
                op: op.clone(),
                last_replies: vec![rep_from_other_node.clone()],
                reply_count: 1,
                media_count: 0,
                last_bump_ms: 3_000,
                locked: false,
            },
        );

        // Simulate split-brain: Thread contract exists on Freenet with OP only (0 replies)
        let empty_thread = IbThreadStateV1 {
            board_scope: scope,
            fork_origin_scope: None,
            pow_bits_reply: 0,
            pow_bits_media: 0,
            op: Some(op.clone()),
            replies: BTreeMap::new(),
            moderation: None,
            pow_policy: None,
            edits: BTreeMap::new(),
            author_deletes: BTreeMap::new(),
        };

        let (ordered, missing) = assemble_thread_posts(&board, Some(&empty_thread), tid);
        assert_eq!(ordered.len(), 2, "OP + preview reply must both be visible");
        let expected_op_no = stable_post_no(&op.post_id);
        let expected_rep_no = stable_post_no(&rep_from_other_node.post_id);
        assert!((STABLE_POST_NO_MIN..STABLE_POST_NO_MIN + STABLE_POST_NO_SPAN).contains(&expected_op_no));
        assert!((STABLE_POST_NO_MIN..STABLE_POST_NO_MIN + STABLE_POST_NO_SPAN).contains(&expected_rep_no));
        assert_eq!(ordered[0].0, expected_op_no);
        assert_eq!(ordered[0].1.post_id, op.post_id);
        assert_eq!(ordered[1].0, expected_rep_no);
        assert_eq!(ordered[1].1.post_id, rep_from_other_node.post_id);
        assert_eq!(missing.len(), 1, "missing reply must be flagged for self-heal");
        assert_eq!(missing[0].post_id, rep_from_other_node.post_id);

        // Merging incoming stale empty snapshot into a populated local thread preserves local replies!
        let mut local_thread = empty_thread.clone();
        local_thread
            .replies
            .insert(rep_from_other_node.post_id, rep_from_other_node.clone());
        merge_live_thread_state(&mut local_thread, empty_thread);
        assert!(local_thread.replies.contains_key(&rep_from_other_node.post_id));

        // Add a second reply quoting the first; removing the first reply must NEVER renumber the second!
        let rep_second = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            format!(">>{expected_rep_no}\nReply two"),
            None,
            0,
            false,
            3_500,
            0,
            &eph_b,
        )
        .unwrap();
        let expected_rep2_no = stable_post_no(&rep_second.post_id);
        local_thread.replies.insert(rep_second.post_id, rep_second.clone());
        let (ordered_three, _) = assemble_thread_posts(&board, Some(&local_thread), tid);
        assert_eq!(ordered_three.len(), 3);
        assert_eq!(ordered_three[2].0, expected_rep2_no);

        // Moderation removal on Board hides reply #1 while keeping reply #2's number identical!
        board.presidio.removed_posts.insert(rep_from_other_node.post_id);
        let (ordered_after_mod, missing_after_mod) =
            assemble_thread_posts(&board, Some(&local_thread), tid);
        assert_eq!(ordered_after_mod.len(), 2);
        assert_eq!(ordered_after_mod[0].0, expected_op_no);
        assert_eq!(
            ordered_after_mod[1].0, expected_rep2_no,
            "surviving reply number must never shift after removing an earlier post"
        );
        assert!(missing_after_mod.is_empty());

        // Report active filter: excludes removed_posts, removed_threads, and locally dismissed
        let rep_reply = IbReportV1::create_and_mine(
            scope,
            tid,
            rep_from_other_node.post_id,
            None,
            "spam".to_string(),
            4_000,
        )
        .unwrap();
        let rep_op =
            IbReportV1::create_and_mine(scope, tid, op.post_id, None, "abuse".to_string(), 4_001)
                .unwrap();
        let mut dismissed = BTreeSet::new();
        assert!(!is_ib_report_active(&board, &rep_reply, &dismissed), "removed_posts resolves report");
        assert!(is_ib_report_active(&board, &rep_op, &dismissed));
        dismissed.insert(bs58::encode(rep_op.report_id).into_string());
        assert!(!is_ib_report_active(&board, &rep_op, &dismissed), "dismissed report is hidden");

        // OP / thread removal on Board hides the entire thread (even if stale Thread state is cached)
        board.presidio.removed_threads.insert(tid);
        let (ordered_after_op_rm, missing_after_op_rm) =
            assemble_thread_posts(&board, Some(&local_thread), tid);
        assert!(ordered_after_op_rm.is_empty(), "removed thread must return zero posts");
        assert!(missing_after_op_rm.is_empty());
    }

    #[test]
    fn derive_thread_ephemeral_seed_is_stable_per_thread_and_unlinkable_across_threads() {
        let salt_a = [0x11u8; 32];
        let salt_b = [0x22u8; 32];
        let thread_1 = [0xAAu8; 32];
        let thread_2 = [0xBBu8; 32];

        // Same device + same thread => identical seed, key, and per-thread ID tag
        let seed_op = derive_thread_ephemeral_seed(&salt_a, &thread_1);
        let seed_reply = derive_thread_ephemeral_seed(&salt_a, &thread_1);
        assert_eq!(seed_op, seed_reply);

        let sk_op = SigningKeySet::from_seed(&seed_op, HYBRID_DEFAULT).unwrap();
        let sk_reply = SigningKeySet::from_seed(&seed_reply, HYBRID_DEFAULT).unwrap();
        let id_op = identity_key_set_id(&sk_op.verifying_keys());
        let id_reply = identity_key_set_id(&sk_reply.verifying_keys());
        assert_eq!(
            fora_imageboard_core::per_thread_author_tag(&thread_1, &id_op),
            fora_imageboard_core::per_thread_author_tag(&thread_1, &id_reply),
        );

        // Same device + different thread => different seed & tag (unlinkable)
        let seed_other_thread = derive_thread_ephemeral_seed(&salt_a, &thread_2);
        assert_ne!(seed_op, seed_other_thread);

        // Different device + same thread => different seed & tag
        let seed_other_user = derive_thread_ephemeral_seed(&salt_b, &thread_1);
        assert_ne!(seed_op, seed_other_user);

        // LocalIbPrefs roundtrips device_thread_id_salt and legacy JSON without it decodes cleanly
        let prefs = LocalIbPrefs {
            device_thread_id_salt: Some(salt_a),
            ..Default::default()
        };
        let encoded = freenet_stdlib::prelude::serde_json::to_vec(&prefs).unwrap();
        let decoded: LocalIbPrefs =
            freenet_stdlib::prelude::serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.device_thread_id_salt, Some(salt_a));
        let legacy: LocalIbPrefs =
            freenet_stdlib::prelude::serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.device_thread_id_salt, None);
    }

    #[test]
    fn board_slugs_sync_across_vault_and_survive_legacy_migration() {
        let old_inst = [0x42u8; 32];
        let old_b58 = bs58::encode(old_inst).into_string();
        let owner_founding = [0x77u8; 32];
        let salt = [0x13u8; 16];
        let cur_inst = ib_board_instance_from_parts(owner_founding, salt, None);
        let cur_b58 = bs58::encode(cur_inst).into_string();
        assert_ne!(old_b58, cur_b58);

        let mut dev_a = VaultIbPrefsV1::default();
        dev_a.board_slugs.insert("thirdPartyUnlisted".to_string(), "secret".to_string());
        dev_a.owned_boards.insert(
            old_b58.clone(),
            LocalIbBoardRecord {
                board_instance: old_inst,
                owner_founding,
                salt,
                fork_of: None,
                owner_seed: Some([0x99u8; 32]),
                safety_mod_seed: None,
                slug: Some("privata".to_string()),
            },
        );

        let mut dev_b = VaultIbPrefsV1::default();
        dev_b.owned_boards.insert(
            old_b58.clone(),
            LocalIbBoardRecord {
                board_instance: old_inst,
                owner_founding,
                salt,
                fork_of: None,
                owner_seed: Some([0x99u8; 32]),
                safety_mod_seed: None,
                slug: None,
            },
        );

        let merged = merge_vault_ib_prefs(Some(&dev_b), Some(&dev_a)).unwrap();
        assert_eq!(
            merged.board_slugs.get("thirdPartyUnlisted").map(|s| s.as_str()),
            Some("secret")
        );
        assert_eq!(
            merged.owned_boards.get(&old_b58).and_then(|r| r.slug.as_deref()),
            Some("privata")
        );

        // Migrating legacy IDs preserves both `known_boards[cur].slug` and `board_slugs[cur]`
        let mut prefs = LocalIbPrefs::default();
        prefs.known_boards.insert(old_b58.clone(), merged.owned_boards[&old_b58].clone());
        prefs.board_slugs.insert(old_b58.clone(), "privata".to_string());
        assert!(migrate_ib_prefs_records_to_current_wasm(&mut prefs));
        assert_eq!(
            prefs.known_boards.get(&cur_b58).and_then(|r| r.slug.as_deref()),
            Some("privata")
        );
        assert_eq!(
            prefs.board_slugs.get(&cur_b58).map(|s| s.as_str()),
            Some("privata")
        );

        // Backward-compatible decoding of legacy JSON lacking `slug` and `board_slugs`
        let legacy_json = r#"{"favorites":["abc"],"known_boards":{}}"#;
        let parsed: LocalIbPrefs =
            freenet_stdlib::prelude::serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.board_slugs.is_empty());
        assert!(parsed.burn_salts.is_empty());
        assert!(parsed.burned_owner_hashes.is_empty());
    }

    #[test]
    fn burn_and_forget_destroys_owner_seed_and_blocks_vault_resurrection() {
        let owner_founding_a = [0x31u8; 32];
        let salt_a = [0x11u8; 16];
        let inst_a = ib_board_instance_from_parts(owner_founding_a, salt_a, None);
        let b58_a = bs58::encode(inst_a).into_string();

        let owner_founding_b = [0x52u8; 32];
        let salt_b = [0x22u8; 16];
        let inst_b = ib_board_instance_from_parts(owner_founding_b, salt_b, None);
        let b58_b = bs58::encode(inst_b).into_string();

        // Device A owns board A and board B, with favorites/aliases/slugs
        let mut prefs_a = LocalIbPrefs::default();
        prefs_a.known_boards.insert(
            b58_a.clone(),
            LocalIbBoardRecord {
                board_instance: inst_a,
                owner_founding: owner_founding_a,
                salt: salt_a,
                fork_of: None,
                owner_seed: Some([0xAAu8; 32]),
                safety_mod_seed: Some([0xBBu8; 32]),
                slug: Some("alpha".to_string()),
            },
        );
        prefs_a.known_boards.insert(
            b58_b.clone(),
            LocalIbBoardRecord {
                board_instance: inst_b,
                owner_founding: owner_founding_b,
                salt: salt_b,
                fork_of: None,
                owner_seed: Some([0xCCu8; 32]),
                safety_mod_seed: None,
                slug: Some("beta".to_string()),
            },
        );
        prefs_a.favorites.insert(b58_a.clone());
        prefs_a.favorites_lww.insert(b58_a.clone(), (true, 100));
        prefs_a.hidden_boards.insert(b58_a.clone());
        prefs_a.hidden_lww.insert(b58_a.clone(), (true, 100));
        prefs_a.aliases.insert(b58_a.clone(), "My Alpha".to_string());
        prefs_a.board_slugs.insert(b58_a.clone(), "alpha".to_string());

        // Burn board A on Device A
        burn_and_forget_board_in_prefs(&mut prefs_a, inst_a);

        // Zero plaintext traces of board A remain anywhere in LocalIbPrefs
        assert!(is_ib_board_burned(&prefs_a, inst_a));
        assert!(!is_ib_board_burned(&prefs_a, inst_b));
        assert!(!prefs_a.known_boards.contains_key(&b58_a));
        assert!(!prefs_a.favorites.contains(&b58_a));
        assert!(!prefs_a.favorites_lww.contains_key(&b58_a));
        assert!(!prefs_a.hidden_boards.contains(&b58_a));
        assert!(!prefs_a.hidden_lww.contains_key(&b58_a));
        assert!(!prefs_a.aliases.contains_key(&b58_a));
        assert!(!prefs_a.board_slugs.contains_key(&b58_a));
        // Serialized JSON contains neither board A's base58 ID nor its owner_seed!
        let serialized_a = freenet_stdlib::prelude::serde_json::to_string(&prefs_a).unwrap();
        assert!(!serialized_a.contains(&b58_a));
        // Board B is completely untouched
        assert_eq!(
            prefs_a.known_boards.get(&b58_b).and_then(|r| r.owner_seed),
            Some([0xCCu8; 32])
        );

        // Now simulate stale offline Device B that still holds board A's owner_seed AND
        // independently burned board B using a different random burn_salt!
        let vault_a = VaultIbPrefsV1 {
            owned_boards: prefs_a.known_boards.clone(),
            burn_salts: prefs_a.burn_salts.clone(),
            burned_owner_hashes: prefs_a.burned_owner_hashes.clone(),
            ..Default::default()
        };
        let mut vault_b = VaultIbPrefsV1::default();
        vault_b.owned_boards.insert(
            b58_a.clone(),
            LocalIbBoardRecord {
                board_instance: inst_a,
                owner_founding: owner_founding_a,
                salt: salt_a,
                fork_of: None,
                owner_seed: Some([0xAAu8; 32]),
                safety_mod_seed: None,
                slug: Some("alpha".to_string()),
            },
        );
        vault_b.favorites.insert(b58_a.clone());
        let salt_dev_b = [0x99u8; 32];
        vault_b.burn_salts.insert(salt_dev_b);
        vault_b.burned_owner_hashes.insert(ib_burn_hash(salt_dev_b, inst_b));

        // Merging both directions scrubs BOTH board A and board B and never resurrects owner_seed!
        let merged_ab = merge_vault_ib_prefs(Some(&vault_a), Some(&vault_b)).unwrap();
        let merged_ba = merge_vault_ib_prefs(Some(&vault_b), Some(&vault_a)).unwrap();
        for m in [&merged_ab, &merged_ba] {
            assert!(!m.owned_boards.contains_key(&b58_a), "burned board A must not resurrect");
            assert!(!m.owned_boards.contains_key(&b58_b), "burned board B must not resurrect");
            assert!(!m.favorites.contains(&b58_a));
            assert_eq!(m.burn_salts.len(), 2);
            assert_eq!(m.burned_owner_hashes.len(), 2);
        }
    }

    #[test]
    fn decode_verified_ib_board_params_accepts_only_matching_board_params() {
        let owner_founding = [0x24u8; 32];
        let salt = [0x88u8; 16];
        let fork_of = Some([0x55u8; 32]);
        let params = ImageboardParamsV1::Board {
            protocol_version: PROTOCOL_VERSION,
            owner_founding,
            salt,
            fork_of,
        };
        let expected_inst = ib_instance_bytes(&params);
        let mut raw = Vec::new();
        ciborium::into_writer(&params, &mut raw).unwrap();

        let rec = decode_verified_ib_board_params(expected_inst, &raw)
            .expect("matching board params must decode and verify");
        assert_eq!(rec.board_instance, expected_inst);
        assert_eq!(rec.owner_founding, owner_founding);
        assert_eq!(rec.salt, salt);
        assert_eq!(rec.fork_of, fork_of);
        assert!(rec.owner_seed.is_none());
        assert!(rec.safety_mod_seed.is_none());

        // Mismatched instance ID must be rejected fail-closed
        let wrong_inst = [0x99u8; 32];
        assert!(decode_verified_ib_board_params(wrong_inst, &raw).is_none());

        // Non-Board params (e.g. Thread) must be rejected
        let thread_params = ImageboardParamsV1::Thread {
            protocol_version: PROTOCOL_VERSION,
            board_instance: expected_inst,
            owner_founding,
            thread_id: [0x11u8; 32],
        };
        let mut thread_raw = Vec::new();
        ciborium::into_writer(&thread_params, &mut thread_raw).unwrap();
        assert!(decode_verified_ib_board_params(ib_instance_bytes(&thread_params), &thread_raw).is_none());

        // Corrupted CBOR must be rejected
        assert!(decode_verified_ib_board_params(expected_inst, &[0xFF, 0x00, 0x01]).is_none());
    }

    #[test]
    fn saved_boards_merge_lww_migrate_and_scrub_on_burn() {
        let owner_founding = [0x61u8; 32];
        let salt = [0x62u8; 16];
        let old_inst = [0x63u8; 32];
        let old_b58 = bs58::encode(old_inst).into_string();
        let cur_inst = ib_board_instance_from_parts(owner_founding, salt, None);
        let cur_b58 = bs58::encode(cur_inst).into_string();

        // Device A saved the board at t=100; Device B unsaved it at t=200 -> unsaved wins
        let mut dev_a = VaultIbPrefsV1::default();
        dev_a.saved_boards.insert(cur_b58.clone());
        dev_a.saved_boards_lww.insert(cur_b58.clone(), (true, 100));

        let mut dev_b = VaultIbPrefsV1::default();
        dev_b.saved_boards_lww.insert(cur_b58.clone(), (false, 200));

        let merged = merge_vault_ib_prefs(Some(&dev_a), Some(&dev_b)).unwrap();
        assert!(!merged.saved_boards.contains(&cur_b58));
        assert_eq!(merged.saved_boards_lww.get(&cur_b58), Some(&(false, 200)));

        // Newer re-save at t=300 wins back
        dev_a.saved_boards.insert(cur_b58.clone());
        dev_a.saved_boards_lww.insert(cur_b58.clone(), (true, 300));
        let merged2 = merge_vault_ib_prefs(Some(&dev_a), Some(&dev_b)).unwrap();
        assert!(merged2.saved_boards.contains(&cur_b58));
        assert_eq!(merged2.saved_boards_lww.get(&cur_b58), Some(&(true, 300)));

        // Legacy ID migration remaps saved_boards + saved_boards_lww
        let mut prefs = LocalIbPrefs::default();
        prefs.known_boards.insert(
            old_b58.clone(),
            LocalIbBoardRecord {
                board_instance: old_inst,
                owner_founding,
                salt,
                fork_of: None,
                owner_seed: None,
                safety_mod_seed: None,
                slug: Some("priv".to_string()),
            },
        );
        prefs.saved_boards.insert(old_b58.clone());
        prefs.saved_boards_lww.insert(old_b58.clone(), (true, 150));
        assert!(migrate_ib_prefs_records_to_current_wasm(&mut prefs));
        assert!(prefs.saved_boards.contains(&cur_b58));
        assert!(!prefs.saved_boards.contains(&old_b58));
        assert_eq!(prefs.saved_boards_lww.get(&cur_b58), Some(&(true, 150)));

        // Burn scrubs saved_boards and saved_boards_lww
        burn_and_forget_board_in_prefs(&mut prefs, cur_inst);
        assert!(!prefs.saved_boards.contains(&cur_b58));
        assert!(!prefs.saved_boards_lww.contains_key(&cur_b58));
    }

    #[test]
    fn watched_seen_and_hidden_threads_roundtrip_and_respect_caps() {
        // Legacy JSON without new fields decodes with sensible defaults
        let legacy: LocalIbPrefs = freenet_stdlib::prelude::serde_json::from_str("{}").unwrap();
        assert!(legacy.auto_watch_on_post);
        assert!(legacy.thread_last_seen.is_empty());
        assert!(legacy.watched_threads.is_empty());
        assert!(legacy.hidden_threads.is_empty());

        // Cap enforcement on thread_last_seen evicts oldest timestamp first
        let mut seen = BTreeMap::new();
        for i in 0..(MAX_SEEN_IB_THREADS + 5) {
            seen.insert(format!("tid-{i:04}"), (i as u32, 1_000 + i as u64));
        }
        cap_thread_last_seen(&mut seen);
        assert_eq!(seen.len(), MAX_SEEN_IB_THREADS);
        assert!(!seen.contains_key("tid-0000"));
        assert!(seen.contains_key(&format!("tid-{:04}", MAX_SEEN_IB_THREADS + 4)));

        // Cap enforcement on watched_threads evicts oldest watched_at_ms first
        let mut watched = BTreeMap::new();
        for i in 0..(MAX_WATCHED_IB_THREADS + 3) {
            watched.insert(
                format!("wt-{i:03}"),
                WatchedIbThread {
                    board_id: "b1".to_string(),
                    slug: "tech".to_string(),
                    title: format!("Thread {i}"),
                    last_seen_replies: i as u32,
                    watched_at_ms: 5_000 + i as u64,
                    is_nsfw: false,
                },
            );
        }
        cap_watched_threads(&mut watched);
        assert_eq!(watched.len(), MAX_WATCHED_IB_THREADS);
        assert!(!watched.contains_key("wt-000"));
        assert!(watched.contains_key(&format!("wt-{:03}", MAX_WATCHED_IB_THREADS + 2)));
    }

    #[test]
    fn author_identity_mode_and_content_toggles_roundtrip_safely() {
        let legacy: LocalIbPrefs = freenet_stdlib::prelude::serde_json::from_str("{}").unwrap();
        assert_eq!(legacy.author_identity_mode, IbAuthorIdentityMode::Persistent);
        assert!(!legacy.show_spicy);
        assert!(!legacy.show_nsfw);
        assert!(!legacy.media_show_nsfw);
        assert!(!legacy.unblur_nsfw_in_nsfw_boards);
        assert_eq!(
            legacy.popular_threads_filter,
            IbPopularThreadsFilter::WorksafeOnly
        );

        let custom = LocalIbPrefs {
            author_identity_mode: IbAuthorIdentityMode::SessionOnly,
            show_spicy: true,
            show_nsfw: true,
            media_show_nsfw: true,
            unblur_nsfw_in_nsfw_boards: true,
            popular_threads_filter: IbPopularThreadsFilter::NsfwOnly,
            ..Default::default()
        };
        let encoded = freenet_stdlib::prelude::serde_json::to_vec(&custom).unwrap();
        let decoded: LocalIbPrefs =
            freenet_stdlib::prelude::serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.author_identity_mode, IbAuthorIdentityMode::SessionOnly);
        assert!(decoded.show_spicy);
        assert!(decoded.show_nsfw);
        assert!(decoded.media_show_nsfw);
        assert!(decoded.unblur_nsfw_in_nsfw_boards);
        assert_eq!(
            decoded.popular_threads_filter,
            IbPopularThreadsFilter::NsfwOnly
        );
    }

    #[test]
    fn ib_board_notify_modes_and_deduplicated_unread_counts_work() {
        let board_inst = [0x77u8; 32];
        let board_b58 = bs58::encode(board_inst).into_string();
        let mut prefs = LocalIbPrefs::default();

        // Owner/Safety Mod defaults to AllPosts; non-presidio defaults to Off.
        assert_eq!(
            effective_ib_board_notify_mode(&prefs, board_inst, true),
            IbBoardNotificationMode::AllPosts
        );
        assert_eq!(
            effective_ib_board_notify_mode(&prefs, board_inst, false),
            IbBoardNotificationMode::Off
        );

        // Explicit override takes precedence and roundtrips via JSON.
        prefs
            .board_notify_modes
            .insert(board_b58.clone(), IbBoardNotificationMode::ReportsOnly);
        prefs.board_last_seen_activity.insert(board_b58.clone(), 1_000);
        let bytes = freenet_stdlib::prelude::serde_json::to_vec(&prefs).unwrap();
        let decoded: LocalIbPrefs =
            freenet_stdlib::prelude::serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            effective_ib_board_notify_mode(&decoded, board_inst, true),
            IbBoardNotificationMode::ReportsOnly
        );
        assert_eq!(decoded.board_last_seen_activity.get(&board_b58), Some(&1_000));
    }

    #[test]
    fn favorite_imageboard_label_falls_back_to_persisted_slug_on_cold_reload() {
        let board_inst = [0x88u8; 32];
        let board_b58 = bs58::encode(board_inst).into_string();
        let empty_boards: HashMap<[u8; 32], IbBoardStateV1> = HashMap::new();
        let empty_dir = IbDirectoryStateV1::default();

        // 1. Falls back to `known_boards[id].slug` when RAM caches are empty (F5 on #/explore).
        let mut prefs = LocalIbPrefs::default();
        prefs.known_boards.insert(
            board_b58.clone(),
            LocalIbBoardRecord {
                board_instance: board_inst,
                owner_founding: [0x11u8; 32],
                salt: [0x22u8; 16],
                fork_of: None,
                owner_seed: None,
                safety_mod_seed: None,
                slug: Some("freenet".to_string()),
            },
        );
        assert_eq!(
            resolve_ib_board_display_label(&prefs, &empty_boards, &empty_dir, &board_b58),
            Some("/freenet/".to_string())
        );

        // 2. `board_slugs` takes precedence over `known_boards`, and `aliases` overrides both.
        prefs.board_slugs.insert(board_b58.clone(), "tech".to_string());
        assert_eq!(
            resolve_ib_board_display_label(&prefs, &empty_boards, &empty_dir, &board_b58),
            Some("/tech/".to_string())
        );
        prefs.aliases.insert(board_b58.clone(), "My Tech".to_string());
        assert_eq!(
            resolve_ib_board_display_label(&prefs, &empty_boards, &empty_dir, &board_b58),
            Some("My Tech".to_string())
        );
    }

    #[test]
    fn presidio_auto_renew_and_canary_due_soon_enforce_safety_invariants() {
        let day = 86_400_000u64;
        let hb = 1_700_000_000_000u64;
        // 14-day window:
        // Day 5: neither expired nor due soon
        assert!(!is_ib_canary_expired(hb, 14, hb + 5 * day));
        assert!(!is_ib_canary_due_soon(hb, 14, hb + 5 * day));
        // Day 12 (2 days left <= 3d): due soon, not expired
        assert!(!is_ib_canary_expired(hb, 14, hb + 12 * day));
        assert!(is_ib_canary_due_soon(hb, 14, hb + 12 * day));
        // Day 15: expired, not "due soon"
        assert!(is_ib_canary_expired(hb, 14, hb + 15 * day));
        assert!(!is_ib_canary_due_soon(hb, 14, hb + 15 * day));

        // Day 3 (< half window = 7d): skip auto-renew
        assert!(!should_auto_renew_presidio_from_flags(
            hb,
            14,
            true,
            true,
            false,
            false,
            false,
            hb + 3 * day
        ));
        // Day 8 (>= half window, clean board): auto-renew allowed for Owner/Mod
        assert!(should_auto_renew_presidio_from_flags(
            hb,
            14,
            true,
            true,
            false,
            false,
            false,
            hb + 8 * day
        ));
        // Pending reports, frozen/quarantined, stepped down, disabled, non-presidio, or overdue -> NEVER auto-renew
        assert!(!should_auto_renew_presidio_from_flags(hb, 14, true, true, false, false, true, hb + 8 * day));
        assert!(!should_auto_renew_presidio_from_flags(hb, 14, true, true, false, true, false, hb + 8 * day));
        assert!(!should_auto_renew_presidio_from_flags(hb, 14, true, true, true, false, false, hb + 8 * day));
        assert!(!should_auto_renew_presidio_from_flags(hb, 14, true, false, false, false, false, hb + 8 * day));
        assert!(!should_auto_renew_presidio_from_flags(hb, 14, false, true, false, false, false, hb + 8 * day));
        assert!(!should_auto_renew_presidio_from_flags(hb, 14, true, true, false, false, false, hb + 15 * day));
    }

    #[test]
    fn ib_prefs_delegate_writes_defer_before_load_and_preserve_dir_layout() {
        assert!(should_defer_ib_prefs_delegate_write(false));
        assert!(!should_defer_ib_prefs_delegate_write(true));

        let mut prefs = LocalIbPrefs::default();
        assert_eq!(prefs.dir_layout, IbDirLayout::Compact);
        prefs.dir_layout = IbDirLayout::Detailed;
        let encoded = freenet_stdlib::prelude::serde_json::to_vec(&prefs).unwrap();
        let decoded: LocalIbPrefs =
            freenet_stdlib::prelude::serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.dir_layout, IbDirLayout::Detailed);
    }
}
