//! Lazy backward-probe and fail-closed carry-forward for Fora's 12 migratable
//! contracts — 8 forum-family contracts plus 4 standalone contracts (`vault`,
//! `dm`, `dm_inbox`, `directory`) — across compatible WASM upgrades (inspired
//! by River / `freenet-migrate`).
//!
//! Scalability safeguards built in:
//! 1. **Zero-cost dormant mode:** when `legacy_contracts.toml` has no historical
//!    entries for a contract kind (or no probes are in flight), every hook
//!    returns immediately via a slice/atomic check with zero allocations and
//!    zero network traffic.
//! 2. **Per-board generation hint:** boards created on the current WASM (or
//!    whose sections all match the current `section_contract` hash) are marked
//!    `FreshCurrent` and perform **zero** child backward probes. Boards
//!    recovered from a legacy generation (or carrying a legacy `SectionV1.contract`
//!    ID) record that exact version hint so child contracts probe it first.
//! 3. **Bounded window:** automatic probing checks at most
//!    `MAX_AUTO_PROBE_GENERATIONS` recent historical generations per kind.
//! 4. **Session negative-cache + concurrency cap:** exhausted targets are never
//!    re-probed in the same session, and at most `MAX_CONCURRENT_PROBES` legacy
//!    probes run concurrently so empty shard buckets cannot flood the node.

#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_from_code_hash, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::logger::tracing::{debug, info, warn};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, Parameters, WrappedContract, WrappedState,
};
use fora_core::board_state::activity::{ActivityParametersV1, ActivityStateV1};
use fora_core::board_state::member_shards::{MemberShardParametersV1, MemberShardStateV1};
use fora_core::board_state::profiles::{ProfileShardParametersV1, ProfileStateV1};
use fora_core::board_state::report_feed::{ModerationParametersV1, ReportFeedStateV1};
use fora_core::board_state::secret_shards::{SecretShardParametersV1, SecretShardStateV1};
use fora_core::board_state::section_pages::SectionPageStateV1;
use fora_core::board_state::sections::SectionParametersV1;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1};
use fora_core::crypto::KeySetId;
use fora_core::dm_inbox::{DmInboxParametersV1, DmInboxStateV1};
use fora_directory_core::{DirectoryParametersV1, DirectoryStateV1};
use fora_dm_core::{DmParamsV1, DmStateV1};
use fora_topic_core::{TopicPageStateV1, TopicParamsV1, TopicStateV1};
use fora_vault_core::{VaultContractStateV1, VaultParametersV1};
use futures::channel::oneshot;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

pub mod deep_migrate;
pub use deep_migrate::{
    cancel_deep_migration, start_forum_deep_migration, DeepMigrationPhase, DEEP_MIGRATION_STATE,
};

include!(concat!(env!("OUT_DIR"), "/legacy_contracts.rs"));

/// Maximum number of historical contract generations probed automatically per
/// `NotFound` target (newest-first).
pub const MAX_AUTO_PROBE_GENERATIONS: usize = 5;

/// Cap on simultaneous in-flight legacy backward probes to prevent bursts on
/// empty shard scans.
pub const MAX_CONCURRENT_PROBES: usize = 3;

/// Evict silent/stalled legacy probe GETs after 12s so `ACTIVE_TARGETS` slots
/// and the `Migrating…` chip never linger on unreachable/non-existent legacy contracts.
const PROBE_TIMEOUT_MS: i64 = 12_000;

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractKind {
    Board,
    Section,
    Topic,
    Member,
    Profile,
    Secret,
    Moderation,
    Activity,
    Vault,
    Dm,
    DmInbox,
    Directory,
}

impl ContractKind {
    pub const FORUM_ALL: [Self; 8] = [
        Self::Board,
        Self::Section,
        Self::Topic,
        Self::Member,
        Self::Profile,
        Self::Secret,
        Self::Moderation,
        Self::Activity,
    ];

    #[cfg(test)]
    pub const STANDALONE_ALL: [Self; 4] = [
        Self::Vault,
        Self::Dm,
        Self::DmInbox,
        Self::Directory,
    ];

    pub const fn wasm_asset(self) -> WasmAsset {
        match self {
            Self::Board => WasmAsset::BoardContract,
            Self::Section => WasmAsset::SectionContract,
            Self::Topic => WasmAsset::TopicContract,
            Self::Member => WasmAsset::MemberContract,
            Self::Profile => WasmAsset::ProfileContract,
            Self::Secret => WasmAsset::SecretContract,
            Self::Moderation => WasmAsset::ModerationContract,
            Self::Activity => WasmAsset::ActivityContract,
            Self::Vault => WasmAsset::VaultContract,
            Self::Dm => WasmAsset::DmContract,
            Self::DmInbox => WasmAsset::DmInboxContract,
            Self::Directory => WasmAsset::DirectoryContract,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Board => "board",
            Self::Section => "section",
            Self::Topic => "topic",
            Self::Member => "member",
            Self::Profile => "profile",
            Self::Secret => "secret",
            Self::Moderation => "moderation",
            Self::Activity => "activity",
            Self::Vault => "vault",
            Self::Dm => "dm",
            Self::DmInbox => "dm_inbox",
            Self::Directory => "directory",
        }
    }

    pub fn raw_legacy_entries(self) -> &'static [LegacyContractGen] {
        match self {
            Self::Board => LEGACY_BOARD_CONTRACTS,
            Self::Section => LEGACY_SECTION_CONTRACTS,
            Self::Topic => LEGACY_TOPIC_CONTRACTS,
            Self::Member => LEGACY_MEMBER_CONTRACTS,
            Self::Profile => LEGACY_PROFILE_CONTRACTS,
            Self::Secret => LEGACY_SECRET_CONTRACTS,
            Self::Moderation => LEGACY_MODERATION_CONTRACTS,
            Self::Activity => LEGACY_ACTIVITY_CONTRACTS,
            Self::Vault => LEGACY_VAULT_CONTRACTS,
            Self::Dm => LEGACY_DM_CONTRACTS,
            Self::DmInbox => LEGACY_DM_INBOX_CONTRACTS,
            Self::Directory => LEGACY_DIRECTORY_CONTRACTS,
        }
    }

    pub fn has_legacy_generations(self) -> bool {
        let current = self.wasm_asset().code_hash_bytes();
        self.raw_legacy_entries()
            .iter()
            .any(|g| g.code_hash != current)
    }

    /// True when this contract kind has at least one historical generation whose
    /// version did NOT also change `section_contract`. Used so a board whose
    /// sections already match the current `section_contract` still probes child
    /// kinds that upgraded independently.
    fn has_independent_legacy_generation(self) -> bool {
        if self == Self::Section {
            return false;
        }
        let current = self.wasm_asset().code_hash_bytes();
        let section_current = Self::Section.wasm_asset().code_hash_bytes();
        let section_versions: HashSet<&str> = Self::Section
            .raw_legacy_entries()
            .iter()
            .filter(|g| g.code_hash != section_current)
            .map(|g| g.version)
            .collect();
        self.raw_legacy_entries()
            .iter()
            .any(|g| g.code_hash != current && !section_versions.contains(g.version))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoardMigrationState {
    /// Board was created locally on this exact WASM build: skip all child
    /// backward probing entirely.
    FreshCurrent,
    /// Board loaded from the network has sections whose contract IDs all match
    /// the current `section_contract`: skip `Section` probing, and skip other
    /// kinds unless they have an independent legacy generation without a
    /// corresponding `Section` upgrade.
    SectionsCurrent,
    /// Board root (or at least one section) originated from a previous WASM
    /// generation; child contracts should probe this version first on `NotFound`.
    MigratedFrom(&'static str),
    /// Board may contain unmigrated child contracts, but exact source version is
    /// not pinned yet.
    LegacyUnknown,
}

#[derive(Clone)]
struct ActiveProbe {
    kind: ContractKind,
    owner: Option<KeySetId>,
    current_key: ContractKey,
    params_bytes: Vec<u8>,
    /// Remaining candidate generations to try (popped from the front).
    remaining: Vec<LegacyContractGen>,
    /// The generation currently in flight.
    active_gen: LegacyContractGen,
    /// Timestamp (ms) when the current legacy GET was dispatched.
    started_at_ms: i64,
}

/// Result returned when a legacy backward probe successfully verified and
/// re-PUT a historical contract state onto its current contract key.
pub struct CarriedForwardState {
    pub current_key: ContractKey,
    pub state_bytes: Vec<u8>,
}

static ACTIVE_PROBE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Reactive summary of in-flight legacy contract carry-forward migrations so
/// Explore, Forum views, and the global top banner can show clear progress
/// instead of flashing empty states after a planned contract upgrade.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContractMigrationProgress {
    pub total_active: usize,
    pub directory_active: bool,
}

pub static CONTRACT_MIGRATION_PROGRESS: dioxus::prelude::GlobalSignal<ContractMigrationProgress> =
    dioxus::prelude::Global::new(ContractMigrationProgress::default);

fn is_user_visible_migration_kind(kind: ContractKind) -> bool {
    matches!(
        kind,
        ContractKind::Directory | ContractKind::Board | ContractKind::Section | ContractKind::Topic
    )
}

fn compute_migration_progress() -> ContractMigrationProgress {
    let Ok(active) = ACTIVE_TARGETS.lock() else {
        return ContractMigrationProgress::default();
    };
    let total_active = active
        .iter()
        .filter(|(kind, _)| is_user_visible_migration_kind(*kind))
        .count();
    let directory_active = active
        .iter()
        .any(|(kind, _)| *kind == ContractKind::Directory);
    ContractMigrationProgress {
        total_active,
        directory_active,
    }
}

fn sync_migration_progress_signal() {
    let progress = compute_migration_progress();
    #[cfg(target_arch = "wasm32")]
    {
        crate::util::defer(move || {
            let mut slot = CONTRACT_MIGRATION_PROGRESS.write();
            if *slot != progress {
                *slot = progress;
            }
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = progress;
    }
}

/// Non-reactive check for whether a legacy Public Directory carry-forward
/// probe is currently in flight.
pub fn is_directory_migration_active_peek() -> bool {
    compute_migration_progress().directory_active
}

/// Reactive check for whether a legacy Public Directory carry-forward probe
/// is currently in flight.
pub fn is_directory_migration_active() -> bool {
    use dioxus::prelude::ReadableExt;
    CONTRACT_MIGRATION_PROGRESS.read().directory_active || is_directory_migration_active_peek()
}

static BOARD_MIGRATION_HINTS: LazyLock<Mutex<BTreeMap<KeySetId, BoardMigrationState>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Active probes indexed by the **legacy** `ContractInstanceId` currently being
/// fetched from Freenet.
static IN_FLIGHT_PROBES: LazyLock<Mutex<HashMap<ContractInstanceId, ActiveProbe>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Targets currently being probed, indexed by `(kind, current_instance_id)`, to
/// avoid spawning duplicate probes for the same contract.
static ACTIVE_TARGETS: LazyLock<Mutex<HashSet<(ContractKind, ContractInstanceId)>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Session negative cache: `(kind, current_instance_id)` pairs that already
/// exhausted their legacy generation window (or already carried forward).
static EXHAUSTED_PROBES: LazyLock<Mutex<HashSet<(ContractKind, ContractInstanceId)>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Current contract IDs that were just carried forward via `Put { subscribe: false }`
/// and must issue an explicit `ContractRequest::Subscribe` as soon as their
/// `PutResponse` confirms the node cached the contract.
static PENDING_CARRY_FORWARD_SUBSCRIPTIONS: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Maximum number of recent topics gently pre-migrated in the background per
/// board after a contract upgrade, avoiding heavy bursts on very large forums.
const PREMIGRATE_RECENT_TOPIC_LIMIT: usize = 15;

/// Boards whose recent-topic background pre-migration has already started or
/// completed in this session.
static PREMIGRATED_BOARDS: LazyLock<Mutex<HashSet<KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Active recent-topic pre-migration progress `(done, total)` per board.
static PREMIGRATING_PROGRESS: LazyLock<Mutex<BTreeMap<KeySetId, (usize, usize)>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// User-facing migration status for a board, rendered in `BoardSyncChip`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardMigrationStatus {
    /// One or more legacy backward probes are currently in flight for this board,
    /// carrying the primary contract kind being probed (for tooltip diagnostics).
    ActiveProbes { count: usize, kind: ContractKind },
    /// Gentle background pre-migration of recent topics is in progress.
    Premigrating { done: usize, total: usize },
}

struct DeepWaiter {
    tx: oneshot::Sender<Option<Vec<u8>>>,
    /// When true (legacy probe GET), swallow `GetResponse` so normal UI handlers
    /// never see an unknown legacy contract ID. When false (current key GET),
    /// clone the bytes for the deep walker and let normal UI handlers process it too.
    swallow_get: bool,
}

static ACTIVE_DEEP_WAITERS_COUNT: AtomicUsize = AtomicUsize::new(0);
static DEEP_WAITERS: LazyLock<Mutex<HashMap<ContractInstanceId, DeepWaiter>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn register_deep_waiter(
    id: ContractInstanceId,
    swallow_get: bool,
) -> oneshot::Receiver<Option<Vec<u8>>> {
    let (tx, rx) = oneshot::channel();
    if let Ok(mut waiters) = DEEP_WAITERS.lock() {
        waiters.insert(id, DeepWaiter { tx, swallow_get });
        ACTIVE_DEEP_WAITERS_COUNT.store(waiters.len(), Ordering::Release);
    }
    rx
}

pub(crate) fn cancel_deep_waiter(id: &ContractInstanceId) {
    if ACTIVE_DEEP_WAITERS_COUNT.load(Ordering::Relaxed) == 0 {
        return;
    }
    if let Ok(mut waiters) = DEEP_WAITERS.lock() {
        if waiters.remove(id).is_some() {
            ACTIVE_DEEP_WAITERS_COUNT.store(waiters.len(), Ordering::Release);
        }
    }
}

/// Ultra-fast atomic check at the top of `ResponseHandler::handle_api_response`
/// for explicit Deep Recovery GETs. Returns `true` when the response should be
/// swallowed (legacy probe response or `NotFound` for an active deep probe).
pub fn handle_deep_waiter_response(response: &ContractResponse) -> bool {
    if ACTIVE_DEEP_WAITERS_COUNT.load(Ordering::Relaxed) == 0 {
        return false;
    }
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let waiter = {
                let mut waiters = DEEP_WAITERS.lock().unwrap_or_else(|e| e.into_inner());
                let w = waiters.remove(key.id());
                ACTIVE_DEEP_WAITERS_COUNT.store(waiters.len(), Ordering::Release);
                w
            };
            if let Some(waiter) = waiter {
                let swallow = waiter.swallow_get;
                let _ = waiter.tx.send(Some(state.to_vec()));
                swallow
            } else {
                false
            }
        }
        ContractResponse::NotFound { instance_id } => {
            let waiter = {
                let mut waiters = DEEP_WAITERS.lock().unwrap_or_else(|e| e.into_inner());
                let w = waiters.remove(instance_id);
                ACTIVE_DEEP_WAITERS_COUNT.store(waiters.len(), Ordering::Release);
                w
            };
            if let Some(waiter) = waiter {
                let _ = waiter.tx.send(None);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

pub(crate) fn queue_carry_forward_subscription(id: ContractInstanceId) {
    if let Ok(mut pending) = PENDING_CARRY_FORWARD_SUBSCRIPTIONS.lock() {
        pending.insert(id);
    }
}

pub(crate) fn cancel_carry_forward_subscription(id: &ContractInstanceId) {
    if let Ok(mut pending) = PENDING_CARRY_FORWARD_SUBSCRIPTIONS.lock() {
        pending.remove(id);
    }
}

pub(crate) fn clear_exhausted_for_target(kind: ContractKind, current_id: ContractInstanceId) {
    if let Ok(mut exhausted) = EXHAUSTED_PROBES.lock() {
        exhausted.remove(&(kind, current_id));
    }
}

pub(crate) fn mark_target_exhausted(kind: ContractKind, current_id: ContractInstanceId) {
    if let Ok(mut exhausted) = EXHAUSTED_PROBES.lock() {
        exhausted.insert((kind, current_id));
    }
}

/// Count distinct historical version tags registered across the 8 forum-family
/// contract kinds in `legacy_contracts.toml` (excluding active current hashes).
pub fn total_legacy_forum_generations() -> usize {
    let mut versions = BTreeSet::new();
    for kind in ContractKind::FORUM_ALL {
        let current = kind.wasm_asset().code_hash_bytes();
        for gen in kind.raw_legacy_entries() {
            if gen.code_hash != current {
                versions.insert(gen.version);
            }
        }
    }
    versions.len()
}

/// Sweep any in-flight legacy probes older than `PROBE_TIMEOUT_MS` so dropped
/// GETs cannot permanently occupy the `MAX_CONCURRENT_PROBES` budget.
fn sweep_expired_probes(now: i64) {
    if ACTIVE_PROBE_COUNT.load(Ordering::Relaxed) == 0 {
        return;
    }
    let mut expired_targets = Vec::new();
    if let Ok(mut probes) = IN_FLIGHT_PROBES.lock() {
        probes.retain(|_, probe| {
            let expired = now.saturating_sub(probe.started_at_ms) >= PROBE_TIMEOUT_MS;
            if expired {
                expired_targets.push((probe.kind, *probe.current_key.id()));
            }
            !expired
        });
        ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
    }
    if !expired_targets.is_empty() {
        let mut expired_directory = false;
        if let Ok(mut active) = ACTIVE_TARGETS.lock() {
            for target in &expired_targets {
                active.remove(target);
                if target.0 == ContractKind::Directory {
                    expired_directory = true;
                }
            }
        }
        sync_migration_progress_signal();
        if expired_directory {
            #[cfg(target_arch = "wasm32")]
            crate::util::defer(|| {
                crate::components::app::directory_contract::handle_directory_not_found();
            });
        }
        // Negative-cache expired targets for the rest of the session so
        // non-existent legacy shards/sections cannot re-trigger a 30s probe
        // loop on every board update or settings save. Explicit Deep Migration
        // clears `EXHAUSTED_PROBES` before running.
        if let Ok(mut exhausted) = EXHAUSTED_PROBES.lock() {
            for target in expired_targets {
                if matches!(
                    target.0,
                    ContractKind::Board | ContractKind::Section | ContractKind::Topic
                ) {
                    info!(
                        "Legacy backward probe timed out after {}ms for {} ({}) — cached as exhausted",
                        PROBE_TIMEOUT_MS,
                        target.0.label(),
                        target.1
                    );
                }
                exhausted.insert(target);
            }
        }
    }
}

/// Clear all transient in-flight legacy probe state when the WebSocket
/// connection resets so `ACTIVE_TARGETS` (cap 3) never leaks across disconnects.
pub fn reset_on_disconnect() {
    if let Ok(mut probes) = IN_FLIGHT_PROBES.lock() {
        probes.clear();
    }
    ACTIVE_PROBE_COUNT.store(0, Ordering::Release);
    if let Ok(mut active) = ACTIVE_TARGETS.lock() {
        active.clear();
    }
    sync_migration_progress_signal();
    if let Ok(mut pending) = PENDING_CARRY_FORWARD_SUBSCRIPTIONS.lock() {
        pending.clear();
    }
    if let Ok(mut waiters) = DEEP_WAITERS.lock() {
        waiters.clear();
    }
    ACTIVE_DEEP_WAITERS_COUNT.store(0, Ordering::Release);
    if let Ok(mut prog) = PREMIGRATING_PROGRESS.lock() {
        prog.clear();
    }
    if let Ok(mut done) = PREMIGRATED_BOARDS.lock() {
        done.clear();
    }
    crate::components::app::profile_contract::notify_profile_fetch_state_changed();
}

/// Live legacy migration status for `owner` (used by `BoardSyncChip` and `TopicView`).
pub fn board_migration_status(owner: KeySetId) -> Option<BoardMigrationStatus> {
    if let Ok(prog) = PREMIGRATING_PROGRESS.lock() {
        if let Some(&(done, total)) = prog.get(&owner) {
            if total > 0 {
                return Some(BoardMigrationStatus::Premigrating { done, total });
            }
        }
    }
    if ACTIVE_PROBE_COUNT.load(Ordering::Relaxed) > 0 {
        sweep_expired_probes(now_ms());
        if let Ok(probes) = IN_FLIGHT_PROBES.lock() {
            // Only surface user-facing content migrations (board/section/topic)
            // in `BoardSyncChip`; speculative background probes for empty shards
            // (moderation, secret, member, profile, activity) stay silent.
            let mut count = 0usize;
            let mut primary_kind = None;
            for p in probes.values() {
                if p.owner == Some(owner)
                    && matches!(
                        p.kind,
                        ContractKind::Board | ContractKind::Section | ContractKind::Topic
                    )
                {
                    count += 1;
                    if primary_kind.is_none() {
                        primary_kind = Some(p.kind);
                    }
                }
            }
            if let (true, Some(kind)) = (count > 0, primary_kind) {
                return Some(BoardMigrationStatus::ActiveProbes { count, kind });
            }
        }
    }
    None
}

/// Gently pre-migrate up to `PREMIGRATE_RECENT_TOPIC_LIMIT` recent topics in
/// the background when a board originated from an older contract generation.
///
/// Processes one topic at a time with a short yield between items and stops
/// early if the user navigates away from the board, so very large forums never
/// flood the local Freenet node.
pub fn maybe_schedule_recent_topics_premigration(
    owner: KeySetId,
    recent_topic_ids: Vec<fora_core::board_state::message::MessageId>,
) {
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, recent_topic_ids);
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if recent_topic_ids.is_empty() || !ContractKind::Topic.has_legacy_generations() {
            return;
        }
        let is_legacy = matches!(
            board_migration_state(&owner),
            Some(BoardMigrationState::MigratedFrom(_)) | Some(BoardMigrationState::LegacyUnknown)
        );
        if !is_legacy {
            return;
        }

        // Deduplicate, cap to the most recent topics, and skip any already synced.
        let mut queue = Vec::new();
        let mut seen = HashSet::new();
        for tid in recent_topic_ids {
            if queue.len() >= PREMIGRATE_RECENT_TOPIC_LIMIT {
                break;
            }
            if seen.insert(tid) && !crate::components::app::topic_contract::is_topic_synced(owner, tid, 0) {
                queue.push(tid);
            }
        }
        if queue.is_empty() {
            return;
        }

        let claimed = PREMIGRATED_BOARDS
            .lock()
            .map(|mut set| set.insert(owner))
            .unwrap_or(false);
        if !claimed {
            return;
        }

        let total = queue.len();
        crate::util::safe_spawn_local(async move {
            use dioxus::prelude::ReadableExt;
            let mut completed_all = true;
            let mut showed_progress = false;
            for (idx, tid) in queue.into_iter().enumerate() {
                if crate::components::app::CURRENT_BOARD.peek().owner_key != Some(owner) {
                    completed_all = false;
                    break;
                }
                let mut needed_migration = false;
                if !crate::components::app::topic_contract::is_topic_synced(owner, tid, 0) {
                    if let Ok(cid) =
                        crate::components::app::topic_contract::load_topic(owner, tid, 0).await
                    {
                        // Give the node a brief window to either serve the current contract
                        // (fast path: already on v6, zero UI indicator) or start a single-topic
                        // legacy carry-forward probe.
                        for poll in 0..10 {
                            let delay_ms = if poll == 0 { 150 } else { 300 };
                            crate::util::sleep(std::time::Duration::from_millis(delay_ms)).await;
                            if crate::components::app::topic_contract::is_topic_synced(
                                owner, tid, 0,
                            ) {
                                break;
                            }
                            if is_probe_active(ContractKind::Topic, cid) {
                                needed_migration = true;
                                if !showed_progress {
                                    showed_progress = true;
                                    if let Ok(mut prog) = PREMIGRATING_PROGRESS.lock() {
                                        prog.insert(owner, (idx, total));
                                    }
                                }
                            } else if poll >= 2
                                && crate::components::app::CURRENT_BOARD.peek().owner_key
                                    != Some(owner)
                            {
                                break;
                            }
                        }
                    }
                }
                if showed_progress {
                    if let Ok(mut prog) = PREMIGRATING_PROGRESS.lock() {
                        prog.insert(owner, (idx + 1, total));
                    }
                }
                if needed_migration {
                    crate::util::sleep(std::time::Duration::from_millis(450)).await;
                } else {
                    crate::util::sleep(std::time::Duration::from_millis(40)).await;
                }
            }
            if let Ok(mut prog) = PREMIGRATING_PROGRESS.lock() {
                prog.remove(&owner);
            }
            if !completed_all {
                if let Ok(mut set) = PREMIGRATED_BOARDS.lock() {
                    set.remove(&owner);
                }
            }
        });
    }
}

/// True while a legacy backward probe for `(kind, current_id)` is in flight.
pub fn is_probe_active(kind: ContractKind, current_id: ContractInstanceId) -> bool {
    sweep_expired_probes(now_ms());
    ACTIVE_TARGETS
        .lock()
        .map(|active| active.contains(&(kind, current_id)))
        .unwrap_or(false)
}

/// Allow a manual Retry to re-attempt legacy probes for a single contract target.
pub fn clear_exhausted_probe(kind: ContractKind, current_id: ContractInstanceId) {
    if let Ok(mut exhausted) = EXHAUSTED_PROBES.lock() {
        exhausted.remove(&(kind, current_id));
    }
}

/// True when `recorded` matches the section contract instance ID for `(owner, section, page 0)`
/// derived from any known historical entry in `LEGACY_SECTION_CONTRACTS`.
pub fn is_known_legacy_section_contract(
    owner: KeySetId,
    section: fora_core::board_state::sections::SectionId,
    recorded: ContractInstanceId,
) -> bool {
    let legacy_sections = ContractKind::Section.raw_legacy_entries();
    if legacy_sections.is_empty() {
        return false;
    }
    let current_section_hash = ContractKind::Section.wasm_asset().code_hash_bytes();
    let params = SectionParametersV1 {
        owner,
        section,
        page: 0,
    };
    let params_bytes = to_cbor_vec(&params);
    legacy_sections.iter().any(|gen| {
        gen.code_hash != current_section_hash
            && *contract_key_from_code_hash(gen.code_hash, &params_bytes).id() == recorded
    })
}

/// If `response` is a `PutResponse` for a contract just carried forward onto its
/// current key, send `ContractRequest::Subscribe` so live updates stream for all
/// 8 contract families (board + 7 child contracts).
pub async fn maybe_subscribe_on_put_response(response: &ContractResponse) {
    #[cfg(feature = "no-sync")]
    {
        let _ = response;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let ContractResponse::PutResponse { key } = response else {
            return;
        };
        let instance_id = *key.id();
        let should_subscribe = PENDING_CARRY_FORWARD_SUBSCRIPTIONS
            .lock()
            .map(|mut set| set.remove(&instance_id))
            .unwrap_or(false);
        if should_subscribe {
            if let Err(err) = send_client_request(ClientRequest::ContractOp(
                ContractRequest::Subscribe {
                    key: instance_id,
                    summary: None,
                },
            ))
            .await
            {
                warn!(
                    "Failed to subscribe to carried-forward contract {}: {}",
                    instance_id, err
                );
            } else {
                info!(
                    "Sent Subscribe for carried-forward contract {}",
                    instance_id
                );
            }
        }
    }
}

/// Handle a text `HostError("contract <id> not found")` that matches an
/// in-flight legacy probe GET, advancing or finishing the probe so
/// `ACTIVE_TARGETS` never leaks.
pub async fn handle_host_error_not_found(contract_id_str: &str) -> bool {
    if ACTIVE_DEEP_WAITERS_COUNT.load(Ordering::Relaxed) > 0 {
        let deep_waiter = {
            let mut waiters = DEEP_WAITERS.lock().unwrap_or_else(|e| e.into_inner());
            let found_key = waiters
                .keys()
                .copied()
                .find(|id| id.to_string() == contract_id_str);
            if let Some(id) = found_key {
                let w = waiters.remove(&id);
                ACTIVE_DEEP_WAITERS_COUNT.store(waiters.len(), Ordering::Release);
                w
            } else {
                None
            }
        };
        if let Some(waiter) = deep_waiter {
            let _ = waiter.tx.send(None);
            return true;
        }
    }
    if ACTIVE_PROBE_COUNT.load(Ordering::Relaxed) == 0 {
        return false;
    }
    sweep_expired_probes(now_ms());
    let matched = {
        let mut probes = IN_FLIGHT_PROBES.lock().unwrap_or_else(|e| e.into_inner());
        let found_key = probes
            .keys()
            .copied()
            .find(|id| id.to_string() == contract_id_str);
        if let Some(legacy_id) = found_key {
            let probe = probes.remove(&legacy_id);
            ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
            probe
        } else {
            None
        }
    };
    let Some(probe) = matched else {
        return false;
    };
    let target = (probe.kind, *probe.current_key.id());
    let _ = advance_or_finish_probe(probe, target).await;
    true
}

/// Build the ordered list of ALL historical generations to probe for `kind`
/// during manual Deep Recovery: filters out `current_code_hash`, prioritizes
/// `hint_version` if present, newest-first, with NO generation count cap.
pub fn build_deep_probe_order(
    entries: &[LegacyContractGen],
    current_code_hash: [u8; 32],
    hint_version: Option<&str>,
) -> Vec<LegacyContractGen> {
    let mut filtered: Vec<LegacyContractGen> = entries
        .iter()
        .rev()
        .copied()
        .filter(|g| g.code_hash != current_code_hash)
        .collect();

    if let Some(hint) = hint_version {
        if let Some(pos) = filtered.iter().position(|g| g.version == hint) {
            let preferred = filtered.remove(pos);
            filtered.insert(0, preferred);
        }
    }

    filtered
}

/// Build the ordered list of historical generations to probe for `kind`,
/// filtering out `current_code_hash`, prioritizing `hint_version` if present,
/// and capping to `MAX_AUTO_PROBE_GENERATIONS`.
pub fn build_probe_order(
    entries: &[LegacyContractGen],
    current_code_hash: [u8; 32],
    hint_version: Option<&str>,
) -> Vec<LegacyContractGen> {
    let mut filtered = build_deep_probe_order(entries, current_code_hash, hint_version);
    filtered.truncate(MAX_AUTO_PROBE_GENERATIONS);
    filtered
}

/// Mark a newly created local board as originating on the current WASM so its
/// child contracts never issue legacy backward probes.
pub fn mark_board_fresh(owner: KeySetId) {
    if let Ok(mut hints) = BOARD_MIGRATION_HINTS.lock() {
        hints.insert(owner, BoardMigrationState::FreshCurrent);
    }
}

/// Record that `owner`'s root board was carried forward from `version`.
pub fn mark_board_migrated_from(owner: KeySetId, version: &'static str) {
    if let Ok(mut hints) = BOARD_MIGRATION_HINTS.lock() {
        hints.insert(owner, BoardMigrationState::MigratedFrom(version));
    }
}

/// Inspect a loaded `ChatBoardStateV1`'s sections to determine whether this
/// board originated on a previous WASM generation (even when another peer
/// already carried forward the root `fora_contract`!).
///
/// - If any non-deleted section stores a `SectionV1.contract` matching one of
///   `LEGACY_SECTION_CONTRACTS`, immediately pin that exact version hint!
/// - If any non-deleted section stores a `SectionV1.contract` different from
///   the current `section_contract` ID, mark `LegacyUnknown` so children probe.
/// - If the board has sections and every one matches the current hash (and it
///   was not already marked migrated/fresh), mark `SectionsCurrent` so
///   `Section` skips probing while any child kind with an independent legacy
///   generation can still carry forward.
pub fn inspect_board_lineage(owner: KeySetId, board_state: &ChatBoardStateV1) {
    if !ContractKind::FORUM_ALL
        .iter()
        .any(|k| k.has_legacy_generations())
    {
        return;
    }

    let current_section_hash = ContractKind::Section.wasm_asset().code_hash_bytes();
    let legacy_sections = ContractKind::Section.raw_legacy_entries();

    let mut saw_any_section = false;
    let mut matched_legacy_version: Option<&'static str> = None;
    let mut saw_mismatched_section = false;

    for entry in &board_state.sections.sections {
        if entry.section.deleted || entry.section.is_group {
            continue;
        }
        let Some(stored_id) = entry.section.contract else {
            continue;
        };
        saw_any_section = true;
        let params = SectionParametersV1 {
            owner,
            section: entry.section.id,
            page: 0,
        };
        let params_bytes = to_cbor_vec(&params);
        let current_id = *contract_key_from_code_hash(current_section_hash, &params_bytes).id();
        if stored_id == current_id {
            continue;
        }
        saw_mismatched_section = true;
        for gen in legacy_sections.iter().rev() {
            if gen.code_hash == current_section_hash {
                continue;
            }
            let legacy_id = *contract_key_from_code_hash(gen.code_hash, &params_bytes).id();
            if stored_id == legacy_id {
                matched_legacy_version = Some(gen.version);
                break;
            }
        }
        if matched_legacy_version.is_some() {
            break;
        }
    }

    if let Ok(mut hints) = BOARD_MIGRATION_HINTS.lock() {
        if let Some(ver) = matched_legacy_version {
            hints.insert(owner, BoardMigrationState::MigratedFrom(ver));
        } else if saw_mismatched_section {
            hints
                .entry(owner)
                .or_insert(BoardMigrationState::LegacyUnknown);
        } else if saw_any_section {
            // Do not downgrade an explicit `FreshCurrent` or `MigratedFrom` hint.
            hints
                .entry(owner)
                .or_insert(BoardMigrationState::SectionsCurrent);
        }
    }
}

pub fn board_migration_state(owner: &KeySetId) -> Option<BoardMigrationState> {
    BOARD_MIGRATION_HINTS
        .lock()
        .ok()
        .and_then(|hints| hints.get(owner).cloned())
}

/// Decide whether a child contract of `owner` should run backward probing on
/// `NotFound`, returning `Some(optional_hint_version)` if probing is allowed.
pub fn should_probe_child(owner: &KeySetId, kind: ContractKind) -> Option<Option<&'static str>> {
    if !kind.has_legacy_generations() {
        return None;
    }
    match board_migration_state(owner) {
        Some(BoardMigrationState::FreshCurrent) => None,
        Some(BoardMigrationState::SectionsCurrent) => {
            if kind.has_independent_legacy_generation() {
                Some(None)
            } else {
                None
            }
        }
        Some(BoardMigrationState::MigratedFrom(ver)) => Some(Some(ver)),
        Some(BoardMigrationState::LegacyUnknown) => Some(None),
        // If we haven't seen a lineage classification yet (e.g. a board with no
        // sections yet loaded directly on current root), skip shard scans to
        // preserve zero-overhead on brand-new boards unless it's a section/topic
        // explicitly requested by the user or a shard kind upgraded independently.
        None => match kind {
            ContractKind::Board | ContractKind::Section | ContractKind::Topic => Some(None),
            ContractKind::Member
            | ContractKind::Profile
            | ContractKind::Secret
            | ContractKind::Moderation
            | ContractKind::Activity => {
                if kind.has_independent_legacy_generation() {
                    Some(None)
                } else {
                    None
                }
            }
            ContractKind::Vault
            | ContractKind::Dm
            | ContractKind::DmInbox
            | ContractKind::Directory => None,
        },
    }
}

/// Ultra-fast atomic check at the top of `ResponseHandler::handle_api_response`.
/// Returns `false` in ~1ns when no legacy probes are active.
pub fn is_legacy_probe_response(response: &ContractResponse) -> bool {
    if ACTIVE_PROBE_COUNT.load(Ordering::Relaxed) == 0 {
        return false;
    }
    sweep_expired_probes(now_ms());
    let id = match response {
        ContractResponse::GetResponse { key, .. } => key.id(),
        ContractResponse::NotFound { instance_id } => instance_id,
        _ => return false,
    };
    IN_FLIGHT_PROBES
        .lock()
        .map(|probes| probes.contains_key(id))
        .unwrap_or(false)
}

/// Start a lazy backward probe for a root `fora_contract` that returned
/// `NotFound` on the current contract key.
pub async fn maybe_start_board_probe(owner: KeySetId, current_id: ContractInstanceId) -> bool {
    if !ContractKind::Board.has_legacy_generations() {
        return false;
    }
    if matches!(
        board_migration_state(&owner),
        Some(BoardMigrationState::FreshCurrent)
    ) {
        return false;
    }
    let params = ChatBoardParametersV1 { owner };
    let params_bytes = to_cbor_vec(&params);
    start_probe_inner(ContractKind::Board, Some(owner), current_id, params_bytes, None).await
}

/// Start a lazy backward probe for any of the 7 child forum contract families
/// when a `GET` on the current contract key returns `NotFound`.
pub async fn maybe_start_child_probe(
    kind: ContractKind,
    owner: KeySetId,
    current_id: ContractInstanceId,
    params_bytes: Vec<u8>,
) -> bool {
    let Some(hint) = should_probe_child(&owner, kind) else {
        return false;
    };
    start_probe_inner(kind, Some(owner), current_id, params_bytes, hint).await
}

/// Start a lazy backward probe for any of the 4 standalone contract families
/// (`Vault`, `Dm`, `DmInbox`, `Directory`) when a `GET` on the current key
/// returns `NotFound`. Returns `false` immediately (zero allocations/network)
/// when `legacy_contracts.toml` has no historical entries for `kind`.
pub async fn maybe_start_standalone_probe(
    kind: ContractKind,
    current_id: ContractInstanceId,
    params_bytes: Vec<u8>,
) -> bool {
    if !kind.has_legacy_generations() {
        return false;
    }
    start_probe_inner(kind, None, current_id, params_bytes, None).await
}

async fn start_probe_inner(
    kind: ContractKind,
    owner: Option<KeySetId>,
    current_id: ContractInstanceId,
    params_bytes: Vec<u8>,
    hint: Option<&'static str>,
) -> bool {
    let now = now_ms();
    sweep_expired_probes(now);
    let current_code_hash = kind.wasm_asset().code_hash_bytes();
    let mut candidates = build_probe_order(kind.raw_legacy_entries(), current_code_hash, hint);
    if candidates.is_empty() {
        return false;
    }

    let target = (kind, current_id);
    {
        if EXHAUSTED_PROBES
            .lock()
            .map(|set| set.contains(&target))
            .unwrap_or(false)
        {
            return false;
        }
        let mut active = ACTIVE_TARGETS.lock().unwrap_or_else(|e| e.into_inner());
        if active.contains(&target) || active.len() >= MAX_CONCURRENT_PROBES {
            return false;
        }
        active.insert(target);
    }
    sync_migration_progress_signal();

    let first_gen = candidates.remove(0);
    let current_key = contract_key_from_code_hash(current_code_hash, &params_bytes);
    let legacy_key = contract_key_from_code_hash(first_gen.code_hash, &params_bytes);
    let legacy_id = *legacy_key.id();

    let probe = ActiveProbe {
        kind,
        owner,
        current_key,
        params_bytes,
        remaining: candidates,
        active_gen: first_gen,
        started_at_ms: now,
    };

    {
        let mut probes = IN_FLIGHT_PROBES.lock().unwrap_or_else(|e| e.into_inner());
        probes.insert(legacy_id, probe);
        ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
    }
    if kind == ContractKind::Profile {
        crate::components::app::profile_contract::notify_profile_fetch_state_changed();
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(std::time::Duration::from_millis(
                (PROBE_TIMEOUT_MS as u64).saturating_add(250),
            ))
            .await;
            crate::components::app::profile_contract::notify_profile_fetch_state_changed();
        });
    } else if is_user_visible_migration_kind(kind) {
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(std::time::Duration::from_millis(
                (PROBE_TIMEOUT_MS as u64).saturating_add(250),
            ))
            .await;
            sweep_expired_probes(now_ms());
        });
    }

    if matches!(
        kind,
        ContractKind::Board | ContractKind::Section | ContractKind::Topic
    ) {
        info!(
            "Starting legacy backward probe for {} ({}) at generation {} -> {}",
            kind.label(),
            current_id,
            first_gen.version,
            legacy_id
        );
    } else {
        debug!(
            "Starting legacy backward probe for {} ({}) at generation {} -> {}",
            kind.label(),
            current_id,
            first_gen.version,
            legacy_id
        );
    }

    if let Err(err) = send_legacy_get(legacy_id).await {
        warn!(
            "Failed to send legacy backward probe GET for {} ({}): {}",
            kind.label(),
            legacy_id,
            err
        );
        cleanup_probe(legacy_id, target, false);
        return false;
    }
    true
}

fn cleanup_probe(
    legacy_id: ContractInstanceId,
    target: (ContractKind, ContractInstanceId),
    mark_exhausted: bool,
) {
    if let Ok(mut probes) = IN_FLIGHT_PROBES.lock() {
        probes.remove(&legacy_id);
        ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
    }
    if let Ok(mut active) = ACTIVE_TARGETS.lock() {
        active.remove(&target);
    }
    sync_migration_progress_signal();
    if mark_exhausted {
        if let Ok(mut exhausted) = EXHAUSTED_PROBES.lock() {
            exhausted.insert(target);
        }
    }
    if target.0 == ContractKind::Profile {
        crate::components::app::profile_contract::notify_profile_fetch_state_changed();
    }
}

pub(crate) async fn send_legacy_get(instance_id: ContractInstanceId) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = instance_id;
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: instance_id,
            return_contract_code: false,
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|e| format!("{e}"))
    }
}

/// Handle a `GetResponse` or `NotFound` belonging to an active legacy probe.
///
/// If a legacy state is found and passes fail-closed verification against the
/// current contract rules, it is re-PUT under the current contract key and
/// returned as `Some(CarriedForwardState)` so the caller can feed it straight
/// into the normal response handler.
pub async fn handle_probe_response(response: ContractResponse) -> Option<CarriedForwardState> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let legacy_id = *key.id();
            let probe = {
                let mut probes = IN_FLIGHT_PROBES.lock().unwrap_or_else(|e| e.into_inner());
                let p = probes.remove(&legacy_id);
                ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
                p
            }?;
            let target = (probe.kind, *probe.current_key.id());
            let state_bytes = state.to_vec();

            if state_bytes.is_empty() {
                return advance_or_finish_probe(probe, target).await;
            }

            match verify_carry_forward_state(probe.kind, &probe.params_bytes, &state_bytes) {
                Ok(()) => {
                    info!(
                        "Carry-forward verified {} from generation {} ({} bytes) -> re-PUT onto {}",
                        probe.kind.label(),
                        probe.active_gen.version,
                        state_bytes.len(),
                        probe.current_key.id()
                    );
                    if probe.kind == ContractKind::Board {
                        if let Some(owner) = probe.owner {
                            mark_board_migrated_from(owner, probe.active_gen.version);
                        }
                    }
                    // Free the active probe slot now, but only record `target` in
                    // `EXHAUSTED_PROBES` after the carry-forward PUT succeeds so a
                    // transient send failure can be retried later in the session.
                    cleanup_probe(legacy_id, target, false);

                    // Record pending subscription BEFORE sending the PUT so
                    // `maybe_subscribe_on_put_response` subscribes as soon as
                    // Freenet confirms the carry-forward PUT.
                    if let Ok(mut pending) = PENDING_CARRY_FORWARD_SUBSCRIPTIONS.lock() {
                        pending.insert(*probe.current_key.id());
                    }

                    match put_carried_forward_state(
                        probe.kind,
                        &probe.params_bytes,
                        state_bytes.clone(),
                    )
                    .await
                    {
                        Ok(()) => {
                            if let Ok(mut exhausted) = EXHAUSTED_PROBES.lock() {
                                exhausted.insert(target);
                            }
                        }
                        Err(err) => {
                            if let Ok(mut pending) = PENDING_CARRY_FORWARD_SUBSCRIPTIONS.lock() {
                                pending.remove(probe.current_key.id());
                            }
                            warn!(
                                "Carry-forward re-PUT failed for {} ({}): {}",
                                probe.kind.label(),
                                probe.current_key.id(),
                                err
                            );
                        }
                    }

                    Some(CarriedForwardState {
                        current_key: probe.current_key,
                        state_bytes,
                    })
                }
                Err(err) => {
                    warn!(
                        "Carry-forward rejected legacy {} state from {} (fail-closed): {}",
                        probe.kind.label(),
                        probe.active_gen.version,
                        err
                    );
                    advance_or_finish_probe(probe, target).await
                }
            }
        }
        ContractResponse::NotFound { instance_id } => {
            let probe = {
                let mut probes = IN_FLIGHT_PROBES.lock().unwrap_or_else(|e| e.into_inner());
                let p = probes.remove(&instance_id);
                ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
                p
            }?;
            let target = (probe.kind, *probe.current_key.id());
            advance_or_finish_probe(probe, target).await
        }
        _ => None,
    }
}

async fn advance_or_finish_probe(
    mut probe: ActiveProbe,
    target: (ContractKind, ContractInstanceId),
) -> Option<CarriedForwardState> {
    if probe.remaining.is_empty() {
        if matches!(
            probe.kind,
            ContractKind::Board | ContractKind::Section | ContractKind::Topic
        ) {
            info!(
                "Legacy backward probe exhausted (not found) for {} ({})",
                probe.kind.label(),
                probe.current_key.id()
            );
        } else {
            debug!(
                "Legacy backward probe exhausted for {} ({})",
                probe.kind.label(),
                probe.current_key.id()
            );
        }
        cleanup_probe(*probe.current_key.id(), target, true);
        match probe.kind {
            ContractKind::Vault => {
                crate::components::app::vault_contract::notify_vault_get_not_found();
            }
            ContractKind::Directory => {
                crate::util::defer(|| {
                    crate::components::app::directory_contract::handle_directory_not_found();
                });
            }
            ContractKind::Member => {
                crate::components::app::member_contract::on_legacy_probe_exhausted(
                    &probe.params_bytes,
                );
            }
            ContractKind::Profile => {
                crate::components::app::profile_contract::on_legacy_probe_exhausted(
                    &probe.params_bytes,
                );
            }
            ContractKind::Secret => {
                crate::components::app::secret_contract::on_legacy_probe_exhausted(
                    &probe.params_bytes,
                );
            }
            _ => {}
        }
        return None;
    }

    let next_gen = probe.remaining.remove(0);
    let legacy_key = contract_key_from_code_hash(next_gen.code_hash, &probe.params_bytes);
    let legacy_id = *legacy_key.id();
    probe.active_gen = next_gen;
    probe.started_at_ms = now_ms();

    {
        let mut probes = IN_FLIGHT_PROBES.lock().unwrap_or_else(|e| e.into_inner());
        probes.insert(legacy_id, probe);
        ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
    }
    if target.0 == ContractKind::Profile {
        crate::components::app::profile_contract::notify_profile_fetch_state_changed();
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(std::time::Duration::from_millis(
                (PROBE_TIMEOUT_MS as u64).saturating_add(250),
            ))
            .await;
            crate::components::app::profile_contract::notify_profile_fetch_state_changed();
        });
    }

    if let Err(err) = send_legacy_get(legacy_id).await {
        warn!(
            "Failed to advance legacy probe GET for {} ({}): {}",
            target.0.label(),
            legacy_id,
            err
        );
        cleanup_probe(legacy_id, target, false);
    }
    None
}

pub(crate) async fn put_carried_forward_state(
    kind: ContractKind,
    params_bytes: &[u8],
    state_bytes: Vec<u8>,
) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = (kind, params_bytes, state_bytes);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let code = load_contract_code(kind.wasm_asset()).await?;
        let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code,
            Parameters::from(params_bytes.to_vec()),
        )));
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(state_bytes),
            related_contracts: Default::default(),
            // Never use subscribe:true on PUT (avoids Freenet put+subscribe
            // timeout; the normal response handler handles Subscribe).
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|e| format!("{e}"))
    }
}

/// Fail-closed verification gate: decode raw CBOR bytes recovered from a legacy
/// contract generation and verify them strictly against the CURRENT contract
/// rules before carrying them forward onto the current contract key.
pub fn verify_carry_forward_state(
    kind: ContractKind,
    params_bytes: &[u8],
    state_bytes: &[u8],
) -> Result<(), String> {
    if state_bytes.is_empty() {
        return Err("legacy state is empty".to_string());
    }
    match kind {
        ContractKind::Board => {
            let params: ChatBoardParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode board params: {e}"))?;
            let state: ChatBoardStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode board state: {e}"))?;
            state.verify_slim_root()?;
            state.verify_with_section(&params, None)
        }
        ContractKind::Section => {
            let params: SectionParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode section params: {e}"))?;
            let state: SectionPageStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode section state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::Topic => {
            let params: TopicParamsV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode topic params: {e}"))?;
            if params.part == 0 {
                let state: TopicStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                    .map_err(|e| format!("decode topic head state: {e}"))?;
                state.verify(&params)
            } else {
                let state: TopicPageStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                    .map_err(|e| format!("decode topic page state: {e}"))?;
                state.verify(&params)
            }
        }
        ContractKind::Member => {
            let params: MemberShardParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode member shard params: {e}"))?;
            let state: MemberShardStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode member shard state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::Profile => {
            let params: ProfileShardParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode profile shard params: {e}"))?;
            let state: ProfileStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode profile shard state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::Secret => {
            let params: SecretShardParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode secret shard params: {e}"))?;
            let state: SecretShardStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode secret shard state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::Moderation => {
            let params: ModerationParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode moderation params: {e}"))?;
            let state: ReportFeedStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode moderation state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::Activity => {
            let params: ActivityParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode activity params: {e}"))?;
            let state: ActivityStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode activity state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::Vault => {
            let params: VaultParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode vault params: {e}"))?;
            let state: VaultContractStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode vault state: {e}"))?;
            state.verify(&params)?;
            if state.snapshot.is_none() {
                return Err("legacy vault state has no snapshot".to_string());
            }
            Ok(())
        }
        ContractKind::Dm => {
            let params: DmParamsV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode dm params: {e}"))?;
            let state: DmStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode dm state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::DmInbox => {
            let params: DmInboxParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode dm_inbox params: {e}"))?;
            let state: DmInboxStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode dm_inbox state: {e}"))?;
            state.verify(&params)
        }
        ContractKind::Directory => {
            let params: DirectoryParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode directory params: {e}"))?;
            let state: DirectoryStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode directory state: {e}"))?;
            state.verify(&params)?;
            if state.entries.is_empty() && state.delisted.is_empty() {
                return Err("legacy directory state is empty".to_string());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use fora_core::board_state::OwnerKeysV1;
    use fora_core::crypto::{identity_key_set_id, ForaSigningKey};

    #[test]
    fn build_probe_order_is_newest_first_capped_and_respects_hint() {
        let gens = [
            LegacyContractGen { version: "V1", code_hash: [1u8; 32] },
            LegacyContractGen { version: "V2", code_hash: [2u8; 32] },
            LegacyContractGen { version: "V3", code_hash: [3u8; 32] },
            LegacyContractGen { version: "V4", code_hash: [4u8; 32] },
            LegacyContractGen { version: "V5", code_hash: [5u8; 32] },
            LegacyContractGen { version: "V6", code_hash: [6u8; 32] },
            LegacyContractGen { version: "V7", code_hash: [7u8; 32] },
        ];
        // Active hash V7 is excluded; newest-first capped at 5 -> V6..V2
        let order = build_probe_order(&gens, [7u8; 32], None);
        let versions: Vec<&str> = order.iter().map(|g| g.version).collect();
        assert_eq!(versions, vec!["V6", "V5", "V4", "V3", "V2"]);

        // Hint V3 jumps to the front without exceeding cap
        let hinted = build_probe_order(&gens, [7u8; 32], Some("V3"));
        let hinted_versions: Vec<&str> = hinted.iter().map(|g| g.version).collect();
        assert_eq!(hinted_versions, vec!["V3", "V6", "V5", "V4", "V2"]);

        // Deep probe order has NO cap and includes V1 as well!
        let deep = build_deep_probe_order(&gens, [7u8; 32], Some("V2"));
        let deep_versions: Vec<&str> = deep.iter().map(|g| g.version).collect();
        assert_eq!(deep_versions, vec!["V2", "V6", "V5", "V4", "V3", "V1"]);
    }

    #[test]
    fn deep_waiter_intercepts_legacy_get_and_passes_through_current_get() {
        let legacy_key = contract_key_from_code_hash([21u8; 32], b"legacy");
        let mut rx_legacy = register_deep_waiter(*legacy_key.id(), true);
        let resp_legacy = ContractResponse::GetResponse {
            key: legacy_key,
            contract: None,
            state: freenet_stdlib::prelude::WrappedState::new(vec![1, 2, 3]),
        };
        assert!(handle_deep_waiter_response(&resp_legacy));
        assert_eq!(rx_legacy.try_recv().unwrap(), Some(Some(vec![1, 2, 3])));

        let current_key = contract_key_from_code_hash([22u8; 32], b"current");
        let mut rx_current = register_deep_waiter(*current_key.id(), false);
        let resp_current = ContractResponse::GetResponse {
            key: current_key,
            contract: None,
            state: freenet_stdlib::prelude::WrappedState::new(vec![4, 5]),
        };
        // Must resolve the deep waiter WITHOUT swallowing the current-key GetResponse
        assert!(!handle_deep_waiter_response(&resp_current));
        assert_eq!(rx_current.try_recv().unwrap(), Some(Some(vec![4, 5])));

        // NotFound always swallows so no duplicate lazy probe spawns mid-deep-scan
        let nf_key = contract_key_from_code_hash([23u8; 32], b"nf");
        let mut rx_nf = register_deep_waiter(*nf_key.id(), false);
        let resp_nf = ContractResponse::NotFound {
            instance_id: *nf_key.id(),
        };
        assert!(handle_deep_waiter_response(&resp_nf));
        assert_eq!(rx_nf.try_recv().unwrap(), Some(None));
    }

    #[test]
    fn fresh_current_board_skips_all_child_probes() {
        let sk = ForaSigningKey::from_bytes(&[42u8; 32]);
        let owner = identity_key_set_id(&sk.verifying_key());
        mark_board_fresh(owner);
        assert_eq!(should_probe_child(&owner, ContractKind::Member), None);
        assert_eq!(should_probe_child(&owner, ContractKind::Section), None);
        assert_eq!(should_probe_child(&owner, ContractKind::Topic), None);

        mark_board_migrated_from(owner, "v836");
        if ContractKind::Member.has_legacy_generations() {
            assert_eq!(
                should_probe_child(&owner, ContractKind::Member),
                Some(Some("v836"))
            );
        }
    }

    #[test]
    fn verify_carry_forward_accepts_valid_board_and_rejects_mismatched_owner() {
        let owner_sk = ForaSigningKey::from_bytes(&[9u8; 32]);
        let owner_vk = owner_sk.verifying_key();
        let owner = identity_key_set_id(&owner_vk);
        let params = ChatBoardParametersV1 { owner };

        let config = Configuration {
            owner_member_id: params.owner_id(),
            ..Default::default()
        };
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_vk),
            configuration: AuthorizedConfigurationV1::new(config, &owner_sk),
            ..Default::default()
        };

        let params_bytes = to_cbor_vec(&params);
        let state_bytes = to_cbor_vec(&state);

        assert!(verify_carry_forward_state(
            ContractKind::Board,
            &params_bytes,
            &state_bytes
        )
        .is_ok());

        // Wrong owner params MUST fail closed!
        let other_sk = ForaSigningKey::from_bytes(&[10u8; 32]);
        let wrong_params = ChatBoardParametersV1 {
            owner: identity_key_set_id(&other_sk.verifying_key()),
        };
        let wrong_params_bytes = to_cbor_vec(&wrong_params);
        assert!(verify_carry_forward_state(
            ContractKind::Board,
            &wrong_params_bytes,
            &state_bytes
        )
        .is_err());

        // Corrupt bytes MUST fail closed!
        assert!(verify_carry_forward_state(
            ContractKind::Board,
            &params_bytes,
            b"not valid cbor"
        )
        .is_err());
    }

    #[test]
    fn inspect_board_lineage_detects_legacy_section_contract_id() {
        if !ContractKind::Section.has_legacy_generations() {
            return;
        }
        let legacy_gen = ContractKind::Section.raw_legacy_entries()[0];
        let owner_sk = ForaSigningKey::from_bytes(&[77u8; 32]);
        let owner = identity_key_set_id(&owner_sk.verifying_key());
        let section_id = fora_core::board_state::message::MessageId::from_bytes([3u8; 32]);
        let params = SectionParametersV1 {
            owner,
            section: section_id,
            page: 0,
        };
        let legacy_section_id =
            *contract_key_from_code_hash(legacy_gen.code_hash, &to_cbor_vec(&params)).id();

        let mut state = ChatBoardStateV1::default();
        let sec = fora_core::board_state::sections::SectionV1 {
            id: section_id,
            parent: None,
            name: "Announcements".to_string(),
            description: None,
            icon: None,
            color: "#6366f1".to_string(),
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            is_group: false,
            sort_order: 0,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            deleted: false,
            contract: Some(legacy_section_id),
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        };
        state
            .sections
            .sections
            .push(fora_core::board_state::sections::AuthorizedSectionV1::new(
                sec, &owner_sk, None,
            ));

        inspect_board_lineage(owner, &state);
        assert_eq!(
            board_migration_state(&owner),
            Some(BoardMigrationState::MigratedFrom(legacy_gen.version))
        );
    }

    #[test]
    fn sweep_expired_probes_evicts_stalled_entries_and_frees_slots() {
        let sk = ForaSigningKey::from_bytes(&[88u8; 32]);
        let owner = identity_key_set_id(&sk.verifying_key());
        let current_key = contract_key_from_code_hash([11u8; 32], b"curr");
        let legacy_key = contract_key_from_code_hash([12u8; 32], b"curr");
        let target = (ContractKind::Topic, *current_key.id());
        let legacy_id = *legacy_key.id();

        let probe = ActiveProbe {
            kind: ContractKind::Topic,
            owner: Some(owner),
            current_key,
            params_bytes: b"curr".to_vec(),
            remaining: Vec::new(),
            active_gen: LegacyContractGen {
                version: "vtest",
                code_hash: [12u8; 32],
            },
            started_at_ms: 1_000,
        };
        {
            let mut active = ACTIVE_TARGETS.lock().unwrap();
            active.insert(target);
        }
        {
            let mut probes = IN_FLIGHT_PROBES.lock().unwrap();
            probes.insert(legacy_id, probe);
            ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
        }

        // Before timeout: still active.
        sweep_expired_probes(1_000 + PROBE_TIMEOUT_MS - 1);
        assert!(ACTIVE_TARGETS.lock().unwrap().contains(&target));

        // At timeout: evicted from active maps and negative-cached in
        // `EXHAUSTED_PROBES` so stalled shards cannot loop forever.
        sweep_expired_probes(1_000 + PROBE_TIMEOUT_MS);
        assert!(!ACTIVE_TARGETS.lock().unwrap().contains(&target));
        assert!(!IN_FLIGHT_PROBES.lock().unwrap().contains_key(&legacy_id));
        assert!(EXHAUSTED_PROBES.lock().unwrap().contains(&target));
        clear_exhausted_for_target(target.0, target.1);
    }

    #[test]
    fn board_migration_status_ignores_background_shard_probes() {
        let sk = ForaSigningKey::from_bytes(&[88u8; 32]);
        let owner = identity_key_set_id(&sk.verifying_key());
        let current_key = contract_key_from_code_hash([21u8; 32], b"mod-curr");
        let legacy_key = contract_key_from_code_hash([22u8; 32], b"mod-curr");
        let legacy_id = *legacy_key.id();
        let target = (ContractKind::Moderation, *current_key.id());

        let probe = ActiveProbe {
            kind: ContractKind::Moderation,
            owner: Some(owner),
            current_key,
            params_bytes: b"mod-curr".to_vec(),
            remaining: Vec::new(),
            active_gen: LegacyContractGen {
                version: "vtest",
                code_hash: [22u8; 32],
            },
            started_at_ms: now_ms(),
        };
        {
            let mut probes = IN_FLIGHT_PROBES.lock().unwrap();
            probes.insert(legacy_id, probe);
            ACTIVE_PROBE_COUNT.store(probes.len(), Ordering::Release);
        }
        assert_eq!(board_migration_status(owner), None);
        cleanup_probe(legacy_id, target, false);
    }

    #[test]
    fn sections_current_never_probes_section_and_respects_independent_kinds() {
        let sk = ForaSigningKey::from_bytes(&[99u8; 32]);
        let owner = identity_key_set_id(&sk.verifying_key());
        if let Ok(mut hints) = BOARD_MIGRATION_HINTS.lock() {
            hints.insert(owner, BoardMigrationState::SectionsCurrent);
        }
        assert_eq!(should_probe_child(&owner, ContractKind::Section), None);
        for kind in ContractKind::FORUM_ALL {
            if kind == ContractKind::Section {
                continue;
            }
            let expected = if kind.has_legacy_generations()
                && kind.has_independent_legacy_generation()
            {
                Some(None)
            } else {
                None
            };
            assert_eq!(should_probe_child(&owner, kind), expected);
        }
    }

    #[test]
    fn standalone_carry_forward_rejects_empty_vault_and_empty_directory() {
        let vault_params = VaultParametersV1::from_master_seed(&[0x55u8; 32]);
        let empty_vault = VaultContractStateV1 { snapshot: None };
        assert!(verify_carry_forward_state(
            ContractKind::Vault,
            &to_cbor_vec(&vault_params),
            &to_cbor_vec(&empty_vault),
        )
        .is_err());

        let dir_params = DirectoryParametersV1::default();
        let empty_dir = DirectoryStateV1::default();
        assert!(verify_carry_forward_state(
            ContractKind::Directory,
            &to_cbor_vec(&dir_params),
            &to_cbor_vec(&empty_dir),
        )
        .is_err());
    }

    #[test]
    fn standalone_kinds_are_excluded_from_forum_child_probing() {
        let sk = ForaSigningKey::from_bytes(&[101u8; 32]);
        let owner = identity_key_set_id(&sk.verifying_key());
        for kind in ContractKind::STANDALONE_ALL {
            assert_eq!(should_probe_child(&owner, kind), None);
        }
    }
}

#[cfg(test)]
mod golden_cbor_tests;
