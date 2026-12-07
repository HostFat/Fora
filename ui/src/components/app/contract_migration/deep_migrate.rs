//! Active full-forum deep migration & recovery walker.
//!
//! Unlike lazy background probing (which triggers only when a user opens a
//! single section/topic and stops at `MAX_AUTO_PROBE_GENERATIONS = 5`), manual
//! Deep Recovery walks an entire forum tree (`Board` -> all `Section` pages ->
//! all `Topic` heads & continuation parts -> `Activity` & `Moderation` feeds ->
//! `Member` / `Profile` / `Secret` shards) across **every** historical
//! generation in `legacy_contracts.toml` and actively carries forward any
//! unmigrated states onto the current contract keys before older contracts can
//! expire on Freenet.

use super::{
    board_migration_state, build_deep_probe_order, cancel_carry_forward_subscription,
    cancel_deep_waiter, clear_exhausted_for_target, inspect_board_lineage, mark_board_migrated_from,
    mark_target_exhausted, put_carried_forward_state, queue_carry_forward_subscription,
    register_deep_waiter, send_legacy_get, verify_carry_forward_state, BoardMigrationState,
    ContractKind,
};
use crate::components::app::member_contract::MEMBER_SHARDS;
use crate::components::app::profile_contract::PROFILE_SHARDS;
use crate::components::app::secret_contract::SECRET_SHARDS;
use crate::components::app::section_contract::SECTION_BOARDS;
use crate::components::app::topic_contract::TOPIC_CACHE;
use crate::components::app::BOARDS;
use crate::constants::contract_key_from_code_hash;
use crate::util::to_cbor_vec;
use dioxus::logger::tracing::{debug, info, warn};
use dioxus::prelude::*;
use fora_core::board_state::activity::ActivityParametersV1;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_shards::{
    member_shard_bucket, MemberShardParametersV1, MEMBER_SHARD_COUNT,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::profiles::{
    profile_shard_bucket, ProfileShardParametersV1, PROFILE_SHARD_COUNT,
};
use fora_core::board_state::report_feed::ModerationParametersV1;
use fora_core::board_state::secret_shards::{
    secret_shard_bucket, SecretShardParametersV1, SECRET_SHARD_COUNT,
};
use fora_core::board_state::section_pages::SectionPageStateV1;
use fora_core::board_state::sections::{SectionId, SectionParametersV1};
use fora_core::board_state::topics::MAX_TOPIC_PARTS;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1};
use fora_core::crypto::KeySetId;
use fora_topic_core::{TopicPageStateV1, TopicParamsV1, TopicStateV1};
use freenet_stdlib::prelude::ContractInstanceId;
use futures::future::{select, Either};
use std::collections::{BTreeMap, BTreeSet};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Per-GET timeout during manual Deep Recovery so a silent peer never stalls
/// the walk indefinitely.
const DEEP_GET_TIMEOUT_SECS: u64 = 10;

/// High-level lifecycle of a manual Deep Recovery walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DeepMigrationPhase {
    #[default]
    Idle,
    Running,
    Completed,
    Cancelled,
}

/// Reactive progress & summary report for the active/last Deep Recovery run.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DeepMigrationReport {
    pub owner: Option<KeySetId>,
    pub phase: DeepMigrationPhase,
    pub current_step: String,
    pub checked: usize,
    pub already_current: usize,
    pub migrated: usize,
    pub not_found: usize,
    pub failed: usize,
    pub migrated_by_kind: BTreeMap<&'static str, usize>,
    pub discovered_sections: usize,
    pub discovered_topics: usize,
    pub full_shard_scan: bool,
    pub last_error: Option<String>,
}

impl DeepMigrationReport {
    fn new_running(owner: KeySetId, full_shard_scan: bool) -> Self {
        Self {
            owner: Some(owner),
            phase: DeepMigrationPhase::Running,
            current_step: "Board".to_string(),
            full_shard_scan,
            ..Default::default()
        }
    }

    pub fn is_running_for(&self, owner: KeySetId) -> bool {
        self.phase == DeepMigrationPhase::Running && self.owner == Some(owner)
    }

    pub fn is_any_running(&self) -> bool {
        self.phase == DeepMigrationPhase::Running
    }
}

pub static DEEP_MIGRATION_STATE: GlobalSignal<DeepMigrationReport> =
    Global::new(DeepMigrationReport::default);

static DEEP_MIGRATION_CANCEL: AtomicBool = AtomicBool::new(false);

/// Request cooperative cancellation of an in-flight Deep Recovery run.
pub fn cancel_deep_migration() {
    DEEP_MIGRATION_CANCEL.store(true, Ordering::SeqCst);
}

fn is_cancelled() -> bool {
    DEEP_MIGRATION_CANCEL.load(Ordering::SeqCst)
}

fn update_report(mutator: impl FnOnce(&mut DeepMigrationReport)) {
    DEEP_MIGRATION_STATE.with_mut(mutator);
}

fn set_step(step: impl Into<String>) {
    let label = step.into();
    update_report(|r| r.current_step = label);
}

/// Result of checking and (if needed) deep-probing a single contract target.
enum ContractCheckOutcome {
    /// Already present and valid on the current contract key.
    AlreadyCurrent(Vec<u8>),
    /// Found on a legacy generation, verified fail-closed, and carried forward
    /// onto the current contract key.
    Migrated {
        version: &'static str,
        bytes: Vec<u8>,
    },
    /// Not found on current key or any historical generation.
    NotFound,
    /// Present on a legacy generation, but re-PUT failed (error logged).
    Failed(String),
    /// Cancelled before completion.
    Cancelled,
}

pub(crate) async fn fetch_contract_bytes(
    instance_id: ContractInstanceId,
    swallow_get: bool,
) -> Option<Vec<u8>> {
    #[cfg(feature = "no-sync")]
    {
        let _ = (instance_id, swallow_get);
        None
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let rx = register_deep_waiter(instance_id, swallow_get);
        if let Err(err) = send_legacy_get(instance_id).await {
            warn!("Deep recovery GET failed for {instance_id}: {err}");
            cancel_deep_waiter(&instance_id);
            return None;
        }
        let timer = pin!(crate::util::sleep(Duration::from_secs(
            DEEP_GET_TIMEOUT_SECS
        )));
        let recv = pin!(rx);
        match select(recv, timer).await {
            Either::Left((Ok(Some(bytes)), _)) => Some(bytes),
            Either::Left((Ok(None), _)) | Either::Left((Err(_), _)) => None,
            Either::Right((_, _)) => {
                cancel_deep_waiter(&instance_id);
                None
            }
        }
    }
}

async fn check_and_carry_forward(
    kind: ContractKind,
    owner: KeySetId,
    params_bytes: Vec<u8>,
    hint_version: Option<&'static str>,
) -> ContractCheckOutcome {
    if is_cancelled() {
        return ContractCheckOutcome::Cancelled;
    }

    let current_code_hash = kind.wasm_asset().code_hash_bytes();
    let current_key = contract_key_from_code_hash(current_code_hash, &params_bytes);
    let current_id = *current_key.id();

    clear_exhausted_for_target(kind, current_id);

    // 1. Check current contract key first.
    if let Some(bytes) = fetch_contract_bytes(current_id, false).await {
        if !bytes.is_empty() && verify_carry_forward_state(kind, &params_bytes, &bytes).is_ok() {
            mark_target_exhausted(kind, current_id);
            return ContractCheckOutcome::AlreadyCurrent(bytes);
        }
    }

    if is_cancelled() {
        return ContractCheckOutcome::Cancelled;
    }

    // 2. Deep-probe ALL historical generations (unbounded, newest-first, hint first).
    let candidates = build_deep_probe_order(kind.raw_legacy_entries(), current_code_hash, hint_version);
    for gen in candidates {
        if is_cancelled() {
            return ContractCheckOutcome::Cancelled;
        }
        let legacy_key = contract_key_from_code_hash(gen.code_hash, &params_bytes);
        let legacy_id = *legacy_key.id();
        let Some(bytes) = fetch_contract_bytes(legacy_id, true).await else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        match verify_carry_forward_state(kind, &params_bytes, &bytes) {
            Ok(()) => {
                info!(
                    "Deep recovery verified {} from {} ({} bytes) -> re-PUT onto {}",
                    kind.label(),
                    gen.version,
                    bytes.len(),
                    current_id
                );
                if kind == ContractKind::Board {
                    mark_board_migrated_from(owner, gen.version);
                }
                queue_carry_forward_subscription(current_id);
                match put_carried_forward_state(kind, &params_bytes, bytes.clone()).await {
                    Ok(()) => {
                        mark_target_exhausted(kind, current_id);
                        return ContractCheckOutcome::Migrated {
                            version: gen.version,
                            bytes,
                        };
                    }
                    Err(err) => {
                        cancel_carry_forward_subscription(&current_id);
                        warn!(
                            "Deep recovery re-PUT failed for {} ({}): {err}",
                            kind.label(),
                            current_id
                        );
                        return ContractCheckOutcome::Failed(err);
                    }
                }
            }
            Err(err) => {
                debug!(
                    "Deep recovery rejected legacy {} from {} (fail-closed): {err}",
                    kind.label(),
                    gen.version
                );
            }
        }
    }

    mark_target_exhausted(kind, current_id);
    ContractCheckOutcome::NotFound
}

fn record_outcome(kind: ContractKind, outcome: &ContractCheckOutcome) {
    update_report(|r| match outcome {
        ContractCheckOutcome::AlreadyCurrent(_) => {
            r.checked += 1;
            r.already_current += 1;
        }
        ContractCheckOutcome::Migrated { .. } => {
            r.checked += 1;
            r.migrated += 1;
            *r.migrated_by_kind.entry(kind.label()).or_insert(0) += 1;
        }
        ContractCheckOutcome::NotFound => {
            r.checked += 1;
            r.not_found += 1;
        }
        ContractCheckOutcome::Failed(err) => {
            r.checked += 1;
            r.failed += 1;
            r.last_error = Some(err.clone());
        }
        ContractCheckOutcome::Cancelled => {}
    });
}

/// Deterministic set of active member/profile/secret shard buckets derived from
/// known member IDs (owner, self, board members/admins/roles/profiles, cached
/// shards, and topic authors).
pub fn collect_known_shard_buckets(
    member_ids: impl IntoIterator<Item = MemberId>,
    extra_member_buckets: impl IntoIterator<Item = u16>,
    extra_profile_buckets: impl IntoIterator<Item = u16>,
    extra_secret_buckets: impl IntoIterator<Item = u16>,
) -> (BTreeSet<u16>, BTreeSet<u16>, BTreeSet<u16>) {
    let mut member_buckets: BTreeSet<u16> = extra_member_buckets
        .into_iter()
        .filter(|&b| b < MEMBER_SHARD_COUNT)
        .collect();
    let mut profile_buckets: BTreeSet<u16> = extra_profile_buckets
        .into_iter()
        .filter(|&b| b < PROFILE_SHARD_COUNT)
        .collect();
    let mut secret_buckets: BTreeSet<u16> = extra_secret_buckets
        .into_iter()
        .filter(|&b| b < SECRET_SHARD_COUNT)
        .collect();

    for id in member_ids {
        member_buckets.insert(member_shard_bucket(&id));
        profile_buckets.insert(profile_shard_bucket(&id));
        secret_buckets.insert(secret_shard_bucket(&id));
    }

    (member_buckets, profile_buckets, secret_buckets)
}

/// Launch an active Deep Recovery walk for `owner` in the background.
///
/// No-op if a Deep Recovery walk is already running.
pub fn start_forum_deep_migration(owner: KeySetId, full_shard_scan: bool) {
    if DEEP_MIGRATION_STATE.peek().is_any_running() {
        return;
    }
    DEEP_MIGRATION_CANCEL.store(false, Ordering::SeqCst);
    *DEEP_MIGRATION_STATE.write() = DeepMigrationReport::new_running(owner, full_shard_scan);

    crate::util::safe_spawn_local(async move {
        run_forum_deep_migration(owner, full_shard_scan).await;
    });
}

async fn run_forum_deep_migration(owner: KeySetId, full_shard_scan: bool) {
    let mut hint_version: Option<&'static str> = match board_migration_state(&owner) {
        Some(BoardMigrationState::MigratedFrom(ver)) => Some(ver),
        _ => None,
    };

    // ── Step 1: Board root ───────────────────────────────────────────────────
    set_step("Board");
    let board_params_bytes = to_cbor_vec(&ChatBoardParametersV1 { owner });
    let board_outcome = check_and_carry_forward(
        ContractKind::Board,
        owner,
        board_params_bytes,
        hint_version,
    )
    .await;
    record_outcome(ContractKind::Board, &board_outcome);
    if matches!(board_outcome, ContractCheckOutcome::Cancelled) {
        finish_cancelled();
        return;
    }

    let mut board_state: Option<ChatBoardStateV1> = match &board_outcome {
        ContractCheckOutcome::AlreadyCurrent(bytes) => {
            fora_core::cbor_de::decode_slice::<ChatBoardStateV1>(bytes).ok()
        }
        ContractCheckOutcome::Migrated { version, bytes } => {
            hint_version = Some(*version);
            fora_core::cbor_de::decode_slice::<ChatBoardStateV1>(bytes).ok()
        }
        _ => None,
    };

    if board_state.is_none() {
        board_state = BOARDS
            .peek()
            .map
            .get(&owner)
            .map(|b| b.board_state.clone());
    }

    if let Some(ref state) = board_state {
        inspect_board_lineage(owner, state);
        if hint_version.is_none() {
            if let Some(BoardMigrationState::MigratedFrom(ver)) = board_migration_state(&owner) {
                hint_version = Some(ver);
            }
        }
    }

    // ── Step 2: Sections & all their pages ───────────────────────────────────
    let mut section_ids: BTreeSet<SectionId> = BTreeSet::new();
    let mut topic_ids: BTreeSet<MessageId> = BTreeSet::new();
    let mut known_members: BTreeSet<MemberId> = BTreeSet::new();
    known_members.insert(MemberId::from(owner));

    if let Some(local_board) = BOARDS.peek().map.get(&owner) {
        known_members.insert(local_board.self_sk.member_id());
        known_members.insert(local_board.current_owner_id());
    }

    if let Some(ref state) = board_state {
        for sec in &state.sections.sections {
            if !sec.section.deleted && !sec.section.is_group {
                section_ids.insert(sec.section.id);
            }
        }
        for entry in &state.topics.entries {
            topic_ids.insert(entry.entry.topic_id);
            known_members.insert(entry.entry.author);
        }
        for member in &state.members.members {
            known_members.insert(member.member.id());
        }
        for admin in &state.admin.admins {
            known_members.insert(admin.admin.member_id);
        }
        for assignment in &state.roles.assignments {
            known_members.insert(assignment.assignment.member_id);
        }
        for info in &state.member_info.member_info {
            known_members.insert(info.member_info.member_id);
        }
    }

    // Union with locally cached sections/topics for this board so nothing is missed.
    for sec_board in SECTION_BOARDS.peek().values() {
        if sec_board.params.owner == owner {
            section_ids.insert(sec_board.params.section);
            for entry in sec_board.state.effective_entries() {
                topic_ids.insert(entry.entry.topic_id);
                known_members.insert(entry.entry.author);
            }
        }
    }
    for topic in TOPIC_CACHE.peek().values() {
        if topic.params.board_owner == owner {
            topic_ids.insert(MessageId::from_bytes(topic.params.topic_id));
        }
    }

    update_report(|r| {
        r.discovered_sections = section_ids.len();
        r.discovered_topics = topic_ids.len();
    });

    let section_list: Vec<SectionId> = section_ids.iter().copied().collect();
    for (idx, sec_id) in section_list.iter().copied().enumerate() {
        if is_cancelled() {
            finish_cancelled();
            return;
        }
        set_step(format!("Sections ({}/{})", idx + 1, section_list.len()));

        let page0_params = to_cbor_vec(&SectionParametersV1 {
            owner,
            section: sec_id,
            page: 0,
        });
        let p0_outcome = check_and_carry_forward(
            ContractKind::Section,
            owner,
            page0_params,
            hint_version,
        )
        .await;
        record_outcome(ContractKind::Section, &p0_outcome);
        if matches!(p0_outcome, ContractCheckOutcome::Cancelled) {
            finish_cancelled();
            return;
        }

        let mut extra_pages: Vec<u32> = Vec::new();
        let page0_bytes = match &p0_outcome {
            ContractCheckOutcome::AlreadyCurrent(b) => Some(b.as_slice()),
            ContractCheckOutcome::Migrated { version, bytes } => {
                if hint_version.is_none() {
                    hint_version = Some(*version);
                }
                Some(bytes.as_slice())
            }
            _ => None,
        };
        if let Some(bytes) = page0_bytes {
            if let Ok(p0_state) = fora_core::cbor_de::decode_slice::<SectionPageStateV1>(bytes) {
                for entry in p0_state.effective_entries() {
                    topic_ids.insert(entry.entry.topic_id);
                    known_members.insert(entry.entry.author);
                }
                for p in p0_state.topic_pages.pages() {
                    if p > 0 {
                        extra_pages.push(p);
                    }
                }
            }
        }
        update_report(|r| r.discovered_topics = topic_ids.len());

        for page_num in extra_pages {
            if is_cancelled() {
                finish_cancelled();
                return;
            }
            let page_params = to_cbor_vec(&SectionParametersV1 {
                owner,
                section: sec_id,
                page: page_num,
            });
            let outcome = check_and_carry_forward(
                ContractKind::Section,
                owner,
                page_params,
                hint_version,
            )
            .await;
            record_outcome(ContractKind::Section, &outcome);
            if matches!(outcome, ContractCheckOutcome::Cancelled) {
                finish_cancelled();
                return;
            }
            let bytes_opt = match &outcome {
                ContractCheckOutcome::AlreadyCurrent(b) => Some(b.as_slice()),
                ContractCheckOutcome::Migrated { bytes, .. } => Some(bytes.as_slice()),
                _ => None,
            };
            if let Some(bytes) = bytes_opt {
                if let Ok(ps) = fora_core::cbor_de::decode_slice::<SectionPageStateV1>(bytes) {
                    for entry in ps.effective_entries() {
                        topic_ids.insert(entry.entry.topic_id);
                        known_members.insert(entry.entry.author);
                    }
                    update_report(|r| r.discovered_topics = topic_ids.len());
                }
            }
        }
    }

    // ── Step 3: Topics (part 0 + all continuation parts) ─────────────────────
    let topic_list: Vec<MessageId> = topic_ids.iter().copied().collect();
    for (idx, tid) in topic_list.iter().copied().enumerate() {
        if is_cancelled() {
            finish_cancelled();
            return;
        }
        set_step(format!("Topics ({}/{})", idx + 1, topic_list.len()));

        let mut next_part: Option<u32> = Some(0);
        let mut visited_parts: BTreeSet<u32> = BTreeSet::new();
        while let Some(part) = next_part.take() {
            if is_cancelled() {
                finish_cancelled();
                return;
            }
            if part > MAX_TOPIC_PARTS || !visited_parts.insert(part) {
                break;
            }
            let params_bytes = to_cbor_vec(&TopicParamsV1::new(owner, *tid.as_bytes(), part));
            let outcome = check_and_carry_forward(
                ContractKind::Topic,
                owner,
                params_bytes,
                hint_version,
            )
            .await;
            record_outcome(ContractKind::Topic, &outcome);
            if matches!(outcome, ContractCheckOutcome::Cancelled) {
                finish_cancelled();
                return;
            }
            let bytes_opt = match &outcome {
                ContractCheckOutcome::AlreadyCurrent(b) => Some(b.as_slice()),
                ContractCheckOutcome::Migrated { bytes, .. } => Some(bytes.as_slice()),
                _ => None,
            };
            if let Some(bytes) = bytes_opt {
                if part == 0 {
                    if let Ok(head) = fora_core::cbor_de::decode_slice::<TopicStateV1>(bytes) {
                        for p in &head.participants {
                            known_members.insert(p.record.member_id);
                        }
                        for post in head.posts.values() {
                            known_members.insert(post.post.author);
                        }
                        next_part = head.generation.next_part;
                    }
                } else if let Ok(page) = fora_core::cbor_de::decode_slice::<TopicPageStateV1>(bytes)
                {
                    for p in &page.participants {
                        known_members.insert(p.record.member_id);
                    }
                    for post in page.posts.values() {
                        known_members.insert(post.post.author);
                    }
                    next_part = page.generation.next_part;
                }
            }
        }
    }

    // ── Step 4: Activity & Moderation feeds (board-wide + per-section) ───────
    let mut feed_scopes: Vec<Option<SectionId>> = Vec::with_capacity(section_list.len() + 1);
    feed_scopes.push(None);
    for sec_id in &section_list {
        feed_scopes.push(Some(*sec_id));
    }

    for (idx, scope) in feed_scopes.iter().copied().enumerate() {
        if is_cancelled() {
            finish_cancelled();
            return;
        }
        set_step(format!("Feeds ({}/{})", idx + 1, feed_scopes.len()));

        let act_params = to_cbor_vec(&ActivityParametersV1 {
            owner,
            section: scope,
        });
        let act_outcome = check_and_carry_forward(
            ContractKind::Activity,
            owner,
            act_params,
            hint_version,
        )
        .await;
        record_outcome(ContractKind::Activity, &act_outcome);
        if matches!(act_outcome, ContractCheckOutcome::Cancelled) {
            finish_cancelled();
            return;
        }

        let mod_params = to_cbor_vec(&ModerationParametersV1 {
            owner,
            section: scope,
        });
        let mod_outcome = check_and_carry_forward(
            ContractKind::Moderation,
            owner,
            mod_params,
            hint_version,
        )
        .await;
        record_outcome(ContractKind::Moderation, &mod_outcome);
        if matches!(mod_outcome, ContractCheckOutcome::Cancelled) {
            finish_cancelled();
            return;
        }
    }

    // ── Step 5: Member, Profile, and Secret shards ───────────────────────────
    let (member_buckets, profile_buckets, secret_buckets) = if full_shard_scan {
        (
            (0..MEMBER_SHARD_COUNT).collect::<BTreeSet<_>>(),
            (0..PROFILE_SHARD_COUNT).collect::<BTreeSet<_>>(),
            (0..SECRET_SHARD_COUNT).collect::<BTreeSet<_>>(),
        )
    } else {
        let cached_member_buckets: Vec<u16> = MEMBER_SHARDS
            .peek()
            .values()
            .filter(|s| s.params.owner == owner)
            .map(|s| s.params.bucket)
            .collect();
        let cached_profile_buckets: Vec<u16> = PROFILE_SHARDS
            .peek()
            .values()
            .filter(|s| s.params.owner == owner)
            .map(|s| s.params.bucket)
            .collect();
        let cached_secret_buckets: Vec<u16> = SECRET_SHARDS
            .peek()
            .values()
            .filter(|s| s.params.owner == owner)
            .map(|s| s.params.bucket)
            .collect();
        collect_known_shard_buckets(
            known_members.iter().copied(),
            cached_member_buckets,
            cached_profile_buckets,
            cached_secret_buckets,
        )
    };

    let total_shards = member_buckets.len() + profile_buckets.len() + secret_buckets.len();
    let mut shard_idx = 0usize;

    for bucket in member_buckets {
        if is_cancelled() {
            finish_cancelled();
            return;
        }
        shard_idx += 1;
        set_step(format!("Shards ({shard_idx}/{total_shards})"));
        let params = to_cbor_vec(&MemberShardParametersV1::new(owner, bucket));
        let outcome = check_and_carry_forward(
            ContractKind::Member,
            owner,
            params,
            hint_version,
        )
        .await;
        record_outcome(ContractKind::Member, &outcome);
        if matches!(outcome, ContractCheckOutcome::Cancelled) {
            finish_cancelled();
            return;
        }
    }

    for bucket in profile_buckets {
        if is_cancelled() {
            finish_cancelled();
            return;
        }
        shard_idx += 1;
        set_step(format!("Shards ({shard_idx}/{total_shards})"));
        let params = to_cbor_vec(&ProfileShardParametersV1::new(owner, bucket));
        let outcome = check_and_carry_forward(
            ContractKind::Profile,
            owner,
            params,
            hint_version,
        )
        .await;
        record_outcome(ContractKind::Profile, &outcome);
        if matches!(outcome, ContractCheckOutcome::Cancelled) {
            finish_cancelled();
            return;
        }
    }

    for bucket in secret_buckets {
        if is_cancelled() {
            finish_cancelled();
            return;
        }
        shard_idx += 1;
        set_step(format!("Shards ({shard_idx}/{total_shards})"));
        let params = to_cbor_vec(&SecretShardParametersV1 { owner, bucket });
        let outcome = check_and_carry_forward(
            ContractKind::Secret,
            owner,
            params,
            hint_version,
        )
        .await;
        record_outcome(ContractKind::Secret, &outcome);
        if matches!(outcome, ContractCheckOutcome::Cancelled) {
            finish_cancelled();
            return;
        }
    }

    let migrated_count = DEEP_MIGRATION_STATE.peek().migrated;
    if migrated_count > 0 {
        let _ = crate::components::app::freenet_api::board_synchronizer::send_upgrade_pointers()
            .await;
    }

    update_report(|r| {
        r.phase = DeepMigrationPhase::Completed;
        r.current_step.clear();
    });
    info!(
        "Forum deep migration completed: checked={}, current={}, migrated={}, not_found={}, failed={}",
        DEEP_MIGRATION_STATE.peek().checked,
        DEEP_MIGRATION_STATE.peek().already_current,
        migrated_count,
        DEEP_MIGRATION_STATE.peek().not_found,
        DEEP_MIGRATION_STATE.peek().failed,
    );
}

fn finish_cancelled() {
    update_report(|r| {
        r.phase = DeepMigrationPhase::Cancelled;
        r.current_step.clear();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::crypto::ForaSigningKey;

    #[test]
    fn collect_known_shard_buckets_deduplicates_and_filters_out_of_range() {
        let sk1 = ForaSigningKey::from_bytes(&[1u8; 32]);
        let sk2 = ForaSigningKey::from_bytes(&[2u8; 32]);
        let (m, p, s) = collect_known_shard_buckets(
            [sk1.member_id(), sk2.member_id(), sk1.member_id()],
            [0, 999],
            [1, PROFILE_SHARD_COUNT],
            [2, SECRET_SHARD_COUNT + 5],
        );
        assert!(m.contains(&0));
        assert!(m.contains(&member_shard_bucket(&sk1.member_id())));
        assert!(m.contains(&member_shard_bucket(&sk2.member_id())));
        assert!(m.iter().all(|&b| b < MEMBER_SHARD_COUNT));
        assert!(p.contains(&1));
        assert!(p.iter().all(|&b| b < PROFILE_SHARD_COUNT));
        assert!(s.contains(&2));
        assert!(s.iter().all(|&b| b < SECRET_SHARD_COUNT));
    }

    #[test]
    fn deep_migration_report_tracks_owner_running_state() {
        let sk1 = ForaSigningKey::from_bytes(&[3u8; 32]).key_set_id();
        let sk2 = ForaSigningKey::from_bytes(&[4u8; 32]).key_set_id();
        let report = DeepMigrationReport::new_running(sk1, false);
        assert!(report.is_any_running());
        assert!(report.is_running_for(sk1));
        assert!(!report.is_running_for(sk2));
    }
}
