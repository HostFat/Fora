use crate::components::app::freenet_api::constants::{
    MAX_CONCURRENT_BOARD_PUTS, MAX_CONSECUTIVE_REPUTS, REPUT_DELAY_MS, REPUT_MAX_DELAY_MS,
};
use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::util::owner_vk_to_contract_key;
use dioxus::logger::tracing::{debug, warn};
use dioxus::prelude::{Global, GlobalSignal, ReadableExt};
use freenet_stdlib::prelude::tracing::info;
use freenet_stdlib::prelude::ContractInstanceId;
use fora_core::board_state::member::MemberId;
use fora_core::crypto::KeySetId;
use fora_core::ChatBoardStateV1;
use std::collections::HashMap;

/// Get current time in milliseconds (works in WASM)
pub(crate) fn now_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as f64)
            .unwrap_or(0.0)
    }
}

/// Project `state` to the slim root form accepted by `fora-contract`.
///
/// `ChatBoardStateV1::slim_root_projection()` strips sharded fields (`members`,
/// `member_info`, `suspensions`, etc.), while `board.board_state.authority_root`
/// is signed over the full local member set. Leaving a full-member
/// `authority_root` on a slim root with empty `members` causes `fora-contract`
/// to reject the state with "the authority root does not match the board members".
pub(crate) fn slim_root_state(state: &ChatBoardStateV1) -> ChatBoardStateV1 {
    let mut slim = state.slim_root_projection();
    slim.authority_root = Default::default();
    slim
}

pub static SYNC_INFO: GlobalSignal<SyncInfo> = Global::new(SyncInfo::new);

/// How long an unconfirmed change keeps the "Syncing" chip visible. A change
/// that no request carried (a network-driven mark, for example) must not spin
/// forever.
const SYNCING_VISIBLE_MS: f64 = 60_000.0;

pub struct SyncInfo {
    map: HashMap<KeySetId, BoardSyncInfo>,
    instances: HashMap<ContractInstanceId, KeySetId>,
}

pub struct BoardSyncInfo {
    pub sync_status: BoardSyncStatus,
    // TODO: Would be better if state implemented Hash trait and just store
    //       a hash of the state
    pub last_synced_state: Option<ChatBoardStateV1>,
    /// Slim state currently in flight on the wire (promoted to `last_synced_state`
    /// only when the node confirms via `PutResponse` / `UpdateResponse`).
    pub in_flight_state: Option<ChatBoardStateV1>,
    /// Timestamp (in ms) when subscription was initiated, used for timeout detection
    pub subscribing_since: Option<f64>,
    /// Bumped for every local change that has to reach the network.
    pub local_revision: u64,
    /// The revision carried by the last request we sent.
    pub sent_revision: Option<u64>,
    /// The highest revision the node confirmed.
    pub acked_revision: u64,
    /// When the last local change was marked.
    pub last_change_at: Option<f64>,
    /// Consecutive automatic re-PUT attempts since the last confirmed sync.
    pub reput_attempts: u32,
    /// Earliest timestamp (ms) at which this board may issue its next automatic retry.
    pub next_retry_at: Option<f64>,
}

/// Exponential backoff delay (ms) for a board retry attempt starting from `initial_ms`.
pub fn retry_backoff_ms(initial_ms: u64, attempt: u32) -> u64 {
    initial_ms
        .saturating_mul(1u64 << attempt.min(10))
        .min(REPUT_MAX_DELAY_MS)
}

/// Exponential backoff timeout (ms) before re-PUTting a `Subscribing` board.
pub fn reput_backoff_ms(attempt: u32) -> u64 {
    retry_backoff_ms(REPUT_DELAY_MS, attempt)
}

impl SyncInfo {
    pub fn new() -> Self {
        SyncInfo {
            map: HashMap::new(),
            instances: HashMap::new(),
        }
    }

    pub fn register_new_board(&mut self, owner_key: KeySetId) {
        let contract_key = owner_vk_to_contract_key(&owner_key);
        let contract_id = contract_key.id();

        if let std::collections::hash_map::Entry::Vacant(e) = self.map.entry(owner_key) {
            debug!(
                "Registering new board with owner key: {:?}, contract ID: {}",
                MemberId::from(owner_key),
                contract_id
            );

            e.insert(BoardSyncInfo {
                sync_status: BoardSyncStatus::Disconnected,
                last_synced_state: None,
                in_flight_state: None,
                subscribing_since: None,
                local_revision: 0,
                sent_revision: None,
                acked_revision: 0,
                last_change_at: None,
                reput_attempts: 0,
                next_retry_at: None,
            });

            self.instances.insert(*contract_id, owner_key);
            debug!(
                "Added mapping from contract ID {} to owner key {:?}",
                contract_id,
                MemberId::from(owner_key)
            );
        } else {
            debug!(
                "Board with owner key {:?} already registered",
                MemberId::from(owner_key)
            );
        }
    }

    pub fn update_sync_status(&mut self, owner_key: &KeySetId, status: BoardSyncStatus) {
        if let Some(sync_info) = self.map.get_mut(owner_key) {
            // Track when subscription starts for timeout detection
            if status == BoardSyncStatus::Subscribing {
                sync_info.subscribing_since = Some(now_ms());
                sync_info.next_retry_at = None;
            } else {
                sync_info.subscribing_since = None;
            }
            if status == BoardSyncStatus::Subscribed {
                sync_info.reput_attempts = 0;
                sync_info.next_retry_at = None;
            }
            if matches!(status, BoardSyncStatus::Disconnected | BoardSyncStatus::Error(_)) {
                sync_info.in_flight_state = None;
                sync_info.sent_revision = None;
            }
            sync_info.sync_status = status;
        }
    }

    /// Current sync status of a board, if it is known.
    pub fn sync_status_of(&self, owner_key: &KeySetId) -> Option<BoardSyncStatus> {
        self.map.get(owner_key).map(|info| info.sync_status.clone())
    }

    /// Current local revision counter for `owner_key` (captured BEFORE awaiting a send).
    pub fn local_revision_of(&self, owner_key: &KeySetId) -> u64 {
        self.map
            .get(owner_key)
            .map(|info| info.local_revision)
            .unwrap_or(0)
    }

    /// Record a local change that has to be published.
    pub fn mark_local_change(&mut self, owner_key: &KeySetId) {
        if !self.map.contains_key(owner_key) {
            self.register_new_board(*owner_key);
        }
        if let Some(info) = self.map.get_mut(owner_key) {
            info.local_revision += 1;
            info.last_change_at = Some(now_ms());
            info.reput_attempts = 0;
            info.next_retry_at = None;
        }
    }

    /// Record that a request carrying `revision` and `sent_state` has been written
    /// to the WebSocket. Does NOT advance `last_synced_state` until `mark_acked`
    /// confirms the node accepted it.
    pub fn mark_sent_revision(
        &mut self,
        owner_key: &KeySetId,
        revision: u64,
        sent_state: &ChatBoardStateV1,
    ) {
        if let Some(info) = self.map.get_mut(owner_key) {
            info.sent_revision = Some(revision);
            info.in_flight_state = Some(slim_root_state(sent_state));
        }
    }

    /// Record that the last request carried the current local revision.
    #[cfg(test)]
    pub fn mark_sent(&mut self, owner_key: &KeySetId) {
        if let Some(info) = self.map.get_mut(owner_key) {
            info.sent_revision = Some(info.local_revision);
        }
    }

    /// The node confirmed the last request: promote its in-flight state to
    /// `last_synced_state` and acknowledge the revision it carried.
    /// A confirmation also clears an earlier send error.
    pub fn mark_acked(&mut self, owner_key: &KeySetId) {
        if let Some(info) = self.map.get_mut(owner_key) {
            let revision = info.sent_revision.take().unwrap_or(info.local_revision);
            info.acked_revision = info.acked_revision.max(revision);
            if let Some(acked_state) = info.in_flight_state.take() {
                info.last_synced_state = Some(acked_state);
            }
            info.reput_attempts = 0;
            info.next_retry_at = None;
            if matches!(info.sync_status, BoardSyncStatus::Error(_)) {
                info.sync_status = BoardSyncStatus::Subscribed;
            }
        }
    }

    /// True when the node has not confirmed every local change, regardless of
    /// how old the change is.
    pub fn has_unacked(&self, owner_key: &KeySetId) -> bool {
        self.map
            .get(owner_key)
            .is_some_and(|info| info.local_revision > info.acked_revision)
    }

    /// True when any board is currently waiting in `BoardSyncStatus::Subscribing`.
    pub fn has_subscribing_boards(&self) -> bool {
        self.map
            .values()
            .any(|info| info.sync_status == BoardSyncStatus::Subscribing)
    }

    /// Number of boards currently in `BoardSyncStatus::Subscribing`.
    pub fn subscribing_count(&self) -> usize {
        self.map
            .values()
            .filter(|info| info.sync_status == BoardSyncStatus::Subscribing)
            .count()
    }

    /// True when at least one `Disconnected` board is ready to be dispatched
    /// (cooldown elapsed, if any).
    pub fn has_disconnected_boards_ready(&self) -> bool {
        let now = now_ms();
        self.map.values().any(|info| {
            info.sync_status == BoardSyncStatus::Disconnected
                && info.next_retry_at.is_none_or(|at| now >= at)
        })
    }

    /// Schedule a backoff retry for `owner_key` after a `not found` or failed
    /// subscription. Returns `Some(delay_ms)` when a retry was scheduled, or
    /// `None` if the board hit `MAX_CONSECUTIVE_REPUTS` and was paused in `Error`.
    pub fn schedule_retry_with_backoff(
        &mut self,
        owner_key: &KeySetId,
        initial_delay_ms: u64,
    ) -> Option<u64> {
        self.schedule_retry_with_backoff_at(owner_key, initial_delay_ms, now_ms())
    }

    fn schedule_retry_with_backoff_at(
        &mut self,
        owner_key: &KeySetId,
        initial_delay_ms: u64,
        current_time: f64,
    ) -> Option<u64> {
        let info = self.map.get_mut(owner_key)?;
        if info.reput_attempts >= MAX_CONSECUTIVE_REPUTS {
            info.sync_status = BoardSyncStatus::Error(
                "Sync paused after repeated retries — click Retry to try again".to_string(),
            );
            info.subscribing_since = None;
            info.in_flight_state = None;
            info.sent_revision = None;
            info.next_retry_at = None;
            return None;
        }
        let delay_ms = retry_backoff_ms(initial_delay_ms, info.reput_attempts);
        info.reput_attempts = info.reput_attempts.saturating_add(1);
        info.sync_status = BoardSyncStatus::Disconnected;
        info.subscribing_since = None;
        info.in_flight_state = None;
        info.sent_revision = None;
        info.next_retry_at = Some(current_time + delay_ms as f64);
        Some(delay_ms)
    }

    /// Clear retry counters/cooldowns for all boards after a fresh WebSocket reconnect.
    pub fn reset_all_retries_on_reconnect(&mut self) {
        for info in self.map.values_mut() {
            info.reput_attempts = 0;
            info.next_retry_at = None;
        }
    }

    /// Clear retry counters/cooldown for one board (used by manual Retry).
    pub fn reset_retries_for_board(&mut self, owner_key: &KeySetId) {
        if let Some(info) = self.map.get_mut(owner_key) {
            info.reput_attempts = 0;
            info.next_retry_at = None;
        }
    }

    /// Next delay (ms) until either a `Subscribing` board hits its backoff timeout
    /// or a cooled-down `Disconnected` board becomes eligible to retry.
    pub fn next_reput_check_delay_ms(&self) -> Option<u64> {
        let now = now_ms();
        let mut earliest: Option<u64> = None;
        for info in self.map.values() {
            let candidate = match info.sync_status {
                BoardSyncStatus::Subscribing => info.subscribing_since.map(|started| {
                    let timeout = reput_backoff_ms(info.reput_attempts) as f64;
                    let remaining = (started + timeout - now).max(1_000.0);
                    (remaining as u64).saturating_add(1_000)
                }),
                BoardSyncStatus::Disconnected => info.next_retry_at.map(|at| {
                    let remaining = (at - now).max(1_000.0);
                    (remaining as u64).saturating_add(500)
                }),
                _ => None,
            };
            if let Some(ms) = candidate {
                earliest = Some(earliest.map_or(ms, |cur| cur.min(ms)));
            }
        }
        earliest
    }

    /// True while a local change has not been confirmed by the node.
    pub fn is_syncing(&self, owner_key: &KeySetId) -> bool {
        self.map.get(owner_key).is_some_and(|info| {
            info.local_revision > info.acked_revision
                && info
                    .last_change_at
                    .is_some_and(|at| now_ms() - at < SYNCING_VISIBLE_MS)
        })
    }

    pub fn update_last_synced_state(&mut self, owner_key: &KeySetId, state: &ChatBoardStateV1) {
        if let Some(sync_info) = self.map.get_mut(owner_key) {
            sync_info.last_synced_state = Some(slim_root_state(state));
        }
    }

    pub fn get_owner_vk_for_instance_id(
        &self,
        instance_id: &ContractInstanceId,
    ) -> Option<KeySetId> {
        let result = self.instances.get(instance_id).copied();
        if result.is_some() {
            debug!("Found owner key for contract ID {}", instance_id);
        } else {
            debug!("No owner key found for contract ID {}", instance_id);
            // Log all known mappings to help debug
            for (id, vk) in &self.instances {
                debug!(
                    "Known mapping: contract ID {} -> owner key {:?}",
                    id,
                    MemberId::from(*vk)
                );
            }
        }
        result
    }

    pub fn boards_awaiting_subscription(&mut self) -> HashMap<KeySetId, ChatBoardStateV1> {
        let mut eligible: Vec<(KeySetId, ChatBoardStateV1)> = Vec::new();
        let mut timed_out_retry: Vec<KeySetId> = Vec::new();
        let mut timed_out_exhausted: Vec<KeySetId> = Vec::new();
        let boards = BOARDS.peek();
        let current_board_key = CURRENT_BOARD.peek().owner_key;
        let current_time = now_ms();
        let mut active_subscribing = 0usize;

        for (key, board_data) in boards.map.iter() {
            // A read-only visitor never puts its empty state: the board is
            // fetched with a GET and the local identity is not published.
            // Likewise, an HD-vault restored or backup-imported placeholder
            // (`owner_member_id == [0; 32]`) must NEVER be PUT; it is fetched
            // via `placeholder_boards_awaiting_fetch()`.
            // Archived boards stay dormant unless the user explicitly opens them.
            if board_data.spectator
                || board_data.is_placeholder_state()
                || (boards.is_archived(*key) && current_board_key != Some(*key))
            {
                if !self.map.contains_key(key) {
                    self.register_new_board(*key);
                }
                continue;
            }

            // Register new boards automatically
            if !self.map.contains_key(key) {
                self.register_new_board(*key);
            }

            let sync_info = self.map.get(key).unwrap();

            // Add board to awaiting list if it's disconnected and cooldown elapsed.
            if sync_info.sync_status == BoardSyncStatus::Disconnected {
                if sync_info
                    .next_retry_at
                    .is_none_or(|retry_at| current_time >= retry_at)
                {
                    eligible.push((*key, slim_root_state(&board_data.board_state)));
                }
                continue;
            }

            // Check for subscription timeout using exponential backoff; cap total
            // consecutive retries so a stuck contract cannot storm the node forever.
            if sync_info.sync_status == BoardSyncStatus::Subscribing {
                let timeout_ms = reput_backoff_ms(sync_info.reput_attempts) as f64;
                if let Some(started_at) = sync_info.subscribing_since {
                    let elapsed_ms = current_time - started_at;
                    if elapsed_ms >= timeout_ms {
                        if sync_info.reput_attempts >= MAX_CONSECUTIVE_REPUTS {
                            warn!(
                                "Subscription timeout for board {:?} after {:.1}s ({} retries exhausted) — pausing automatic re-PUT",
                                MemberId::from(*key),
                                elapsed_ms / 1000.0,
                                sync_info.reput_attempts
                            );
                            timed_out_exhausted.push(*key);
                        } else {
                            warn!(
                                "Subscription timeout for board {:?} after {:.1}s (attempt {}/{}) - will re-PUT contract",
                                MemberId::from(*key),
                                elapsed_ms / 1000.0,
                                sync_info.reput_attempts + 1,
                                MAX_CONSECUTIVE_REPUTS
                            );
                            timed_out_retry.push(*key);
                            eligible.push((*key, slim_root_state(&board_data.board_state)));
                        }
                        continue;
                    }
                }
                active_subscribing += 1;
            }
        }

        for key in &timed_out_exhausted {
            if let Some(sync_info) = self.map.get_mut(key) {
                sync_info.sync_status = BoardSyncStatus::Error(
                    "Sync timed out after repeated retries — click Retry to try again".to_string(),
                );
                sync_info.subscribing_since = None;
                sync_info.in_flight_state = None;
                sync_info.sent_revision = None;
                sync_info.next_retry_at = None;
            }
        }

        // Prioritize the currently active board first so it never waits behind
        // background boards when MAX_CONCURRENT_BOARD_PUTS throttles startup.
        if let Some(active_key) = current_board_key {
            if let Some(pos) = eligible.iter().position(|(k, _)| *k == active_key) {
                if pos > 0 {
                    let item = eligible.remove(pos);
                    eligible.insert(0, item);
                }
            }
        }

        let available_slots = MAX_CONCURRENT_BOARD_PUTS.saturating_sub(active_subscribing);
        let mut boards_awaiting_subscription = HashMap::new();
        for (key, state) in eligible.into_iter().take(available_slots) {
            if let Some(sync_info) = self.map.get_mut(&key) {
                if timed_out_retry.contains(&key) {
                    sync_info.reput_attempts = sync_info.reput_attempts.saturating_add(1);
                }
                if sync_info.sync_status == BoardSyncStatus::Subscribing {
                    sync_info.sync_status = BoardSyncStatus::Disconnected;
                    sync_info.subscribing_since = None;
                    sync_info.in_flight_state = None;
                    sync_info.sent_revision = None;
                }
                sync_info.next_retry_at = None;
            }
            boards_awaiting_subscription.insert(key, state);
        }

        // Any timed-out board that did not fit into this concurrency batch still
        // transitions to Disconnected so the next batch picks it up once a slot frees.
        for key in &timed_out_retry {
            if !boards_awaiting_subscription.contains_key(key) {
                if let Some(sync_info) = self.map.get_mut(key) {
                    sync_info.reput_attempts = sync_info.reput_attempts.saturating_add(1);
                    sync_info.sync_status = BoardSyncStatus::Disconnected;
                    sync_info.subscribing_since = None;
                    sync_info.in_flight_state = None;
                    sync_info.sent_revision = None;
                }
            }
        }

        boards_awaiting_subscription
    }

    /// Returns non-spectator placeholder boards (e.g. restored from HD vault or
    /// imported from a backup) that are disconnected or timed out waiting for
    /// their first verified `GET` response. These boards MUST be fetched via
    /// `ContractRequest::Get` (never `ContractRequest::Put`).
    pub fn placeholder_boards_awaiting_fetch(&mut self) -> Vec<KeySetId> {
        let mut placeholders = Vec::new();
        let boards = BOARDS.peek();
        let current_board_key = CURRENT_BOARD.peek().owner_key;
        let current_time = now_ms();

        for (key, board_data) in boards.map.iter() {
            if board_data.spectator
                || !board_data.is_placeholder_state()
                || (boards.is_archived(*key) && current_board_key != Some(*key))
            {
                continue;
            }
            if !self.map.contains_key(key) {
                self.register_new_board(*key);
            }
            let sync_info = self.map.get(key).unwrap();
            if sync_info.sync_status == BoardSyncStatus::Disconnected {
                placeholders.push(*key);
            } else if sync_info.sync_status == BoardSyncStatus::Subscribing {
                if let Some(started_at) = sync_info.subscribing_since {
                    let elapsed_ms = current_time - started_at;
                    if elapsed_ms >= REPUT_DELAY_MS as f64 {
                        warn!(
                            "Placeholder fetch timeout for board {:?} after {:.1}s - will retry GET",
                            MemberId::from(*key),
                            elapsed_ms / 1000.0
                        );
                        placeholders.push(*key);
                    }
                }
            }
        }

        for key in &placeholders {
            if let Some(sync_info) = self.map.get_mut(key) {
                sync_info.sync_status = BoardSyncStatus::Disconnected;
                sync_info.subscribing_since = None;
            }
        }

        placeholders
    }

    /// Returns a map of boards for which an update should be sent to the network.
    /// Does not advance `last_synced_state` — that is promoted only on node ACK.
    pub fn needs_to_send_update(&mut self) -> HashMap<KeySetId, ChatBoardStateV1> {
        let mut boards_needing_update = HashMap::new();
        let boards = BOARDS.peek();
        let current_board_key = CURRENT_BOARD.peek().owner_key;

        debug!(
            "Checking for boards that need updates, total boards: {}",
            boards.map.len()
        );

        for (key, board_data) in boards.map.iter() {
            // A read-only visitor or unhydrated placeholder has nothing to publish.
            // Archived boards do not sync in the background while closed.
            if board_data.spectator
                || board_data.is_placeholder_state()
                || (boards.is_archived(*key) && current_board_key != Some(*key))
            {
                continue;
            }
            // Register new boards automatically
            if !self.map.contains_key(key) {
                info!("Registering new board: {:?}", key);
                self.register_new_board(*key);
            }

            let sync_info = self.map.get(key).unwrap();
            let sync_status = &sync_info.sync_status;
            // Compare against the in-flight snapshot (if a request is currently on
            // the wire) so duplicate ticks don't spam identical updates, while still
            // falling back to `last_synced_state` if the in-flight request fails or
            // disconnects.
            let baseline = sync_info
                .in_flight_state
                .as_ref()
                .or(sync_info.last_synced_state.as_ref());
            let has_baseline = baseline.is_some();
            let highest_sent_or_acked = sync_info
                .sent_revision
                .map_or(sync_info.acked_revision, |s| s.max(sync_info.acked_revision));
            let revision_pending =
                has_baseline && sync_info.local_revision > highest_sent_or_acked;
            let slim_state = slim_root_state(&board_data.board_state);
            let states_match = baseline == Some(&slim_state) && !revision_pending;

            debug!(
                "Board {:?} - sync status: {:?}, has baseline: {}, states match: {}",
                MemberId::from(key),
                sync_status,
                has_baseline,
                states_match
            );

            if let Some(last_state) = baseline {
                debug!(
                    "Board {:?} - baseline: {} members/{} member_info, current: {} members/{} member_info",
                    MemberId::from(key),
                    last_state.members.members.len(),
                    last_state.member_info.member_info.len(),
                    board_data.board_state.members.members.len(),
                    board_data.board_state.member_info.member_info.len(),
                );
            }

            // Add board to update list if it's subscribed and the state has changed
            if *sync_status == BoardSyncStatus::Subscribed {
                if !states_match {
                    info!(
                        "Board {:?} needs update - state has changed",
                        MemberId::from(key)
                    );
                    boards_needing_update.insert(*key, slim_state);
                } else {
                    debug!(
                        "Board {:?} doesn't need update - state unchanged",
                        MemberId::from(key)
                    );
                }
            } else {
                debug!(
                    "Board {:?} doesn't need update - not subscribed (status: {:?})",
                    MemberId::from(key),
                    sync_status
                );
            }
        }

        info!(
            "Found {} boards needing updates",
            boards_needing_update.len()
        );
        boards_needing_update
    }

    /// Last state confirmed by the network for this board, if any.
    pub fn last_synced_state(&self, owner_key: &KeySetId) -> Option<ChatBoardStateV1> {
        self.map
            .get(owner_key)
            .and_then(|info| info.last_synced_state.clone())
    }
}

/// Ask the synchronizer to publish the board again after an error.
///
/// Resetting to `Disconnected` makes `ProcessBoards` send the whole state with
/// a PUT; that also recovers boards that never finished subscribing.
pub fn retry_board_sync(owner_key: KeySetId) {
    let contract_id = *owner_vk_to_contract_key(&owner_key).id();
    crate::components::app::put_guard::clear_contract(&contract_id);
    SYNC_INFO.with_mut(|info| {
        info.reset_retries_for_board(&owner_key);
        info.update_sync_status(&owner_key, BoardSyncStatus::Disconnected);
    });
    crate::components::app::mark_needs_sync(owner_key);
}

/// Test hook: put a board in the error state so the "Sync failed" chip and its
/// Retry can be exercised without a node failure. Reachable from the
/// Developer section of Board Settings.
pub fn simulate_board_error(owner_key: KeySetId) {
    SYNC_INFO.with_mut(|info| {
        info.register_new_board(owner_key);
        info.update_sync_status(
            &owner_key,
            BoardSyncStatus::Error("Simulated sync error".to_string()),
        );
    });
}

#[derive(Clone, PartialEq, Debug)]
pub enum BoardSyncStatus {
    Disconnected,

    Subscribing,

    Subscribed,

    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn board() -> KeySetId {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
        fora_core::crypto::ForaSigningKey::from_bytes(&seed).key_set_id()
    }

    #[test]
    fn a_change_syncs_until_the_node_confirms_it() {
        let mut info = SyncInfo::new();
        let board = board();
        info.register_new_board(board);
        assert!(!info.is_syncing(&board));

        info.mark_local_change(&board);
        assert!(info.is_syncing(&board));

        info.mark_sent(&board);
        assert!(info.is_syncing(&board));

        info.mark_acked(&board);
        assert!(!info.is_syncing(&board));
        assert!(!info.has_unacked(&board));
    }

    #[test]
    fn a_change_after_the_send_stays_pending() {
        let mut info = SyncInfo::new();
        let board = board();
        info.register_new_board(board);

        info.mark_local_change(&board);
        info.mark_sent(&board);
        // A second change lands while the first request is in flight.
        info.mark_local_change(&board);
        info.mark_acked(&board);

        assert!(info.has_unacked(&board));
        assert!(info.is_syncing(&board));
    }

    #[test]
    fn a_confirmation_clears_a_send_error() {
        let mut info = SyncInfo::new();
        let board = board();
        info.register_new_board(board);
        info.mark_local_change(&board);
        info.update_sync_status(&board, BoardSyncStatus::Error("offline".to_string()));

        info.mark_sent(&board);
        info.mark_acked(&board);

        assert_eq!(info.sync_status_of(&board), Some(BoardSyncStatus::Subscribed));
    }

    #[test]
    fn last_synced_state_advances_only_on_ack_and_reverts_on_disconnect() {
        let mut info = SyncInfo::new();
        let board = board();
        info.register_new_board(board);
        let initial = ChatBoardStateV1::default();
        info.update_last_synced_state(&board, &initial);

        let mut modified = ChatBoardStateV1::default();
        modified.configuration.configuration.configuration_version = 7;

        info.mark_local_change(&board);
        let rev = info.local_revision_of(&board);
        info.mark_sent_revision(&board, rev, &modified);

        // Sending does NOT advance last_synced_state until the node ACKs.
        assert_eq!(info.last_synced_state(&board), Some(slim_root_state(&initial)));

        // Disconnecting discards the in-flight snapshot while preserving the confirmed baseline.
        info.update_sync_status(&board, BoardSyncStatus::Disconnected);
        assert_eq!(info.last_synced_state(&board), Some(slim_root_state(&initial)));
        assert!(info.has_unacked(&board));

        // Re-sending and receiving an ACK promotes the in-flight state.
        info.mark_sent_revision(&board, rev, &modified);
        info.mark_acked(&board);
        assert_eq!(info.last_synced_state(&board), Some(slim_root_state(&modified)));
        assert!(!info.has_unacked(&board));
    }

    #[test]
    fn retry_backoff_scales_and_caps_then_pauses_after_max_attempts() {
        let mut info = SyncInfo::new();
        let b = board();
        info.register_new_board(b);

        let mut delays = Vec::new();
        for i in 0..MAX_CONSECUTIVE_REPUTS {
            let d = info
                .schedule_retry_with_backoff_at(&b, 15_000, 1_000.0 + (i as f64) * 100.0)
                .expect("should schedule retry under cap");
            delays.push(d);
            assert_eq!(info.sync_status_of(&b), Some(BoardSyncStatus::Disconnected));
        }
        assert_eq!(delays, vec![15_000, 30_000, 60_000, 120_000, 240_000]);

        // Attempt beyond MAX_CONSECUTIVE_REPUTS transitions to Error and stops retrying.
        assert_eq!(
            info.schedule_retry_with_backoff_at(&b, 15_000, 500_000.0),
            None
        );
        assert!(matches!(
            info.sync_status_of(&b),
            Some(BoardSyncStatus::Error(_))
        ));

        // Reconnect / ACK / manual reset clears the counter cleanly.
        info.reset_retries_for_board(&b);
        assert_eq!(
            info.schedule_retry_with_backoff_at(&b, 15_000, 600_000.0),
            Some(15_000)
        );
    }

    #[test]
    fn reput_backoff_caps_at_reput_max_delay() {
        assert_eq!(reput_backoff_ms(0), REPUT_DELAY_MS);
        assert_eq!(reput_backoff_ms(1), (REPUT_DELAY_MS * 2).min(REPUT_MAX_DELAY_MS));
        assert_eq!(reput_backoff_ms(5), REPUT_MAX_DELAY_MS);
    }
}
