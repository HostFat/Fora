//! Per-contract `ContractRequest::Put` deduplication and cooldown guard.
//!
//! Prevents tight retry loops or overlapping startup/migration callers from
//! flooding the local Freenet node with duplicate streaming `PUT` requests for
//! the same contract (which can saturate UDP streams into `stream_stall`).

use freenet_stdlib::prelude::ContractInstanceId;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

/// Suppress identical `(contract_id, state_hash)` `PUT` requests while an
/// earlier `PUT` for the same contract is still unconfirmed within this window.
pub const SAME_STATE_PUT_COOLDOWN_MS: i64 = 30_000;

/// Minimum interval between overlapping unconfirmed `PUT`s for the same
/// contract even when the serialized state bytes changed.
pub const IN_FLIGHT_PUT_MIN_INTERVAL_MS: i64 = 5_000;

/// Evict idle entries older than 5 minutes once the table grows past this size.
const PRUNE_THRESHOLD: usize = 256;
const STALE_ENTRY_MS: i64 = 300_000;

#[derive(Clone, Debug)]
struct RecentPut {
    sent_at_ms: i64,
    state_hash: [u8; 32],
    in_flight: bool,
}

#[derive(Default)]
struct PutGuardState {
    entries: HashMap<ContractInstanceId, RecentPut>,
}

static PUT_GUARD: LazyLock<Mutex<PutGuardState>> =
    LazyLock::new(|| Mutex::new(PutGuardState::default()));

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

impl PutGuardState {
    fn try_begin_at(
        &mut self,
        contract_id: ContractInstanceId,
        state_bytes: &[u8],
        now_ms: i64,
    ) -> bool {
        let state_hash = *blake3::hash(state_bytes).as_bytes();
        if let Some(prev) = self.entries.get(&contract_id) {
            if prev.in_flight {
                let elapsed = now_ms.saturating_sub(prev.sent_at_ms);
                if prev.state_hash == state_hash && elapsed < SAME_STATE_PUT_COOLDOWN_MS {
                    return false;
                }
                if elapsed < IN_FLIGHT_PUT_MIN_INTERVAL_MS {
                    return false;
                }
            }
        }
        if self.entries.len() >= PRUNE_THRESHOLD {
            self.entries
                .retain(|_, v| v.in_flight || now_ms.saturating_sub(v.sent_at_ms) < STALE_ENTRY_MS);
        }
        self.entries.insert(
            contract_id,
            RecentPut {
                sent_at_ms: now_ms,
                state_hash,
                in_flight: true,
            },
        );
        true
    }

    fn note_completed(&mut self, contract_id: &ContractInstanceId) {
        if let Some(entry) = self.entries.get_mut(contract_id) {
            entry.in_flight = false;
        }
    }

    fn clear_contract(&mut self, contract_id: &ContractInstanceId) {
        self.entries.remove(contract_id);
    }

    fn reset(&mut self) {
        self.entries.clear();
    }
}

/// Attempt to claim an outbound `PUT` slot for `contract_id`.
/// Returns `false` if a duplicate or too-frequent unconfirmed `PUT` is already
/// in flight and this send should be suppressed.
pub fn try_begin_put(contract_id: ContractInstanceId, state_bytes: &[u8]) -> bool {
    let mut guard = PUT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    guard.try_begin_at(contract_id, state_bytes, now_ms())
}

/// Roll back an in-flight claim when writing the request to the WebSocket fails.
pub fn abort_put(contract_id: &ContractInstanceId) {
    let mut guard = PUT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    guard.clear_contract(contract_id);
}

/// Mark a contract's in-flight `PUT` as confirmed upon receiving `PutResponse`.
pub fn note_put_completed(contract_id: &ContractInstanceId) {
    let mut guard = PUT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    guard.note_completed(contract_id);
}

/// Clear any cooldown for `contract_id` (used on explicit user-initiated retry).
pub fn clear_contract(contract_id: &ContractInstanceId) {
    let mut guard = PUT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    guard.clear_contract(contract_id);
}

/// Clear all in-flight tracking after WebSocket disconnect.
pub fn reset_on_disconnect() {
    let mut guard = PUT_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    guard.reset();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> ContractInstanceId {
        ContractInstanceId::new([byte; 32])
    }

    #[test]
    fn suppresses_duplicate_in_flight_put_within_cooldown() {
        let mut guard = PutGuardState::default();
        let c = id(1);
        assert!(guard.try_begin_at(c, b"state-a", 1_000));
        // Identical state within 30s is suppressed.
        assert!(!guard.try_begin_at(c, b"state-a", 5_000));
        assert!(!guard.try_begin_at(c, b"state-a", 30_999));
        // Allowed again once the 30s window elapses.
        assert!(guard.try_begin_at(c, b"state-a", 31_000));
    }

    #[test]
    fn throttles_different_state_while_in_flight_but_allows_after_ack() {
        let mut guard = PutGuardState::default();
        let c = id(2);
        assert!(guard.try_begin_at(c, b"state-1", 1_000));
        // Different state within 5s while unconfirmed is throttled.
        assert!(!guard.try_begin_at(c, b"state-2", 4_000));
        // After 5s, a newer state is allowed even if still unconfirmed.
        assert!(guard.try_begin_at(c, b"state-2", 6_000));
        // Once PutResponse confirms it, a subsequent PUT goes through immediately.
        guard.note_completed(&c);
        assert!(guard.try_begin_at(c, b"state-2", 6_100));
    }

    #[test]
    fn independent_contracts_do_not_block_each_other() {
        let mut guard = PutGuardState::default();
        assert!(guard.try_begin_at(id(10), b"same", 1_000));
        assert!(guard.try_begin_at(id(11), b"same", 1_000));
    }

    #[test]
    fn clear_and_reset_unblock_immediately() {
        let mut guard = PutGuardState::default();
        let c = id(3);
        assert!(guard.try_begin_at(c, b"state-a", 1_000));
        assert!(!guard.try_begin_at(c, b"state-a", 2_000));
        guard.clear_contract(&c);
        assert!(guard.try_begin_at(c, b"state-a", 2_000));
        guard.reset();
        assert!(guard.try_begin_at(c, b"state-a", 2_000));
    }
}
