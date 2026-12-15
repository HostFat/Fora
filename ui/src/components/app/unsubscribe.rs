//! Client-side Freenet contract subscription tracking and `ContractRequest::Unsubscribe`
//! dispatch (`freenet-stdlib` >= 0.12.4 / `freenet-core` >= 0.2.178).
//!
//! Each WebSocket client connection has a fixed per-client subscription budget
//! (`MAX_NODE_SUBSCRIPTIONS = 500`). Tracking every outgoing subscribe-bearing
//! `ContractRequest` at the single `send_client_request` choke point lets Fora:
//! - avoid redundant `Unsubscribe` frames for contracts that were never subscribed,
//! - free node subscription slots immediately on LRU eviction, forum removal,
//!   Spectator exit, and Imageboard navigation / unwatch / hide / NSFW toggle-off,
//! - expose an accurate live `Subscriptions: X / 500` diagnostic counter in About.

use dioxus::prelude::*;
use freenet_stdlib::client_api::{ContractRequest, ContractResponse};
use freenet_stdlib::prelude::ContractInstanceId;
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

/// Per-WebSocket-client subscription limit enforced by `freenet-core`
/// (`MAX_SUBSCRIPTIONS_PER_CLIENT`).
pub const MAX_NODE_SUBSCRIPTIONS: usize = 500;

static ACTIVE_SUBSCRIPTIONS: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Reactive mirror of `ACTIVE_SUBSCRIPTIONS.len()` for the About modal.
pub static ACTIVE_SUBSCRIPTION_COUNT: GlobalSignal<usize> = Global::new(|| 0);

fn sync_count_signal(count: usize) {
    #[cfg(target_arch = "wasm32")]
    {
        crate::util::defer(move || {
            *ACTIVE_SUBSCRIPTION_COUNT.write() = count;
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = count;
    }
}

/// Current number of contracts believed to hold an active subscription slot on
/// the connected Freenet node.
pub fn active_subscription_count() -> usize {
    ACTIVE_SUBSCRIPTIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .len()
}

/// Returns `true` if this client currently tracks an active subscription for `id`.
pub fn is_subscribed(id: &ContractInstanceId) -> bool {
    ACTIVE_SUBSCRIPTIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(id)
}

fn mark_subscribed(id: ContractInstanceId) -> bool {
    let (inserted, len) = {
        let mut guard = ACTIVE_SUBSCRIPTIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let inserted = guard.insert(id);
        (inserted, guard.len())
    };
    if inserted {
        sync_count_signal(len);
    }
    inserted
}

fn mark_unsubscribed(id: &ContractInstanceId) -> bool {
    let (removed, len) = {
        let mut guard = ACTIVE_SUBSCRIPTIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let removed = guard.remove(id);
        (removed, guard.len())
    };
    if removed {
        sync_count_signal(len);
    }
    removed
}

/// Clear all tracked subscriptions when the WebSocket connection drops or resets.
pub fn clear_all() {
    let had_any = {
        let mut guard = ACTIVE_SUBSCRIPTIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let had = !guard.is_empty();
        guard.clear();
        had
    };
    if had_any {
        sync_count_signal(0);
    }
    crate::components::app::imageboard_contract::clear_ib_subscription_tracking_on_disconnect();
}

/// Subscription state delta derived from an outgoing `ContractRequest`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutgoingSubscriptionEffect {
    Subscribe(ContractInstanceId),
    Unsubscribe(ContractInstanceId),
}

/// Inspect an outgoing `ContractRequest` before it is moved into `WebApi::send`.
pub fn outgoing_subscription_effect(
    request: &ContractRequest<'_>,
) -> Option<OutgoingSubscriptionEffect> {
    match request {
        ContractRequest::Subscribe { key, .. } => Some(OutgoingSubscriptionEffect::Subscribe(*key)),
        ContractRequest::Get {
            key,
            subscribe: true,
            ..
        } => Some(OutgoingSubscriptionEffect::Subscribe(*key)),
        ContractRequest::Put {
            contract,
            subscribe: true,
            ..
        } => Some(OutgoingSubscriptionEffect::Subscribe(*contract.key().id())),
        ContractRequest::Unsubscribe { key } => Some(OutgoingSubscriptionEffect::Unsubscribe(*key)),
        _ => None,
    }
}

/// Apply a previously extracted `OutgoingSubscriptionEffect` after `WebApi::send` succeeds.
pub fn apply_outgoing_subscription_effect(effect: OutgoingSubscriptionEffect) {
    match effect {
        OutgoingSubscriptionEffect::Subscribe(id) => {
            mark_subscribed(id);
        }
        OutgoingSubscriptionEffect::Unsubscribe(id) => {
            mark_unsubscribed(&id);
        }
    }
}

/// Record subscription side effects of an outgoing `ContractRequest` sent via
/// `send_client_request` (used directly in unit tests).
#[cfg(test)]
pub fn note_outgoing_contract_request(request: &ContractRequest<'_>) {
    if let Some(effect) = outgoing_subscription_effect(request) {
        apply_outgoing_subscription_effect(effect);
    }
}

/// Reconcile local subscription tracking against an incoming `ContractResponse`.
pub fn note_contract_response(response: &ContractResponse) {
    match response {
        ContractResponse::SubscribeResponse { key, subscribed } => {
            if *subscribed {
                mark_subscribed(*key.id());
            } else {
                mark_unsubscribed(key.id());
            }
        }
        ContractResponse::UnsubscribeResponse {
            instance_id,
            was_subscribed,
        } => {
            mark_unsubscribed(instance_id);
            dioxus::logger::tracing::debug!(
                "Unsubscribed contract {instance_id} (was_subscribed={was_subscribed})"
            );
        }
        ContractResponse::NotFound { instance_id } => {
            mark_unsubscribed(instance_id);
        }
        _ => {}
    }
}

/// Release the node subscription slot for a single contract if this client
/// currently holds one. Safe to call synchronously from inside signal `with_mut`
/// closures or LRU eviction helpers.
pub fn request_unsubscribe(kind: &'static str, contract_id: ContractInstanceId) {
    if !mark_unsubscribed(&contract_id) {
        return;
    }
    dioxus::logger::tracing::debug!(
        "Releasing subscription for {kind} contract {contract_id}"
    );
    #[cfg(all(target_arch = "wasm32", not(feature = "no-sync")))]
    {
        wasm_bindgen_futures::spawn_local(async move {
            let req = freenet_stdlib::client_api::ClientRequest::ContractOp(
                ContractRequest::Unsubscribe { key: contract_id },
            );
            if let Err(err) = crate::components::app::send_client_request(req).await {
                dioxus::logger::tracing::debug!(
                    "Failed to send Unsubscribe for {kind} contract {contract_id}: {err}"
                );
            }
        });
    }
}

/// Release node subscription slots for a batch of contracts in a single async
/// task. Automatically deduplicates and skips contracts that are not currently
/// tracked as subscribed.
pub fn request_unsubscribe_many(
    kind: &'static str,
    ids: impl IntoIterator<Item = ContractInstanceId>,
) {
    let mut to_release = Vec::new();
    let new_len = {
        let mut guard = ACTIVE_SUBSCRIPTIONS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for id in ids {
            if guard.remove(&id) {
                to_release.push(id);
            }
        }
        guard.len()
    };
    if to_release.is_empty() {
        return;
    }
    sync_count_signal(new_len);
    dioxus::logger::tracing::debug!(
        "Releasing {} subscription(s) for {kind}",
        to_release.len()
    );
    #[cfg(all(target_arch = "wasm32", not(feature = "no-sync")))]
    {
        wasm_bindgen_futures::spawn_local(async move {
            for contract_id in to_release {
                let req = freenet_stdlib::client_api::ClientRequest::ContractOp(
                    ContractRequest::Unsubscribe { key: contract_id },
                );
                if let Err(err) = crate::components::app::send_client_request(req).await {
                    dioxus::logger::tracing::debug!(
                        "Failed to send batch Unsubscribe for {kind} contract {contract_id}: {err}"
                    );
                }
            }
        });
    }
}

/// Unsubscribe the main forum contract and every cached companion contract
/// (topics, sections, activity, moderation, shards, metadata, forks, canary,
/// attestations, ephemerals, mod overlays) when a forum is removed from the
/// device or when exiting Spectator preview mode.
pub fn unsubscribe_all_for_board(board_key: fora_core::crypto::KeySetId) {
    let mut ids: Vec<ContractInstanceId> = Vec::new();
    ids.push(*crate::util::owner_vk_to_contract_key(&board_key).id());

    crate::components::app::topic_contract::TOPIC_CACHE.with_mut(|topics| {
        topics.retain(|id, conv| {
            if conv.params.board_owner == board_key {
                ids.push(*id);
                false
            } else {
                true
            }
        });
    });

    crate::components::app::section_contract::SECTION_BOARDS.with_mut(|sections| {
        sections.retain(|id, sb| {
            if sb.params.owner == board_key {
                ids.push(*id);
                false
            } else {
                true
            }
        });
    });

    crate::components::app::activity_contract::ACTIVITY_BOARDS.with_mut(|boards| {
        boards.retain(|id, ab| {
            if ab.params.owner == board_key {
                ids.push(*id);
                false
            } else {
                true
            }
        });
    });

    crate::components::app::moderation_contract::MODERATION_BOARDS.with_mut(|boards| {
        boards.retain(|id, mb| {
            if mb.params.owner == board_key {
                ids.push(*id);
                false
            } else {
                true
            }
        });
    });

    crate::components::app::member_contract::MEMBER_SHARDS.with_mut(|shards| {
        shards.retain(|id, ms| {
            if ms.params.owner == board_key {
                ids.push(*id);
                false
            } else {
                true
            }
        });
    });

    crate::components::app::profile_contract::PROFILE_SHARDS.with_mut(|shards| {
        shards.retain(|id, ps| {
            if ps.params.owner == board_key {
                ids.push(*id);
                false
            } else {
                true
            }
        });
    });

    crate::components::app::secret_contract::SECRET_SHARDS.with_mut(|shards| {
        shards.retain(|id, ss| {
            if ss.params.owner == board_key {
                ids.push(*id);
                false
            } else {
                true
            }
        });
    });

    ids.push(*crate::components::app::topic_meta_contract::meta_key_for(board_key).id());
    crate::components::app::topic_meta_contract::TOPIC_META_STATES.with_mut(|m| {
        m.remove(&board_key);
    });

    ids.push(*crate::components::app::fork_contract::fork_key_for(board_key).id());
    crate::components::app::fork_contract::FORK_STATES.with_mut(|m| {
        m.remove(&board_key);
    });

    ids.push(*crate::components::app::canary_contract::canary_key(board_key).id());
    crate::components::app::canary_contract::CANARY_STATES.with_mut(|m| {
        m.remove(&board_key);
    });

    ids.push(*crate::components::app::attestation_contract::attestation_key_for(board_key).id());
    crate::components::app::attestation_contract::ATTESTATION_STATES.with_mut(|m| {
        m.remove(&board_key);
    });

    ids.extend(crate::components::app::ephemeral_contract::collect_and_clear_board_contracts(
        board_key,
    ));

    ids.extend(crate::components::app::mod_overlay_contract::collect_and_clear_board_contracts(
        board_key,
    ));

    request_unsubscribe_many("removed_board", ids);
}

#[cfg(test)]
mod tests {
    use super::*;
    use freenet_stdlib::prelude::{CodeHash, ContractKey};

    static TEST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

    fn sample_id(seed: u8) -> ContractInstanceId {
        ContractInstanceId::new([seed; 32])
    }

    #[test]
    fn tracks_subscribe_get_and_unsubscribe() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_all();

        let id1 = sample_id(1);
        let id2 = sample_id(2);
        let id3 = sample_id(3);

        note_outgoing_contract_request(&ContractRequest::Subscribe {
            key: id1,
            summary: None,
        });
        note_outgoing_contract_request(&ContractRequest::Get {
            key: id2,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        });
        note_outgoing_contract_request(&ContractRequest::Get {
            key: id3,
            return_contract_code: false,
            subscribe: false,
            blocking_subscribe: false,
        });

        assert!(is_subscribed(&id1));
        assert!(is_subscribed(&id2));
        assert!(!is_subscribed(&id3));
        assert_eq!(active_subscription_count(), 2);

        request_unsubscribe("test", id1);
        assert!(!is_subscribed(&id1));
        assert_eq!(active_subscription_count(), 1);

        // Second unsubscribe on the same contract is a clean no-op.
        request_unsubscribe("test", id1);
        assert_eq!(active_subscription_count(), 1);

        clear_all();
        assert_eq!(active_subscription_count(), 0);
    }

    #[test]
    fn reconciles_subscribe_failure_not_found_and_unsubscribe_response() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_all();

        let id1 = sample_id(11);
        let id2 = sample_id(12);
        let id3 = sample_id(13);

        for id in [id1, id2, id3] {
            note_outgoing_contract_request(&ContractRequest::Subscribe {
                key: id,
                summary: None,
            });
        }
        assert_eq!(active_subscription_count(), 3);

        note_contract_response(&ContractResponse::SubscribeResponse {
            key: ContractKey::from_id_and_code(id1, CodeHash::new([0u8; 32])),
            subscribed: false,
        });
        assert!(!is_subscribed(&id1));
        assert_eq!(active_subscription_count(), 2);

        note_contract_response(&ContractResponse::NotFound { instance_id: id2 });
        assert!(!is_subscribed(&id2));
        assert_eq!(active_subscription_count(), 1);

        note_contract_response(&ContractResponse::UnsubscribeResponse {
            instance_id: id3,
            was_subscribed: true,
        });
        assert!(!is_subscribed(&id3));
        assert_eq!(active_subscription_count(), 0);
    }

    #[test]
    fn batch_unsubscribe_deduplicates_and_skips_untracked() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_all();

        let id1 = sample_id(21);
        let id2 = sample_id(22);
        let id3 = sample_id(23);

        note_outgoing_contract_request(&ContractRequest::Subscribe {
            key: id1,
            summary: None,
        });
        note_outgoing_contract_request(&ContractRequest::Subscribe {
            key: id2,
            summary: None,
        });
        assert_eq!(active_subscription_count(), 2);

        request_unsubscribe_many("batch", [id1, id1, id3]);
        assert!(!is_subscribed(&id1));
        assert!(is_subscribed(&id2));
        assert_eq!(active_subscription_count(), 1);

        clear_all();
    }
}
