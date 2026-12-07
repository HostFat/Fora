//! Recent topic activity, kept outside the board index.
//!
//! The board index no longer changes on every reply. A small per-board
//! activity contract keeps the most recent `MAX_ACTIVITY_ENTRIES` topics so
//! the list can still show reply counts, pending approvals and a recent
//! ordering. A topic that falls out of this window falls back to its index
//! `created_at`.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::member_shards::{
    merge_owner_keys, verify_member_proof, verify_owner_keys_binding, MemberProofV1,
};
use crate::board_state::message::MessageId;
use crate::board_state::sections::SectionId;
use crate::board_state::topics::{AuthorizedTopicActivityV1, TopicActivityV1};
use crate::crypto::{sig_tie_hash, sig_tie_u64, KeySetId, SignatureSet, VerifyingKeySet};
use crate::util::verify_struct;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MAX_ACTIVITY_ENTRIES: usize = 100;
/// Anti-spam per-member quota on a single activity feed: no single non-owner
/// member can evict everyone else by flooding all slots.
pub const MAX_ACTIVITY_ENTRIES_PER_AUTHOR: usize = 16;
pub const MAX_ACTIVITY_COUNT: u32 = 1_000_000;
pub const MAX_PENDING_APPROVALS: u32 = 10_000;

/// Contract parameters for a board or per-section activity feed.
/// `section: None` addresses the board-wide feed (flat `TopicIndex`);
/// `section: Some(id)` addresses one section's activity feed on
/// `SectionedTopicIndex` boards so replies in one section do not contend with
/// or fan out to readers of other sections.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ActivityParametersV1 {
    pub owner: KeySetId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<SectionId>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct ActivityEntryV1 {
    pub topic_id: MessageId,
    pub part: u32,
    pub activity: AuthorizedTopicActivityV1,
    /// Proof that the activity signer is a member (or post-transfer owner) of
    /// `params.owner`. Omitted only when signed by the founding board owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Box<MemberProofV1>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ActivityStateV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<ActivityEntryV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ActivityDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<ActivityEntryV1>,
}

/// Compact summary for incremental Freenet state synchronization: maps
/// `(topic_id, part)` to `(generation, last_activity, sig_tie)` plus an
/// optional eviction retention floor when at `MAX_ACTIVITY_ENTRIES`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct ActivitySummaryV1 {
    #[serde(default)]
    pub has_owner_keys: bool,
    #[serde(default)]
    pub entries: BTreeMap<(MessageId, u32), (u64, i64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<(i64, MessageId, u32)>,
    /// Per-author worst retained `(last_activity, topic_id, part)` for non-owner
    /// authors at `MAX_ACTIVITY_ENTRIES_PER_AUTHOR`, preventing per-author quota spin.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub author_floors: BTreeMap<MemberId, (i64, MessageId, u32)>,
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
}

impl ActivityEntryV1 {
    fn key(&self) -> (MessageId, u32) {
        (self.topic_id, self.part)
    }

    fn version_tuple(&self) -> (u64, i64) {
        (
            self.activity.activity.generation,
            self.activity.activity.last_activity,
        )
    }

    fn summary_tuple(&self) -> (u64, i64, u64) {
        (
            self.activity.activity.generation,
            self.activity.activity.last_activity,
            sig_tie(&self.activity.signature),
        )
    }

    pub fn verify(
        &self,
        _params: &ActivityParametersV1,
        owner_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        if self.activity.activity.topic_id != self.topic_id {
            return Err("activity entry names another topic".to_string());
        }
        if self.activity.activity.part != self.part {
            return Err("activity entry part does not match signed activity part".to_string());
        }
        if self.part > crate::board_state::topics::MAX_TOPIC_PARTS {
            return Err("activity part is out of range".to_string());
        }
        if self.activity.activity.generation == 0 {
            return Err("activity generation must be positive".to_string());
        }
        if self.activity.activity.generation == u64::MAX {
            return Err("activity generation cannot be u64::MAX".to_string());
        }
        if self.activity.activity.last_activity < 0
            || self.activity.activity.last_activity == i64::MAX
        {
            return Err("activity timestamp is out of range".to_string());
        }
        if self.activity.activity.reply_count > MAX_ACTIVITY_COUNT {
            return Err("activity reply count is out of range".to_string());
        }
        if self.activity.activity.pending_approvals > MAX_PENDING_APPROVALS {
            return Err("activity pending approval count is out of range".to_string());
        }
        let signer = self
            .activity
            .signer
            .ok_or("activity has no signer")?;
        let key = self
            .activity
            .signer_key
            .as_ref()
            .ok_or("activity has no signer key")?;
        if MemberId::from(key) != signer {
            return Err("activity signer key does not match its id".to_string());
        }
        verify_struct(&self.activity.activity, &self.activity.signature, key)
            .map_err(|error| format!("invalid activity signature: {error}"))?;
        verify_member_proof(owner_keys, &signer, key, self.proof.as_deref())
    }
}

impl ActivityStateV1 {
    pub fn verify(&self, params: &ActivityParametersV1) -> Result<(), String> {
        if self.entries.len() > MAX_ACTIVITY_ENTRIES {
            return Err("too many activity entries".to_string());
        }
        if let Some(keys) = &self.owner_keys {
            verify_owner_keys_binding(keys, &params.owner)?;
        }
        if self.entries.is_empty() {
            return Ok(());
        }
        let owner_keys = self
            .owner_keys
            .as_ref()
            .ok_or_else(|| "activity state is missing owner_keys".to_string())?;
        let owner_id = MemberId::from(&params.owner);
        let mut seen = HashSet::new();
        let mut per_author: BTreeMap<MemberId, usize> = BTreeMap::new();
        for entry in &self.entries {
            entry.verify(params, owner_keys)?;
            if !seen.insert(entry.key()) {
                return Err("duplicate activity entry".to_string());
            }
            if let Some(signer) = entry.activity.signer {
                if signer != owner_id {
                    let count = per_author.entry(signer).or_insert(0);
                    *count += 1;
                    if *count > MAX_ACTIVITY_ENTRIES_PER_AUTHOR {
                        return Err("activity author quota exceeded".to_string());
                    }
                }
            }
        }
        for pair in self.entries.windows(2) {
            let ord = pair[1]
                .activity
                .activity
                .last_activity
                .cmp(&pair[0].activity.activity.last_activity)
                .then_with(|| pair[0].topic_id.cmp(&pair[1].topic_id))
                .then_with(|| pair[0].part.cmp(&pair[1].part));
            if ord != std::cmp::Ordering::Less {
                return Err("activity entries are not in canonical normalized order".to_string());
            }
        }
        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        params: &ActivityParametersV1,
        delta: &ActivityDeltaV1,
    ) -> Result<(), String> {
        let mut next_owner_keys = self.owner_keys.clone();
        merge_owner_keys(&mut next_owner_keys, &delta.owner_keys, &params.owner)?;
        if !delta.entries.is_empty() {
            let owner_keys = next_owner_keys
                .as_ref()
                .ok_or_else(|| "activity delta is missing owner_keys".to_string())?;
            for entry in &delta.entries {
                entry.verify(params, owner_keys)?;
            }
        }
        self.owner_keys = next_owner_keys;
        let owner_id = MemberId::from(&params.owner);
        for entry in &delta.entries {
            match self
                .entries
                .iter_mut()
                .find(|existing| existing.key() == entry.key())
            {
                Some(existing) => {
                    let inc_owner = entry.activity.signer == Some(owner_id);
                    let cur_owner = existing.activity.signer == Some(owner_id);
                    let inc_rank = (
                        inc_owner,
                        entry.version_tuple(),
                        std::cmp::Reverse(sig_tie_hash(&entry.activity.signature)),
                    );
                    let cur_rank = (
                        cur_owner,
                        existing.version_tuple(),
                        std::cmp::Reverse(sig_tie_hash(&existing.activity.signature)),
                    );
                    if inc_rank > cur_rank {
                        *existing = entry.clone();
                    }
                }
                None => self.entries.push(entry.clone()),
            }
        }
        self.normalize(params);
        Ok(())
    }

    pub fn summarize(&self) -> ActivitySummaryV1 {
        let retention_floor = if self.entries.len() >= MAX_ACTIVITY_ENTRIES {
            self.entries
                .iter()
                .max_by(|left, right| {
                    right
                        .activity
                        .activity
                        .last_activity
                        .cmp(&left.activity.activity.last_activity)
                        .then_with(|| left.topic_id.cmp(&right.topic_id))
                        .then_with(|| left.part.cmp(&right.part))
                })
                .map(|tail| (tail.activity.activity.last_activity, tail.topic_id, tail.part))
        } else {
            None
        };
        let owner_id = self.owner_keys.as_ref().map(MemberId::from);
        let mut by_author: BTreeMap<MemberId, Vec<&ActivityEntryV1>> = BTreeMap::new();
        for entry in &self.entries {
            if let Some(signer) = entry.activity.signer {
                if Some(signer) != owner_id {
                    by_author.entry(signer).or_default().push(entry);
                }
            }
        }
        let mut author_floors = BTreeMap::new();
        for (author, list) in by_author {
            if list.len() >= MAX_ACTIVITY_ENTRIES_PER_AUTHOR {
                if let Some(tail) = list.into_iter().max_by(|left, right| {
                    right
                        .activity
                        .activity
                        .last_activity
                        .cmp(&left.activity.activity.last_activity)
                        .then_with(|| left.topic_id.cmp(&right.topic_id))
                        .then_with(|| left.part.cmp(&right.part))
                }) {
                    author_floors.insert(
                        author,
                        (tail.activity.activity.last_activity, tail.topic_id, tail.part),
                    );
                }
            }
        }
        ActivitySummaryV1 {
            has_owner_keys: self.owner_keys.is_some(),
            entries: self
                .entries
                .iter()
                .map(|entry| (entry.key(), entry.summary_tuple()))
                .collect(),
            retention_floor,
            author_floors,
        }
    }

    pub fn delta(&self, summary: &ActivitySummaryV1) -> Option<ActivityDeltaV1> {
        let owner_keys = if !summary.has_owner_keys {
            self.owner_keys.clone()
        } else {
            None
        };
        let missing: Vec<ActivityEntryV1> = self
            .entries
            .iter()
            .filter(|entry| match summary.entries.get(&entry.key()).copied() {
                Some((known_gen, known_last, known_sig)) => {
                    let ver = entry.version_tuple();
                    ver > (known_gen, known_last)
                        || (ver == (known_gen, known_last)
                            && sig_tie(&entry.activity.signature) < known_sig)
                }
                None => {
                    let last = entry.activity.activity.last_activity;
                    if let Some((floor_last, floor_topic, floor_part)) = summary.retention_floor {
                        if last < floor_last
                            || (last == floor_last
                                && (entry.topic_id, entry.part) > (floor_topic, floor_part))
                        {
                            return false;
                        }
                    }
                    if let Some(signer) = entry.activity.signer {
                        if let Some(&(floor_last, floor_topic, floor_part)) =
                            summary.author_floors.get(&signer)
                        {
                            if last < floor_last
                                || (last == floor_last
                                    && (entry.topic_id, entry.part) > (floor_topic, floor_part))
                            {
                                return false;
                            }
                        }
                    }
                    true
                }
            })
            .cloned()
            .collect();
        if owner_keys.is_none() && missing.is_empty() {
            None
        } else {
            Some(ActivityDeltaV1 {
                owner_keys,
                entries: missing,
            })
        }
    }

    fn normalize(&mut self, params: &ActivityParametersV1) {
        let owner_id = MemberId::from(&params.owner);
        self.entries.compact_sort_by(|left, right| {
            right
                .activity
                .activity
                .last_activity
                .cmp(&left.activity.activity.last_activity)
                .then_with(|| left.topic_id.cmp(&right.topic_id))
                .then_with(|| left.part.cmp(&right.part))
        });
        let mut per_author: BTreeMap<MemberId, usize> = BTreeMap::new();
        self.entries.retain(|entry| {
            let Some(signer) = entry.activity.signer else {
                return true;
            };
            if signer == owner_id {
                return true;
            }
            let count = per_author.entry(signer).or_insert(0);
            if *count >= MAX_ACTIVITY_ENTRIES_PER_AUTHOR {
                return false;
            }
            *count += 1;
            true
        });
        if self.entries.len() > MAX_ACTIVITY_ENTRIES {
            // Protect owner-signed entries from eviction by non-owner spam.
            self.entries.compact_sort_by(|left, right| {
                let left_owner = left.activity.signer == Some(owner_id);
                let right_owner = right.activity.signer == Some(owner_id);
                right_owner
                    .cmp(&left_owner)
                    .then_with(|| {
                        right
                            .activity
                            .activity
                            .last_activity
                            .cmp(&left.activity.activity.last_activity)
                    })
                    .then_with(|| left.topic_id.cmp(&right.topic_id))
                    .then_with(|| left.part.cmp(&right.part))
            });
            self.entries.truncate(MAX_ACTIVITY_ENTRIES);
            // Restore canonical ordering expected by `verify()`.
            self.entries.compact_sort_by(|left, right| {
                right
                    .activity
                    .activity
                    .last_activity
                    .cmp(&left.activity.activity.last_activity)
                    .then_with(|| left.topic_id.cmp(&right.topic_id))
                    .then_with(|| left.part.cmp(&right.part))
            });
        }
    }

    pub fn merged_with(
        &self,
        params: &ActivityParametersV1,
        other: &ActivityStateV1,
    ) -> ActivityStateV1 {
        let mut merged = self.clone();
        let delta = ActivityDeltaV1 {
            owner_keys: other.owner_keys.clone(),
            entries: other.entries.clone(),
        };
        let _ = merged.apply_delta(params, &delta);
        merged
    }

    pub fn activity_for(&self, topic_id: &MessageId) -> Option<&TopicActivityV1> {
        self.entries
            .iter()
            .filter(|entry| entry.topic_id == *topic_id)
            .max_by_key(|entry| entry.activity.activity.last_activity)
            .map(|entry| &entry.activity.activity)
    }

    pub fn part_for(&self, topic_id: &MessageId) -> Option<u32> {
        self.entries
            .iter()
            .filter(|entry| entry.topic_id == *topic_id)
            .max_by_key(|entry| entry.activity.activity.last_activity)
            .map(|entry| entry.part)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ForaSigningKey;
    use crate::util::sign_struct;

    fn params_for(owner: &ForaSigningKey) -> ActivityParametersV1 {
        ActivityParametersV1 {
            owner: owner.key_set_id(),
            section: None,
        }
    }

    fn activity(
        key: &ForaSigningKey,
        topic: u8,
        generation: u64,
        last: i64,
        replies: u32,
    ) -> ActivityEntryV1 {
        let topic_id = MessageId::from_bytes([topic; 32]);
        let value = TopicActivityV1 {
            topic_id,
            part: 0,
            last_activity: last,
            last_post_id: None,
            reply_count: replies,
            pending_approvals: 0,
            generation,
        };
        ActivityEntryV1 {
            topic_id,
            part: 0,
            activity: AuthorizedTopicActivityV1 {
                signature: sign_struct(&value, key),
                activity: value,
                signer: Some(key.member_id()),
                signer_key: Some(key.verifying_key()),
            },
            proof: None,
        }
    }

    #[test]
    fn an_activity_delta_upserts_and_sorts() {
        let key = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = params_for(&key);
        let mut state = ActivityStateV1::default();
        state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(key.verifying_key()),
                    entries: vec![activity(&key, 1, 1, 10, 1)],
                },
            )
            .unwrap();
        state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: None,
                    entries: vec![
                        activity(&key, 2, 1, 20, 1),
                        activity(&key, 1, 2, 30, 2),
                    ],
                },
            )
            .unwrap();
        assert_eq!(state.entries[0].topic_id, MessageId::from_bytes([1u8; 32]));
        assert_eq!(state.entries[0].activity.activity.reply_count, 2);
        assert_eq!(state.entries.len(), 2);
        state.verify(&params).unwrap();
    }

    #[test]
    fn the_activity_window_is_bounded() {
        let key = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = params_for(&key);
        let mut state = ActivityStateV1::default();
        let entries = (0..(MAX_ACTIVITY_ENTRIES + 20))
            .map(|index| {
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
                let topic_id = MessageId::from_bytes(seed);
                let value = TopicActivityV1 {
                    topic_id,
                    part: 0,
                    last_activity: index as i64,
                    last_post_id: None,
                    reply_count: 1,
                    pending_approvals: 0,
                    generation: 1,
                };
                ActivityEntryV1 {
                    topic_id,
                    part: 0,
                    activity: AuthorizedTopicActivityV1 {
                        signature: sign_struct(&value, &key),
                        activity: value,
                        signer: Some(key.member_id()),
                        signer_key: Some(key.verifying_key()),
                    },
                    proof: None,
                }
            })
            .collect();
        state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(key.verifying_key()),
                    entries,
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), MAX_ACTIVITY_ENTRIES);
        assert_eq!(
            state.entries[0].activity.activity.last_activity,
            (MAX_ACTIVITY_ENTRIES + 19) as i64
        );
        state.verify(&params).unwrap();
    }

    #[test]
    fn a_tampered_activity_is_rejected() {
        let key = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = params_for(&key);
        let mut entry = activity(&key, 1, 1, 10, 1);
        entry.activity.activity.reply_count = 99;
        let mut state = ActivityStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(key.verifying_key()),
                    entries: vec![entry],
                },
            )
            .is_err());
    }

    #[test]
    fn unauthenticated_non_member_activity_is_rejected() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let stranger = ForaSigningKey::from_bytes(&[99u8; 32]);
        let params = params_for(&owner);
        let mut state = ActivityStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![activity(&stranger, 1, 1, 10, 1)],
                },
            )
            .is_err());
    }

    #[test]
    fn summarize_and_delta_sync_incrementally() {
        let key = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = params_for(&key);
        let mut peer_a = ActivityStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(key.verifying_key()),
                    entries: vec![activity(&key, 1, 1, 10, 1), activity(&key, 2, 1, 20, 1)],
                },
            )
            .unwrap();

        let mut peer_b = peer_a.clone();
        peer_b
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: None,
                    entries: vec![activity(&key, 2, 2, 30, 2), activity(&key, 3, 1, 40, 1)],
                },
            )
            .unwrap();

        let delta = peer_b
            .delta(&peer_a.summarize())
            .expect("delta carries only newer/missing entries");
        assert_eq!(delta.entries.len(), 2);

        peer_a.apply_delta(&params, &delta).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn single_member_cannot_flood_entire_activity_feed() {
        use crate::board_state::member::{AuthorizedMember, Member};
        use crate::board_state::member_shards::MemberShardEntryV1;

        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let member = ForaSigningKey::from_bytes(&[2u8; 32]);
        let params = params_for(&owner);
        let auth_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner.member_id(),
                invited_by: owner.member_id(),
                member_vk: member.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        );
        let proof = MemberProofV1 {
            ownership_transfers: Vec::new(),
            membership: Some(Box::new(MemberShardEntryV1 {
                member: auth_member,
                invite_chain: Vec::new(),
                invite_token: None,
                ownership_transfers: Vec::new(),
                board_config: None,
                grandfathered_proof: None,
            })),
        };
        let mut state = ActivityStateV1::default();
        let entries: Vec<ActivityEntryV1> = (1..=(MAX_ACTIVITY_ENTRIES_PER_AUTHOR + 15))
            .map(|i| {
                let mut e = activity(&member, i as u8, 1, 1_000 + i as i64, 1);
                e.proof = Some(Box::new(proof.clone()));
                e
            })
            .collect();
        state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries,
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), MAX_ACTIVITY_ENTRIES_PER_AUTHOR);
        state.verify(&params).unwrap();
    }

    #[test]
    fn activity_entry_rejects_forged_part_mismatch() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = params_for(&owner);

        // Signed for part 0, forged into entry.part = 1 -> rejected
        let mut forged = activity(&owner, 1, 1, 100, 1);
        forged.part = 1;
        let mut state = ActivityStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![forged],
                },
            )
            .is_err());

        // Signed for part 2 with matching entry.part = 2 -> accepted
        let topic_id = MessageId::from_bytes([1u8; 32]);
        let value = TopicActivityV1 {
            topic_id,
            part: 2,
            last_activity: 200,
            last_post_id: None,
            reply_count: 5,
            pending_approvals: 0,
            generation: 1,
        };
        let valid = ActivityEntryV1 {
            topic_id,
            part: 2,
            activity: AuthorizedTopicActivityV1 {
                signature: sign_struct(&value, &owner),
                activity: value,
                signer: Some(owner.member_id()),
                signer_key: Some(owner.verifying_key()),
            },
            proof: None,
        };
        state
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![valid],
                },
            )
            .unwrap();
        assert_eq!(state.entries[0].part, 2);
        state.verify(&params).unwrap();
    }

    #[test]
    fn activity_tie_breaker_retention_floor_and_fixpoint_verify() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = params_for(&owner);

        // 1) Equal-generation tie heals via summary sig_tie
        let mut peer_a = ActivityStateV1::default();
        let mut peer_b = ActivityStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![activity(&owner, 1, 1, 100, 1)],
                },
            )
            .unwrap();
        peer_b
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![activity(&owner, 1, 1, 100, 2)],
                },
            )
            .unwrap();
        let d_ab = peer_a.delta(&peer_b.summarize());
        let d_ba = peer_b.delta(&peer_a.summarize());
        assert!(d_ab.is_some() ^ d_ba.is_some());
        if let Some(d) = d_ba {
            peer_a.apply_delta(&params, &d).unwrap();
        }
        if let Some(d) = d_ab {
            peer_b.apply_delta(&params, &d).unwrap();
        }
        assert_eq!(peer_a, peer_b);
        assert!(peer_a.delta(&peer_b.summarize()).is_none());

        // 2) Retention floor stops re-sending evicted old entries
        let mut full = ActivityStateV1::default();
        let entries: Vec<ActivityEntryV1> = (10..(10 + MAX_ACTIVITY_ENTRIES))
            .map(|i| {
                let mut seed = [0u8; 32];
                seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let topic_id = MessageId::from_bytes(seed);
                let value = TopicActivityV1 {
                    topic_id,
                    part: 0,
                    last_activity: (i as i64) * 10,
                    last_post_id: None,
                    reply_count: 1,
                    pending_approvals: 0,
                    generation: 1,
                };
                ActivityEntryV1 {
                    topic_id,
                    part: 0,
                    activity: AuthorizedTopicActivityV1 {
                        signature: sign_struct(&value, &owner),
                        activity: value,
                        signer: Some(owner.member_id()),
                        signer_key: Some(owner.verifying_key()),
                    },
                    proof: None,
                }
            })
            .collect();
        full.apply_delta(
            &params,
            &ActivityDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                entries,
            },
        )
        .unwrap();
        let full_summary = full.summarize();
        assert!(full_summary.retention_floor.is_some());

        let mut stale = ActivityStateV1::default();
        stale
            .apply_delta(
                &params,
                &ActivityDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    entries: vec![activity(&owner, 99, 1, 1, 1)],
                },
            )
            .unwrap();
        assert!(stale.delta(&full_summary).is_none());

        // 3) Unsorted state fails verify() fixpoint check
        let unsorted = ActivityStateV1 {
            owner_keys: Some(owner.verifying_key()),
            entries: vec![
                activity(&owner, 1, 1, 10, 1),
                activity(&owner, 2, 1, 20, 1),
            ],
        };
        assert!(unsorted.verify(&params).is_err());
    }
}
