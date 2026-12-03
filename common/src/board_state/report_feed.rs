//! Topic reports and resolutions, kept outside the section index.
//!
//! Reporting a topic used to rewrite the page of the section index and
//! broadcast it to every reader. This small per-board contract keeps the
//! moderation queue instead. The contract checks structure, caps and (for
//! resolutions) the resolver signature; the client verifies the reporter
//! signature and the moderator authority against the board state before it
//! shows an entry.

use crate::board_state::member::MemberId;
use crate::board_state::member_shards::{
    verify_member_proof, verify_moderation_proof_standalone_at,
};
use crate::board_state::rate_limit::{exceeds_window, REPORT_RATE_WINDOW_MS};
use crate::board_state::sections::SectionId;
use crate::board_state::topics::{
    AuthorizedTopicReportResolutionV1, AuthorizedTopicReportV1, TopicReportKey,
    MAX_TOPIC_REPORT_BYTES,
};
use crate::util::verify_struct;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// A busy board still needs a bounded queue. Older reports are dropped when
/// the cap is reached; the resolutions that point at them go with them.
pub const MAX_REPORT_FEED: usize = 500;
pub const MAX_REPORT_FEED_RESOLUTIONS: usize = 500;
/// Anti-spam per-reporter quota: no single non-owner member can fill the
/// entire moderation queue.
pub const MAX_REPORTS_PER_REPORTER: usize = 25;
/// Anti-spam hourly burst cap per non-owner reporter inside one moderation feed.
pub const MAX_FEED_REPORTS_PER_HOUR: usize = 10;

/// Contract parameters for a board or per-section moderation feed.
/// `section: None` addresses the board-wide feed (flat `TopicIndex`);
/// `section: Some(id)` addresses one section's moderation queue on
/// `SectionedTopicIndex` boards.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ModerationParametersV1 {
    pub owner: VerifyingKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<SectionId>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ReportFeedStateV1 {
    #[serde(default)]
    pub reports: Vec<AuthorizedTopicReportV1>,
    #[serde(default)]
    pub resolutions: Vec<AuthorizedTopicReportResolutionV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ReportFeedDeltaV1 {
    #[serde(default)]
    pub reports: Vec<AuthorizedTopicReportV1>,
    #[serde(default)]
    pub resolutions: Vec<AuthorizedTopicReportResolutionV1>,
}

/// Compact summary for incremental Freenet state synchronization: maps each
/// report and resolution key to `(generation, sig_tie)` plus an eviction
/// retention floor `(is_unresolved, created_at, key)` when at `MAX_REPORT_FEED`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct ReportFeedSummaryV1 {
    #[serde(default)]
    pub reports: BTreeMap<TopicReportKey, (u64, u64)>,
    #[serde(default)]
    pub resolutions: BTreeMap<TopicReportKey, (u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<(bool, i64, TopicReportKey)>,
}

fn sig_tie(signature: &ed25519_dalek::Signature) -> u64 {
    let bytes = signature.to_bytes();
    u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

fn report_sort_key(
    entry: &AuthorizedTopicReportV1,
) -> ([u8; 32], Option<[u8; 32]>, [u8; 32]) {
    (
        *entry.report.topic_id.as_bytes(),
        entry.report.post_id.map(|id| *id.as_bytes()),
        *entry.report.reporter.as_bytes(),
    )
}

fn resolution_sort_key(
    entry: &AuthorizedTopicReportResolutionV1,
) -> ([u8; 32], Option<[u8; 32]>, [u8; 32]) {
    (
        *entry.resolution.topic_id.as_bytes(),
        entry.resolution.post_id.map(|id| *id.as_bytes()),
        *entry.resolution.reporter.as_bytes(),
    )
}

fn report_key(entry: &AuthorizedTopicReportV1) -> TopicReportKey {
    (
        entry.report.topic_id,
        entry.report.post_id,
        entry.report.reporter,
    )
}

fn resolution_key(entry: &AuthorizedTopicReportResolutionV1) -> TopicReportKey {
    (
        entry.resolution.topic_id,
        entry.resolution.post_id,
        entry.resolution.reporter,
    )
}

fn verify_report(
    entry: &AuthorizedTopicReportV1,
    params: &ModerationParametersV1,
) -> Result<(), String> {
    if entry.report.generation == 0 {
        return Err("report generation must be positive".to_string());
    }
    if entry.report.created_at <= 0 {
        return Err("report timestamp is missing".to_string());
    }
    if entry.report.body.declared_len() > MAX_TOPIC_REPORT_BYTES {
        return Err("report body is too large".to_string());
    }
    let key = entry
        .signer_key
        .ok_or("report has no signer key")?;
    if MemberId::from(&key) != entry.report.reporter {
        return Err("report signer key does not match reporter id".to_string());
    }
    verify_struct(&entry.report, &entry.signature, &key)
        .map_err(|error| format!("invalid report signature: {error}"))?;
    verify_member_proof(
        &params.owner,
        &entry.report.reporter,
        &key,
        entry.proof.as_deref(),
    )
}

fn verify_resolution(
    entry: &AuthorizedTopicReportResolutionV1,
    params: &ModerationParametersV1,
) -> Result<(), String> {
    let value = &entry.resolution;
    if value.generation == 0 {
        return Err("resolution generation must be positive".to_string());
    }
    if value.created_at <= 0 {
        return Err("resolution timestamp is missing".to_string());
    }
    let key = entry
        .signer_key
        .ok_or("resolution has no signer key")?;
    if MemberId::from(&key) != value.resolved_by {
        return Err("resolution signer key does not match its id".to_string());
    }
    verify_struct(value, &entry.signature, &key)
        .map_err(|error| format!("invalid resolution signature: {error}"))?;
    verify_moderation_proof_standalone_at(
        &params.owner,
        &value.resolved_by,
        &key,
        entry.authority.as_deref(),
        &entry.ownership_transfers,
        &entry.transfer_admins,
        Some(value.created_at),
    )
}

fn upsert_report(list: &mut Vec<AuthorizedTopicReportV1>, entry: &AuthorizedTopicReportV1) {
    let key = report_key(entry);
    if let Some(existing) = list.iter_mut().find(|existing| report_key(existing) == key) {
        if entry.report.generation > existing.report.generation
            || (entry.report.generation == existing.report.generation
                && entry.signature.to_bytes() < existing.signature.to_bytes())
        {
            *existing = entry.clone();
        }
        return;
    }
    list.push(entry.clone());
}

fn upsert_resolution(
    list: &mut Vec<AuthorizedTopicReportResolutionV1>,
    entry: &AuthorizedTopicReportResolutionV1,
) {
    let key = resolution_key(entry);
    if let Some(existing) = list
        .iter_mut()
        .find(|existing| resolution_key(existing) == key)
    {
        if entry.resolution.generation > existing.resolution.generation
            || (entry.resolution.generation == existing.resolution.generation
                && entry.signature.to_bytes() < existing.signature.to_bytes())
        {
            *existing = entry.clone();
        }
        return;
    }
    list.push(entry.clone());
}

fn check_reporter_quotas(
    reports: &[AuthorizedTopicReportV1],
    params: &ModerationParametersV1,
) -> Result<(), String> {
    let owner_id = MemberId::from(&params.owner);
    let mut by_reporter: BTreeMap<MemberId, Vec<i64>> = BTreeMap::new();
    for entry in reports {
        if entry.report.reporter == owner_id {
            continue;
        }
        let times = by_reporter.entry(entry.report.reporter).or_default();
        times.push(entry.report.created_at);
        if times.len() > MAX_REPORTS_PER_REPORTER {
            return Err("reporter queue quota exceeded".to_string());
        }
    }
    for timestamps in by_reporter.values() {
        if exceeds_window(timestamps, REPORT_RATE_WINDOW_MS, MAX_FEED_REPORTS_PER_HOUR) {
            return Err("reporter exceeded report rate limit".to_string());
        }
    }
    Ok(())
}

impl ReportFeedStateV1 {
    pub fn verify(&self, params: &ModerationParametersV1) -> Result<(), String> {
        if self.reports.len() > MAX_REPORT_FEED {
            return Err("too many reports".to_string());
        }
        if self.resolutions.len() > MAX_REPORT_FEED_RESOLUTIONS {
            return Err("too many report resolutions".to_string());
        }
        let mut reports = HashSet::new();
        for entry in &self.reports {
            verify_report(entry, params)?;
            if !reports.insert(report_key(entry)) {
                return Err("duplicate report".to_string());
            }
        }
        check_reporter_quotas(&self.reports, params)?;
        let mut resolutions = HashSet::new();
        for entry in &self.resolutions {
            verify_resolution(entry, params)?;
            if !resolutions.insert(resolution_key(entry)) {
                return Err("duplicate report resolution".to_string());
            }
            if !reports.contains(&resolution_key(entry)) {
                return Err("resolution targets a missing report".to_string());
            }
        }
        if self
            .reports
            .windows(2)
            .any(|pair| report_sort_key(&pair[0]) >= report_sort_key(&pair[1]))
        {
            return Err("reports are not in canonical normalized order".to_string());
        }
        if self
            .resolutions
            .windows(2)
            .any(|pair| resolution_sort_key(&pair[0]) >= resolution_sort_key(&pair[1]))
        {
            return Err("report resolutions are not in canonical normalized order".to_string());
        }
        Ok(())
    }

    /// Upsert reports first, so a delta can carry a report and its resolution
    /// together. Verifies signatures and authority atomically; when the union
    /// of valid entries crosses caps or per-reporter quotas, deterministically
    /// keeps the lawful subset (union-then-choose) so merging any two valid
    /// states is total and convergent.
    pub fn apply_delta(
        &mut self,
        params: &ModerationParametersV1,
        delta: &ReportFeedDeltaV1,
    ) -> Result<(), String> {
        let mut next = self.clone();
        for entry in &delta.reports {
            verify_report(entry, params)?;
            upsert_report(&mut next.reports, entry);
        }
        for entry in &delta.resolutions {
            verify_resolution(entry, params)?;
            if !next
                .reports
                .iter()
                .any(|report| report_key(report) == resolution_key(entry))
            {
                return Err("resolution targets a missing report".to_string());
            }
            upsert_resolution(&mut next.resolutions, entry);
        }

        // Enforce per-reporter hourly burst and total queue quotas deterministically
        // (for non-owner reporters) before applying the global feed cap.
        let owner_id = MemberId::from(&params.owner);
        let resolved_set: HashSet<TopicReportKey> =
            next.resolutions.iter().map(resolution_key).collect();
        let mut by_reporter: BTreeMap<MemberId, Vec<AuthorizedTopicReportV1>> = BTreeMap::new();
        let mut kept_reports = Vec::with_capacity(next.reports.len());
        for entry in std::mem::take(&mut next.reports) {
            if entry.report.reporter == owner_id {
                kept_reports.push(entry);
            } else {
                by_reporter
                    .entry(entry.report.reporter)
                    .or_default()
                    .push(entry);
            }
        }
        for mut list in by_reporter.into_values() {
            // 1) Greedy earliest-first sliding window acceptance for hourly burst limit.
            list.sort_by_key(|entry| (entry.report.created_at, report_key(entry)));
            let mut window_kept = Vec::with_capacity(list.len());
            let mut accepted_times: Vec<i64> = Vec::new();
            for entry in list {
                let t = entry.report.created_at;
                let in_window = accepted_times
                    .iter()
                    .filter(|&&prev| t.saturating_sub(prev) < REPORT_RATE_WINDOW_MS)
                    .count();
                if in_window < MAX_FEED_REPORTS_PER_HOUR {
                    accepted_times.push(t);
                    window_kept.push(entry);
                }
            }
            // 2) Per-reporter cap: keep unresolved over resolved, then newest.
            if window_kept.len() > MAX_REPORTS_PER_REPORTER {
                window_kept.sort_by(|a, b| {
                    let a_key = (!resolved_set.contains(&report_key(a)), a.report.created_at, report_key(a));
                    let b_key = (!resolved_set.contains(&report_key(b)), b.report.created_at, report_key(b));
                    b_key.cmp(&a_key)
                });
                window_kept.truncate(MAX_REPORTS_PER_REPORTER);
            }
            kept_reports.extend(window_kept);
        }
        next.reports = kept_reports;

        // Global cap: keep unresolved reports over resolved reports, newest first.
        if next.reports.len() > MAX_REPORT_FEED {
            next.reports.sort_by(|a, b| {
                let a_key = (!resolved_set.contains(&report_key(a)), a.report.created_at, report_key(a));
                let b_key = (!resolved_set.contains(&report_key(b)), b.report.created_at, report_key(b));
                b_key.cmp(&a_key)
            });
            next.reports.truncate(MAX_REPORT_FEED);
        }

        // Drop resolutions whose reports were evicted.
        let live_reports: HashSet<TopicReportKey> = next.reports.iter().map(report_key).collect();
        next.resolutions
            .retain(|entry| live_reports.contains(&resolution_key(entry)));
        if next.resolutions.len() > MAX_REPORT_FEED_RESOLUTIONS {
            next.resolutions.sort_by(|a, b| {
                (b.resolution.created_at, resolution_key(b))
                    .cmp(&(a.resolution.created_at, resolution_key(a)))
            });
            next.resolutions.truncate(MAX_REPORT_FEED_RESOLUTIONS);
        }

        next.normalize();
        *self = next;
        Ok(())
    }

    pub fn summarize(&self) -> ReportFeedSummaryV1 {
        let resolved_set: HashSet<TopicReportKey> =
            self.resolutions.iter().map(resolution_key).collect();
        let retention_floor = if self.reports.len() >= MAX_REPORT_FEED {
            self.reports
                .iter()
                .map(|entry| {
                    let key = report_key(entry);
                    (!resolved_set.contains(&key), entry.report.created_at, key)
                })
                .min()
        } else {
            None
        };
        ReportFeedSummaryV1 {
            reports: self
                .reports
                .iter()
                .map(|entry| (report_key(entry), (entry.report.generation, sig_tie(&entry.signature))))
                .collect(),
            resolutions: self
                .resolutions
                .iter()
                .map(|entry| {
                    (
                        resolution_key(entry),
                        (entry.resolution.generation, sig_tie(&entry.signature)),
                    )
                })
                .collect(),
            retention_floor,
        }
    }

    pub fn delta(&self, summary: &ReportFeedSummaryV1) -> Option<ReportFeedDeltaV1> {
        let resolved_set: HashSet<TopicReportKey> =
            self.resolutions.iter().map(resolution_key).collect();
        let reports: Vec<AuthorizedTopicReportV1> = self
            .reports
            .iter()
            .filter(|entry| {
                let key = report_key(entry);
                match summary.reports.get(&key).copied() {
                    Some((generation, tie)) => {
                        entry.report.generation > generation
                            || (entry.report.generation == generation
                                && sig_tie(&entry.signature) < tie)
                    }
                    None => {
                        if let Some((floor_unres, floor_at, floor_key)) = summary.retention_floor {
                            let rank = (!resolved_set.contains(&key), entry.report.created_at, key);
                            if rank < (floor_unres, floor_at, floor_key) {
                                return false;
                            }
                        }
                        true
                    }
                }
            })
            .cloned()
            .collect();
        let sent_report_keys: HashSet<TopicReportKey> = reports.iter().map(report_key).collect();
        let resolutions: Vec<AuthorizedTopicReportResolutionV1> = self
            .resolutions
            .iter()
            .filter(|entry| {
                let key = resolution_key(entry);
                if !summary.reports.contains_key(&key) && !sent_report_keys.contains(&key) {
                    return false;
                }
                summary
                    .resolutions
                    .get(&key)
                    .copied()
                    .is_none_or(|(generation, tie)| {
                        entry.resolution.generation > generation
                            || (entry.resolution.generation == generation
                                && sig_tie(&entry.signature) < tie)
                    })
            })
            .cloned()
            .collect();
        if reports.is_empty() && resolutions.is_empty() {
            None
        } else {
            Some(ReportFeedDeltaV1 {
                reports,
                resolutions,
            })
        }
    }

    /// Deterministic order so independent merges produce the same bytes.
    fn normalize(&mut self) {
        self.reports.sort_by_key(|entry| {
            (
                *entry.report.topic_id.as_bytes(),
                entry.report.post_id.map(|id| *id.as_bytes()),
                *entry.report.reporter.as_bytes(),
            )
        });
        self.resolutions.sort_by_key(|entry| {
            (
                *entry.resolution.topic_id.as_bytes(),
                entry.resolution.post_id.map(|id| *id.as_bytes()),
                *entry.resolution.reporter.as_bytes(),
            )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::member::{AuthorizedMember, Member};
    use crate::board_state::member_shards::{MemberProofV1, MemberShardEntryV1};
    use crate::board_state::privacy::SealedBytes;
    use crate::board_state::reports::ReportReason;
    use crate::board_state::topics::{TopicReportResolutionV1, TopicReportV1};
    use crate::util::sign_struct;
    use ed25519_dalek::SigningKey;

    fn member_proof(owner: &SigningKey, member_sk: &SigningKey) -> Option<Box<MemberProofV1>> {
        if member_sk.verifying_key() == owner.verifying_key() {
            return None;
        }
        let owner_id = MemberId::from(&owner.verifying_key());
        Some(Box::new(MemberProofV1 {
            ownership_transfers: Vec::new(),
            transfer_admins: Vec::new(),
            membership: Some(Box::new(MemberShardEntryV1 {
                member: AuthorizedMember::new(
                    Member {
                        owner_member_id: owner_id,
                        invited_by: owner_id,
                        member_vk: member_sk.verifying_key(),
                        join_proof: None,
                        open_join: None,
                    },
                    owner,
                ),
                invite_chain: Vec::new(),
                invite_token: None,
                ownership_transfers: Vec::new(),
                transfer_admins: Vec::new(),
                board_config: None,
            })),
        }))
    }

    fn report(
        owner: &SigningKey,
        topic: [u8; 32],
        reporter: &SigningKey,
        generation: u64,
    ) -> AuthorizedTopicReportV1 {
        let value = TopicReportV1 {
            topic_id: crate::board_state::message::MessageId::from_bytes(topic),
            post_id: None,
            reporter: MemberId::from(&reporter.verifying_key()),
            reason: ReportReason::Spam,
            body: SealedBytes::public(b"Spam".to_vec()),
            created_at: 1_000 + generation as i64,
            generation,
        };
        AuthorizedTopicReportV1 {
            signature: sign_struct(&value, reporter),
            report: value,
            signer_key: Some(reporter.verifying_key()),
            proof: member_proof(owner, reporter),
        }
    }

    fn resolution(
        topic: [u8; 32],
        reporter: &SigningKey,
        resolver: &SigningKey,
        generation: u64,
    ) -> AuthorizedTopicReportResolutionV1 {
        let value = TopicReportResolutionV1 {
            topic_id: crate::board_state::message::MessageId::from_bytes(topic),
            post_id: None,
            reporter: MemberId::from(&reporter.verifying_key()),
            resolved_by: MemberId::from(&resolver.verifying_key()),
            created_at: 2_000 + generation as i64,
            generation,
        };
        AuthorizedTopicReportResolutionV1 {
            signature: sign_struct(&value, resolver),
            resolution: value,
            signer_key: Some(resolver.verifying_key()),
            authority: None,
            ownership_transfers: Vec::new(),
            transfer_admins: Vec::new(),
        }
    }

    #[test]
    fn a_report_and_its_resolution_upsert_by_generation() {
        let reporter = SigningKey::from_bytes(&[1u8; 32]);
        let resolver = SigningKey::from_bytes(&[2u8; 32]);
        let params = ModerationParametersV1 {
            owner: resolver.verifying_key(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![report(&resolver, [7u8; 32], &reporter, 1)],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![report(&resolver, [7u8; 32], &reporter, 2)],
                    resolutions: vec![resolution([7u8; 32], &reporter, &resolver, 1)],
                },
            )
            .unwrap();
        assert_eq!(state.reports.len(), 1);
        assert_eq!(state.reports[0].report.generation, 2);
        assert_eq!(state.resolutions.len(), 1);
        assert_eq!(state.resolutions[0].resolution.generation, 1);
        state.verify(&params).unwrap();

        // A stale resolution does not replace a newer one.
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: Vec::new(),
                    resolutions: vec![resolution([7u8; 32], &reporter, &resolver, 1)],
                },
            )
            .unwrap();
        assert_eq!(state.resolutions[0].resolution.generation, 1);
    }

    #[test]
    fn a_resolution_needs_its_report() {
        let reporter = SigningKey::from_bytes(&[1u8; 32]);
        let resolver = SigningKey::from_bytes(&[2u8; 32]);
        let params = ModerationParametersV1 {
            owner: resolver.verifying_key(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: Vec::new(),
                    resolutions: vec![resolution([7u8; 32], &reporter, &resolver, 1)],
                },
            )
            .is_err());
    }

    #[test]
    fn unauthenticated_report_and_resolution_are_rejected() {
        let owner = SigningKey::from_bytes(&[2u8; 32]);
        let stranger = SigningKey::from_bytes(&[99u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.verifying_key(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        let value = TopicReportV1 {
            topic_id: crate::board_state::message::MessageId::from_bytes([9u8; 32]),
            post_id: None,
            reporter: MemberId::from(&stranger.verifying_key()),
            reason: ReportReason::Spam,
            body: SealedBytes::public(b"Flood".to_vec()),
            created_at: 1_000,
            generation: 1,
        };
        let bogus_report = AuthorizedTopicReportV1 {
            signature: sign_struct(&value, &stranger),
            report: value,
            signer_key: Some(stranger.verifying_key()),
            proof: None,
        };
        assert!(state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![bogus_report],
                    resolutions: Vec::new(),
                },
            )
            .is_err());

        // Legitimate owner report accepted, then unauthorized resolution rejected.
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![report(&owner, [9u8; 32], &owner, 1)],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();
        assert!(state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: Vec::new(),
                    resolutions: vec![resolution([9u8; 32], &owner, &stranger, 1)],
                },
            )
            .is_err());
    }

    #[test]
    fn the_caps_are_enforced() {
        let owner = SigningKey::from_bytes(&[1u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.verifying_key(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        for index in 0..MAX_REPORT_FEED {
            let mut topic = [0u8; 32];
            topic[..8].copy_from_slice(&(index as u64).to_le_bytes());
            state
                .apply_delta(
                    &params,
                    &ReportFeedDeltaV1 {
                        reports: vec![report(&owner, topic, &owner, 1)],
                        resolutions: Vec::new(),
                    },
                )
                .unwrap();
        }
        let mut overflow = [0u8; 32];
        overflow[..8].copy_from_slice(&(MAX_REPORT_FEED as u64).to_le_bytes());
        // Total merge: union exceeding MAX_REPORT_FEED deterministically keeps
        // MAX_REPORT_FEED reports instead of failing.
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![report(&owner, overflow, &owner, 1)],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(state.reports.len(), MAX_REPORT_FEED);
        state.verify(&params).unwrap();

        // Raw over-cap state is still rejected by verify().
        state.reports.push(report(&owner, overflow, &owner, 1));
        assert!(state.verify(&params).is_err());
    }

    #[test]
    fn summarize_and_delta_sync_incrementally() {
        let reporter = SigningKey::from_bytes(&[1u8; 32]);
        let resolver = SigningKey::from_bytes(&[2u8; 32]);
        let params = ModerationParametersV1 {
            owner: resolver.verifying_key(),
            section: None,
        };
        let mut peer_a = ReportFeedStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![report(&resolver, [1u8; 32], &reporter, 1)],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();

        let mut peer_b = peer_a.clone();
        peer_b
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![report(&resolver, [2u8; 32], &reporter, 1)],
                    resolutions: vec![resolution([1u8; 32], &reporter, &resolver, 1)],
                },
            )
            .unwrap();

        let delta = peer_b
            .delta(&peer_a.summarize())
            .expect("delta carries missing report and resolution");
        assert_eq!(delta.reports.len(), 1);
        assert_eq!(delta.resolutions.len(), 1);

        peer_a.apply_delta(&params, &delta).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn single_member_cannot_flood_moderation_feed_or_exceed_rate_limit() {
        let owner = SigningKey::from_bytes(&[10u8; 32]);
        let member = SigningKey::from_bytes(&[11u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.verifying_key(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        // Send MAX_FEED_REPORTS_PER_HOUR reports in the same hour -> allowed.
        for i in 0..MAX_FEED_REPORTS_PER_HOUR {
            let mut topic = [0u8; 32];
            topic[0] = i as u8 + 1;
            let mut rep = report(&owner, topic, &member, 1);
            rep.report.created_at = 10_000 + i as i64;
            rep.signature = sign_struct(&rep.report, &member);
            state
                .apply_delta(
                    &params,
                    &ReportFeedDeltaV1 {
                        reports: vec![rep],
                        resolutions: Vec::new(),
                    },
                )
                .unwrap();
        }
        // One more within the same hour is deterministically dropped so the
        // state remains within the hourly burst cap (total merge).
        let mut burst = report(&owner, [99u8; 32], &member, 1);
        burst.report.created_at = 10_500;
        burst.signature = sign_struct(&burst.report, &member);
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![burst.clone()],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(state.reports.len(), MAX_FEED_REPORTS_PER_HOUR);
        state.verify(&params).unwrap();
        // Raw over-burst state is rejected by verify().
        let mut bad_burst = state.clone();
        bad_burst.reports.push(burst);
        bad_burst.normalize();
        assert!(bad_burst.verify(&params).is_err());

        // Spread across many hours, still capped at MAX_REPORTS_PER_REPORTER.
        for i in MAX_FEED_REPORTS_PER_HOUR..MAX_REPORTS_PER_REPORTER {
            let mut topic = [0u8; 32];
            topic[0] = (i + 1) as u8;
            let mut rep = report(&owner, topic, &member, 1);
            rep.report.created_at = 10_000 + (i as i64) * (REPORT_RATE_WINDOW_MS + 1_000);
            rep.signature = sign_struct(&rep.report, &member);
            state
                .apply_delta(
                    &params,
                    &ReportFeedDeltaV1 {
                        reports: vec![rep],
                        resolutions: Vec::new(),
                    },
                )
                .unwrap();
        }
        let mut overflow = report(&owner, [200u8; 32], &member, 1);
        overflow.report.created_at =
            10_000 + (MAX_REPORTS_PER_REPORTER as i64 + 1) * (REPORT_RATE_WINDOW_MS + 1_000);
        overflow.signature = sign_struct(&overflow.report, &member);
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![overflow.clone()],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(state.reports.len(), MAX_REPORTS_PER_REPORTER);
        state.verify(&params).unwrap();
        // Raw over-quota state is rejected by verify().
        let mut bad_quota = state.clone();
        bad_quota.reports.push(overflow);
        bad_quota.normalize();
        assert!(bad_quota.verify(&params).is_err());
    }

    #[test]
    fn report_feed_total_merge_is_commutative_and_unsorted_state_fails_verify() {
        let owner = SigningKey::from_bytes(&[2u8; 32]);
        let member = SigningKey::from_bytes(&[12u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.verifying_key(),
            section: None,
        };

        // Two valid states each at the hourly burst limit for the same reporter
        // with disjoint topics -> merging in both directions must succeed and converge.
        let mut a = ReportFeedStateV1::default();
        let mut b = ReportFeedStateV1::default();
        for i in 0..MAX_FEED_REPORTS_PER_HOUR {
            let mut ta = [0u8; 32];
            ta[0] = (i + 1) as u8;
            let mut ra = report(&owner, ta, &member, 1);
            ra.report.created_at = 50_000 + (i as i64) * 10;
            ra.signature = sign_struct(&ra.report, &member);
            a.apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![ra],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();

            let mut tb = [0u8; 32];
            tb[0] = (i + 100) as u8;
            let mut rb = report(&owner, tb, &member, 1);
            rb.report.created_at = 50_005 + (i as i64) * 10;
            rb.signature = sign_struct(&rb.report, &member);
            b.apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![rb],
                    resolutions: Vec::new(),
                },
            )
            .unwrap();
        }
        let mut ab = a.clone();
        ab.apply_delta(
            &params,
            &ReportFeedDeltaV1 {
                reports: b.reports.clone(),
                resolutions: b.resolutions.clone(),
            },
        )
        .unwrap();
        let mut ba = b.clone();
        ba.apply_delta(
            &params,
            &ReportFeedDeltaV1 {
                reports: a.reports.clone(),
                resolutions: a.resolutions.clone(),
            },
        )
        .unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.reports.len(), MAX_FEED_REPORTS_PER_HOUR);
        ab.verify(&params).unwrap();

        // Unsorted report state fails fixpoint verify().
        let mut unsorted = ab.clone();
        unsorted.reports.reverse();
        assert!(unsorted.verify(&params).is_err());
    }
}
