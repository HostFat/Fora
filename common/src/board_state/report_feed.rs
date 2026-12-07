//! Topic reports and resolutions, kept outside the section index.
//!
//! Reporting a topic used to rewrite the page of the section index and
//! broadcast it to every reader. This small per-board contract keeps the
//! moderation queue instead. The contract checks structure, caps and (for
//! resolutions) the resolver signature; the client verifies the reporter
//! signature and the moderator authority against the board state before it
//! shows an entry.

use crate::sort::CompactSort;
use crate::board_state::image_retirements::{AuthorizedImageRetirement, MAX_RETIREMENT_REASON};
use crate::board_state::member::MemberId;
use crate::board_state::member_moderation::{
    AuthorizedSuspension, AuthorizedWarning, MAX_WARNINGS_PER_MEMBER,
};
use crate::board_state::member_shards::{
    merge_owner_keys, merge_ownership_transfers, owner_key_at_epochs,
    verify_image_retire_proof_standalone_at, verify_member_moderation_proof_standalone_at,
    verify_member_proof, verify_moderation_proof_standalone_at, verify_owner_keys_binding,
    verify_ownership_epochs, OwnerEpoch,
};
use crate::board_state::message::MessageId;
use crate::board_state::ownership::{AuthorizedOwnerTransfer, MAX_OWNER_TRANSFERS};
use crate::board_state::rate_limit::{exceeds_window, REPORT_RATE_WINDOW_MS};
use crate::board_state::sections::SectionId;
use crate::board_state::topics::{
    AuthorizedTopicReportResolutionV1, AuthorizedTopicReportV1, TopicReportKey,
    MAX_TOPIC_REPORT_BYTES,
};
use crate::crypto::{sig_tie_hash, sig_tie_u64, KeySetId, SignatureSet, VerifyingKeySet};
use crate::util::verify_struct;
use crate::ChatBoardStateV1;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// A busy board still needs a bounded queue. Older reports are dropped when
/// the cap is reached; the resolutions that point at them go with them.
pub const MAX_REPORT_FEED: usize = 150;
pub const MAX_REPORT_FEED_RESOLUTIONS: usize = 150;
/// Anti-spam per-reporter quota: no single non-owner member can fill the
/// entire moderation queue.
pub const MAX_REPORTS_PER_REPORTER: usize = 25;
/// Anti-spam hourly burst cap per non-owner reporter inside one moderation feed.
pub const MAX_FEED_REPORTS_PER_HOUR: usize = 10;
/// Board-wide (`section: None`) caps for image retirements, warnings, and suspensions
/// moved out of the root board contract.
pub const MAX_IMAGE_RETIREMENTS: usize = 200;
pub const MAX_BOARD_WARNINGS: usize = 200;
pub const MAX_BOARD_SUSPENSIONS: usize = 150;

/// Contract parameters for a board or per-section moderation feed.
/// `section: None` addresses the board-wide feed (including image retirements,
/// warnings, and suspensions); `section: Some(id)` addresses one section's
/// report/resolution queue.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ModerationParametersV1 {
    pub owner: KeySetId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<SectionId>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ReportFeedStateV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub reports: Vec<AuthorizedTopicReportV1>,
    #[serde(default)]
    pub resolutions: Vec<AuthorizedTopicReportResolutionV1>,
    /// Founding-to-current ownership transfers for standalone verification of
    /// board-wide moderation records (`section: None` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    /// Board-level image retirements / hash denylist (`section: None` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_retirements: Vec<AuthorizedImageRetirement>,
    /// Member warnings (`section: None` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<AuthorizedWarning>,
    /// Member temporary suspensions (`section: None` only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspensions: Vec<AuthorizedSuspension>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct ReportFeedDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub reports: Vec<AuthorizedTopicReportV1>,
    #[serde(default)]
    pub resolutions: Vec<AuthorizedTopicReportResolutionV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_retirements: Vec<AuthorizedImageRetirement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<AuthorizedWarning>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspensions: Vec<AuthorizedSuspension>,
}

/// Compact summary for incremental Freenet state synchronization: maps each
/// report and resolution key to `(generation, sig_tie)` plus retention floors
/// and per-actor quota summaries to prevent anti-entropy spin.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct ReportFeedSummaryV1 {
    #[serde(default)]
    pub has_owner_keys: bool,
    #[serde(default)]
    pub reports: BTreeMap<TopicReportKey, (u64, u64)>,
    #[serde(default)]
    pub resolutions: BTreeMap<TopicReportKey, (u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<(bool, i64, TopicReportKey)>,
    /// Per-reporter worst retained `(!unresolved, created_at, key)` for non-owner
    /// reporters at `MAX_REPORTS_PER_REPORTER`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reporter_floors: BTreeMap<MemberId, (bool, i64, TopicReportKey)>,
    /// Sorted report timestamps for non-owner reporters with `>= MAX_FEED_REPORTS_PER_HOUR`
    /// reports, so senders avoid re-sending burst-evicted reports.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reporter_timestamps: BTreeMap<MemberId, Vec<i64>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ownership_transfers: BTreeMap<u64, (u64, u64)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub image_retirement_ids: BTreeSet<MessageId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub image_retirement_ties: BTreeMap<MessageId, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_retirements_floor: Option<(i64, MessageId)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub warning_ids: BTreeSet<MessageId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub warning_ties: BTreeMap<MessageId, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings_floor: Option<(i64, MessageId)>,
    /// Per-member oldest retained warning `(created_at, id)` when at `MAX_WARNINGS_PER_MEMBER`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub warning_member_floors: BTreeMap<MemberId, (i64, MessageId)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub suspensions: BTreeMap<MemberId, (u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspensions_floor: Option<(i64, i64, MemberId)>,
}

fn sig_tie(signature: &SignatureSet) -> u64 {
    sig_tie_u64(signature)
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
    owner_keys: &VerifyingKeySet,
) -> Result<(), String> {
    if entry.report.generation == 0 || entry.report.generation == u64::MAX {
        return Err("report generation is out of range".to_string());
    }
    if entry.report.created_at <= 0 {
        return Err("report timestamp is missing".to_string());
    }
    if entry.report.body.declared_len() > MAX_TOPIC_REPORT_BYTES {
        return Err("report body is too large".to_string());
    }
    let key = entry
        .signer_key
        .as_ref()
        .ok_or("report has no signer key")?;
    if MemberId::from(key) != entry.report.reporter {
        return Err("report signer key does not match reporter id".to_string());
    }
    verify_struct(&entry.report, &entry.signature, key)
        .map_err(|error| format!("invalid report signature: {error}"))?;
    verify_member_proof(
        owner_keys,
        &entry.report.reporter,
        key,
        entry.proof.as_deref(),
    )
}

fn verify_resolution(
    entry: &AuthorizedTopicReportResolutionV1,
    owner_keys: &VerifyingKeySet,
) -> Result<(), String> {
    let value = &entry.resolution;
    if value.generation == 0 || value.generation == u64::MAX {
        return Err("resolution generation is out of range".to_string());
    }
    if value.created_at <= 0 {
        return Err("resolution timestamp is missing".to_string());
    }
    let key = entry
        .signer_key
        .as_ref()
        .ok_or("resolution has no signer key")?;
    if MemberId::from(key) != value.resolved_by {
        return Err("resolution signer key does not match its id".to_string());
    }
    verify_struct(value, &entry.signature, key)
        .map_err(|error| format!("invalid resolution signature: {error}"))?;
    verify_moderation_proof_standalone_at(
        owner_keys,
        &value.resolved_by,
        key,
        entry.authority.as_deref(),
        &entry.ownership_transfers,
        Some(value.created_at),
    )
}

fn upsert_report(list: &mut Vec<AuthorizedTopicReportV1>, entry: &AuthorizedTopicReportV1) {
    let key = report_key(entry);
    if let Some(existing) = list.iter_mut().find(|existing| report_key(existing) == key) {
        if entry.report.generation > existing.report.generation
            || (entry.report.generation == existing.report.generation
                && sig_tie_hash(&entry.signature) < sig_tie_hash(&existing.signature))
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
                && sig_tie_hash(&entry.signature) < sig_tie_hash(&existing.signature))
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

fn verify_image_retirement_standalone(
    entry: &AuthorizedImageRetirement,
    params: &ModerationParametersV1,
    owner_keys: &VerifyingKeySet,
    ownership_transfers: &[AuthorizedOwnerTransfer],
) -> Result<(), String> {
    let retirement = &entry.retirement;
    if retirement.reason.chars().count() > MAX_RETIREMENT_REASON {
        return Err("image retirement reason is too long".to_string());
    }
    if retirement.instance == [0u8; 32] || retirement.sha256 == [0u8; 32] {
        return Err("image retirement needs a contract and a hash".to_string());
    }
    let board_params = crate::board_state::ChatBoardParametersV1 {
        owner: params.owner,
    };
    let signer = entry.signer_id(&board_params);
    let signer_key = if signer == board_params.owner_id() {
        owner_keys
    } else {
        entry
            .signer_key
            .as_ref()
            .ok_or_else(|| "image retirement is missing signer_key".to_string())?
    };
    entry.verify_signature_with(signer_key)?;
    verify_image_retire_proof_standalone_at(
        owner_keys,
        &signer,
        signer_key,
        entry.authority.as_deref(),
        ownership_transfers,
        Some(retirement.created_at),
    )
}

fn verify_warning_standalone(
    entry: &AuthorizedWarning,
    params: &ModerationParametersV1,
    owner_keys: &VerifyingKeySet,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    epochs: &[OwnerEpoch],
) -> Result<(), String> {
    let board_params = crate::board_state::ChatBoardParametersV1 {
        owner: params.owner,
    };
    let founding_owner = board_params.owner_id();
    let current_owner = epochs
        .last()
        .map(|e| MemberId::from(&e.key))
        .unwrap_or(founding_owner);
    let owner_at_vk = owner_key_at_epochs(epochs, entry.warning.created_at)
        .ok_or_else(|| "missing ownership epochs".to_string())?;
    let owner_at = MemberId::from(owner_at_vk);
    if entry.warning.target == founding_owner
        || entry.warning.target == current_owner
        || entry.warning.target == owner_at
    {
        return Err("The owner cannot be warned".to_string());
    }
    let signer = entry.signer_id(&board_params);
    let signer_key = if signer == founding_owner {
        owner_keys
    } else {
        entry
            .signer_key
            .as_ref()
            .ok_or_else(|| "warning is missing signer_key".to_string())?
    };
    entry.verify_signature_with(signer_key)?;
    verify_member_moderation_proof_standalone_at(
        owner_keys,
        &signer,
        signer_key,
        entry.authority.as_deref(),
        ownership_transfers,
        Some(entry.warning.created_at),
    )
}

fn verify_suspension_standalone(
    entry: &AuthorizedSuspension,
    params: &ModerationParametersV1,
    owner_keys: &VerifyingKeySet,
    ownership_transfers: &[AuthorizedOwnerTransfer],
    epochs: &[OwnerEpoch],
) -> Result<(), String> {
    if entry.suspension.generation == 0 || entry.suspension.generation == u64::MAX {
        return Err("Suspension generation is out of range".to_string());
    }
    let board_params = crate::board_state::ChatBoardParametersV1 {
        owner: params.owner,
    };
    let founding_owner = board_params.owner_id();
    let current_owner = epochs
        .last()
        .map(|e| MemberId::from(&e.key))
        .unwrap_or(founding_owner);
    let owner_at_vk = owner_key_at_epochs(epochs, entry.suspension.created_at)
        .ok_or_else(|| "missing ownership epochs".to_string())?;
    let owner_at = MemberId::from(owner_at_vk);
    if entry.suspension.target == founding_owner
        || entry.suspension.target == current_owner
        || entry.suspension.target == owner_at
    {
        return Err("The owner cannot be suspended".to_string());
    }
    if entry.suspension.until <= entry.suspension.created_at {
        return Err("A suspension must end after it starts".to_string());
    }
    let signer = entry.signer_id(&board_params);
    let signer_key = if signer == founding_owner {
        owner_keys
    } else {
        entry
            .signer_key
            .as_ref()
            .ok_or_else(|| "suspension is missing signer_key".to_string())?
    };
    entry.verify_signature_with(signer_key)?;
    verify_member_moderation_proof_standalone_at(
        owner_keys,
        &signer,
        signer_key,
        entry.authority.as_deref(),
        ownership_transfers,
        Some(entry.suspension.created_at),
    )
}

impl ReportFeedStateV1 {
    pub fn verify(&self, params: &ModerationParametersV1) -> Result<(), String> {
        if params.section.is_some()
            && (!self.image_retirements.is_empty()
                || !self.warnings.is_empty()
                || !self.suspensions.is_empty()
                || !self.ownership_transfers.is_empty())
        {
            return Err(
                "board-wide moderation records are only allowed on section: None feed".to_string(),
            );
        }
        if self.reports.len() > MAX_REPORT_FEED {
            return Err("too many reports".to_string());
        }
        if self.resolutions.len() > MAX_REPORT_FEED_RESOLUTIONS {
            return Err("too many report resolutions".to_string());
        }
        if self.ownership_transfers.len() > MAX_OWNER_TRANSFERS {
            return Err("too many ownership transfers".to_string());
        }
        if self.image_retirements.len() > MAX_IMAGE_RETIREMENTS {
            return Err("too many image retirements".to_string());
        }
        if self.warnings.len() > MAX_BOARD_WARNINGS {
            return Err("too many warnings".to_string());
        }
        if self.suspensions.len() > MAX_BOARD_SUSPENSIONS {
            return Err("too many suspensions".to_string());
        }
        if let Some(keys) = &self.owner_keys {
            verify_owner_keys_binding(keys, &params.owner)?;
        }
        let has_records = !self.reports.is_empty()
            || !self.resolutions.is_empty()
            || !self.ownership_transfers.is_empty()
            || !self.image_retirements.is_empty()
            || !self.warnings.is_empty()
            || !self.suspensions.is_empty();
        if !has_records {
            return Ok(());
        }
        let owner_keys = self
            .owner_keys
            .as_ref()
            .ok_or_else(|| "report feed is missing owner_keys".to_string())?;
        let epochs = verify_ownership_epochs(owner_keys, &self.ownership_transfers)?;
        let mut reports = HashSet::new();
        for entry in &self.reports {
            verify_report(entry, owner_keys)?;
            if !reports.insert(report_key(entry)) {
                return Err("duplicate report".to_string());
            }
        }
        check_reporter_quotas(&self.reports, params)?;
        let mut resolutions = HashSet::new();
        for entry in &self.resolutions {
            verify_resolution(entry, owner_keys)?;
            if !resolutions.insert(resolution_key(entry)) {
                return Err("duplicate report resolution".to_string());
            }
            if !reports.contains(&resolution_key(entry)) {
                return Err("resolution targets a missing report".to_string());
            }
        }
        let mut retirement_ids = HashSet::new();
        for entry in &self.image_retirements {
            verify_image_retirement_standalone(
                entry,
                params,
                owner_keys,
                &self.ownership_transfers,
            )?;
            if !retirement_ids.insert(entry.id()) {
                return Err("duplicate image retirement".to_string());
            }
        }
        let mut warning_ids = HashSet::new();
        let mut warnings_per_member: BTreeMap<MemberId, usize> = BTreeMap::new();
        for entry in &self.warnings {
            verify_warning_standalone(
                entry,
                params,
                owner_keys,
                &self.ownership_transfers,
                &epochs,
            )?;
            if !warning_ids.insert(entry.id()) {
                return Err("duplicate warning".to_string());
            }
            let count = warnings_per_member.entry(entry.warning.target).or_insert(0);
            *count += 1;
            if *count > MAX_WARNINGS_PER_MEMBER {
                return Err("too many warnings for a single member".to_string());
            }
        }
        let mut suspension_targets = HashSet::new();
        for entry in &self.suspensions {
            verify_suspension_standalone(
                entry,
                params,
                owner_keys,
                &self.ownership_transfers,
                &epochs,
            )?;
            if !suspension_targets.insert(entry.suspension.target) {
                return Err("duplicate suspension for target".to_string());
            }
        }
        if self
            .ownership_transfers
            .windows(2)
            .any(|pair| pair[0].transfer.generation >= pair[1].transfer.generation)
        {
            return Err("ownership transfers are not in canonical normalized order".to_string());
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
        if self
            .image_retirements
            .windows(2)
            .any(|pair| pair[0].id().0 .0 >= pair[1].id().0 .0)
        {
            return Err("image retirements are not in canonical normalized order".to_string());
        }
        if self
            .warnings
            .windows(2)
            .any(|pair| pair[0].id().0 .0 >= pair[1].id().0 .0)
        {
            return Err("warnings are not in canonical normalized order".to_string());
        }
        if self
            .suspensions
            .windows(2)
            .any(|pair| pair[0].suspension.target.0 .0 >= pair[1].suspension.target.0 .0)
        {
            return Err("suspensions are not in canonical normalized order".to_string());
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
        if params.section.is_some()
            && (!delta.image_retirements.is_empty()
                || !delta.warnings.is_empty()
                || !delta.suspensions.is_empty()
                || !delta.ownership_transfers.is_empty())
        {
            return Err(
                "board-wide moderation records are only allowed on section: None feed".to_string(),
            );
        }
        let mut next = self.clone();
        merge_owner_keys(&mut next.owner_keys, &delta.owner_keys, &params.owner)?;
        let delta_has_records = !delta.reports.is_empty()
            || !delta.resolutions.is_empty()
            || !delta.ownership_transfers.is_empty()
            || !delta.image_retirements.is_empty()
            || !delta.warnings.is_empty()
            || !delta.suspensions.is_empty();
        if !delta_has_records {
            *self = next;
            return Ok(());
        }
        let owner_keys = next
            .owner_keys
            .clone()
            .ok_or_else(|| "report feed delta is missing owner_keys".to_string())?;
        let transfers_before = next.ownership_transfers.clone();
        merge_ownership_transfers(
            &owner_keys,
            &mut next.ownership_transfers,
            &delta.ownership_transfers,
        )?;
        let epochs = verify_ownership_epochs(&owner_keys, &next.ownership_transfers)?;
        if next.ownership_transfers != transfers_before {
            // Re-validate previously stored board-wide moderation records against
            // the updated ownership epochs and current owner so transferring
            // ownership to a previously warned/suspended member never bricks
            // `validate_state`.
            let transfers_snapshot = next.ownership_transfers.clone();
            next.image_retirements.retain(|entry| {
                verify_image_retirement_standalone(entry, params, &owner_keys, &transfers_snapshot)
                    .is_ok()
            });
            next.warnings.retain(|entry| {
                verify_warning_standalone(entry, params, &owner_keys, &transfers_snapshot, &epochs)
                    .is_ok()
            });
            next.suspensions.retain(|entry| {
                verify_suspension_standalone(
                    entry,
                    params,
                    &owner_keys,
                    &transfers_snapshot,
                    &epochs,
                )
                .is_ok()
            });
        }
        for entry in &delta.reports {
            verify_report(entry, &owner_keys)?;
            upsert_report(&mut next.reports, entry);
        }
        for entry in &delta.resolutions {
            verify_resolution(entry, &owner_keys)?;
            if !next
                .reports
                .iter()
                .any(|report| report_key(report) == resolution_key(entry))
            {
                let reporter = entry.resolution.reporter;
                let reporter_count = next
                    .reports
                    .iter()
                    .filter(|r| r.report.reporter == reporter)
                    .count();
                if next.reports.len() >= MAX_REPORT_FEED
                    || reporter_count >= MAX_FEED_REPORTS_PER_HOUR
                {
                    // Target report may have been deterministically evicted by
                    // global or per-reporter caps/burst limits on this replica.
                    continue;
                }
                return Err("resolution targets a missing report".to_string());
            }
            upsert_resolution(&mut next.resolutions, entry);
        }
        for entry in &delta.image_retirements {
            verify_image_retirement_standalone(
                entry,
                params,
                &owner_keys,
                &next.ownership_transfers,
            )?;
            let id = entry.id();
            match next.image_retirements.iter_mut().find(|e| e.id() == id) {
                Some(existing) => {
                    if sig_tie_hash(&entry.signature) < sig_tie_hash(&existing.signature) {
                        *existing = entry.clone();
                    }
                }
                None => next.image_retirements.push(entry.clone()),
            }
        }
        for entry in &delta.warnings {
            verify_warning_standalone(
                entry,
                params,
                &owner_keys,
                &next.ownership_transfers,
                &epochs,
            )?;
            let id = entry.id();
            match next.warnings.iter_mut().find(|e| e.id() == id) {
                Some(existing) => {
                    if sig_tie_hash(&entry.signature) < sig_tie_hash(&existing.signature) {
                        *existing = entry.clone();
                    }
                }
                None => next.warnings.push(entry.clone()),
            }
        }
        for entry in &delta.suspensions {
            verify_suspension_standalone(
                entry,
                params,
                &owner_keys,
                &next.ownership_transfers,
                &epochs,
            )?;
            match next
                .suspensions
                .iter_mut()
                .find(|e| e.suspension.target == entry.suspension.target)
            {
                Some(existing) => {
                    let take = entry.suspension.generation > existing.suspension.generation
                        || (entry.suspension.generation == existing.suspension.generation
                            && sig_tie_hash(&entry.signature)
                                < sig_tie_hash(&existing.signature));
                    if take {
                        *existing = entry.clone();
                    }
                }
                None => next.suspensions.push(entry.clone()),
            }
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
            list.compact_sort_by_key(|entry| (entry.report.created_at, report_key(entry)));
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
                window_kept.compact_sort_by_cached_key(|entry| {
                    let key = report_key(entry);
                    std::cmp::Reverse((!resolved_set.contains(&key), entry.report.created_at, key))
                });
                window_kept.truncate(MAX_REPORTS_PER_REPORTER);
            }
            kept_reports.extend(window_kept);
        }
        next.reports = kept_reports;

        // Global cap: keep unresolved reports over resolved reports, newest first.
        if next.reports.len() > MAX_REPORT_FEED {
            next.reports.compact_sort_by_cached_key(|entry| {
                let key = report_key(entry);
                std::cmp::Reverse((!resolved_set.contains(&key), entry.report.created_at, key))
            });
            next.reports.truncate(MAX_REPORT_FEED);
        }

        // Drop resolutions whose reports were evicted.
        // Because `next.reports.len() <= MAX_REPORT_FEED == MAX_REPORT_FEED_RESOLUTIONS`
        // and every resolution key is unique and references a live report, the
        // resolution count is automatically bounded by `MAX_REPORT_FEED_RESOLUTIONS`.
        let live_reports: HashSet<TopicReportKey> = next.reports.iter().map(report_key).collect();
        next.resolutions
            .retain(|entry| live_reports.contains(&resolution_key(entry)));

        // Deterministic caps for board-wide moderation lists.
        if next.image_retirements.len() > MAX_IMAGE_RETIREMENTS {
            next.image_retirements.compact_sort_by_cached_key(|entry| {
                (std::cmp::Reverse(entry.retirement.created_at), entry.id().0 .0)
            });
            next.image_retirements.truncate(MAX_IMAGE_RETIREMENTS);
        }
        // Per-member warning cap, then global warning cap.
        let mut by_target: BTreeMap<MemberId, Vec<AuthorizedWarning>> = BTreeMap::new();
        for w in std::mem::take(&mut next.warnings) {
            by_target.entry(w.warning.target).or_default().push(w);
        }
        for mut list in by_target.into_values() {
            if list.len() > MAX_WARNINGS_PER_MEMBER {
                list.compact_sort_by_cached_key(|entry| {
                    (std::cmp::Reverse(entry.warning.created_at), entry.id().0 .0)
                });
                list.truncate(MAX_WARNINGS_PER_MEMBER);
            }
            next.warnings.extend(list);
        }
        if next.warnings.len() > MAX_BOARD_WARNINGS {
            next.warnings.compact_sort_by_cached_key(|entry| {
                (std::cmp::Reverse(entry.warning.created_at), entry.id().0 .0)
            });
            next.warnings.truncate(MAX_BOARD_WARNINGS);
        }
        if next.suspensions.len() > MAX_BOARD_SUSPENSIONS {
            next.suspensions.compact_sort_by_cached_key(|entry| {
                (
                    std::cmp::Reverse(entry.suspension.until),
                    std::cmp::Reverse(entry.suspension.created_at),
                    entry.suspension.target.0 .0,
                )
            });
            next.suspensions.truncate(MAX_BOARD_SUSPENSIONS);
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
        let image_retirements_floor = if self.image_retirements.len() >= MAX_IMAGE_RETIREMENTS {
            self.image_retirements
                .iter()
                .map(|e| (e.retirement.created_at, e.id()))
                .min_by_key(|&(created_at, id)| (created_at, std::cmp::Reverse(id)))
        } else {
            None
        };
        let warnings_floor = if self.warnings.len() >= MAX_BOARD_WARNINGS {
            self.warnings
                .iter()
                .map(|e| (e.warning.created_at, e.id()))
                .min_by_key(|&(created_at, id)| (created_at, std::cmp::Reverse(id)))
        } else {
            None
        };
        let suspensions_floor = if self.suspensions.len() >= MAX_BOARD_SUSPENSIONS {
            self.suspensions
                .iter()
                .min_by_key(|e| {
                    (
                        e.suspension.until,
                        e.suspension.created_at,
                        std::cmp::Reverse(e.suspension.target),
                    )
                })
                .map(|e| (e.suspension.until, e.suspension.created_at, e.suspension.target))
        } else {
            None
        };
        let owner_id = self.owner_keys.as_ref().map(MemberId::from);
        let mut reports_by_reporter: BTreeMap<MemberId, Vec<&AuthorizedTopicReportV1>> =
            BTreeMap::new();
        for entry in &self.reports {
            if Some(entry.report.reporter) != owner_id {
                reports_by_reporter
                    .entry(entry.report.reporter)
                    .or_default()
                    .push(entry);
            }
        }
        let mut reporter_floors = BTreeMap::new();
        let mut reporter_timestamps = BTreeMap::new();
        for (reporter, list) in reports_by_reporter {
            if list.len() >= MAX_REPORTS_PER_REPORTER {
                if let Some(floor) = list
                    .iter()
                    .map(|entry| {
                        let key = report_key(entry);
                        (!resolved_set.contains(&key), entry.report.created_at, key)
                    })
                    .min()
                {
                    reporter_floors.insert(reporter, floor);
                }
            }
            if list.len() >= MAX_FEED_REPORTS_PER_HOUR {
                let mut times: Vec<i64> = list.iter().map(|e| e.report.created_at).collect();
                times.compact_sort();
                reporter_timestamps.insert(reporter, times);
            }
        }
        let mut warnings_by_member: BTreeMap<MemberId, Vec<(i64, MessageId)>> = BTreeMap::new();
        for w in &self.warnings {
            warnings_by_member
                .entry(w.warning.target)
                .or_default()
                .push((w.warning.created_at, w.id()));
        }
        let mut warning_member_floors = BTreeMap::new();
        for (member, list) in warnings_by_member {
            if list.len() >= MAX_WARNINGS_PER_MEMBER {
                if let Some(floor) = list
                    .into_iter()
                    .min_by_key(|&(created_at, id)| (created_at, std::cmp::Reverse(id)))
                {
                    warning_member_floors.insert(member, floor);
                }
            }
        }
        let mut image_retirement_ids = BTreeSet::new();
        let mut image_retirement_ties = BTreeMap::new();
        for e in &self.image_retirements {
            let id = e.id();
            image_retirement_ids.insert(id);
            image_retirement_ties.insert(id, sig_tie(&e.signature));
        }
        let mut warning_ids = BTreeSet::new();
        let mut warning_ties = BTreeMap::new();
        for e in &self.warnings {
            let id = e.id();
            warning_ids.insert(id);
            warning_ties.insert(id, sig_tie(&e.signature));
        }
        ReportFeedSummaryV1 {
            has_owner_keys: self.owner_keys.is_some(),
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
            reporter_floors,
            reporter_timestamps,
            ownership_transfers: self
                .ownership_transfers
                .iter()
                .map(|t| (t.transfer.generation, (t.transfer.digest(), sig_tie(&t.signature))))
                .collect(),
            image_retirement_ids,
            image_retirement_ties,
            image_retirements_floor,
            warning_ids,
            warning_ties,
            warnings_floor,
            warning_member_floors,
            suspensions: self
                .suspensions
                .iter()
                .map(|e| {
                    (
                        e.suspension.target,
                        (e.suspension.generation, sig_tie(&e.signature)),
                    )
                })
                .collect(),
            suspensions_floor,
        }
    }

    pub fn delta(&self, summary: &ReportFeedSummaryV1) -> Option<ReportFeedDeltaV1> {
        let owner_keys = if !summary.has_owner_keys {
            self.owner_keys.clone()
        } else {
            None
        };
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
                        let rank = (!resolved_set.contains(&key), entry.report.created_at, key);
                        if let Some((floor_unres, floor_at, floor_key)) = summary.retention_floor {
                            if rank < (floor_unres, floor_at, floor_key) {
                                return false;
                            }
                        }
                        if let Some(&(floor_unres, floor_at, floor_key)) =
                            summary.reporter_floors.get(&entry.report.reporter)
                        {
                            if rank < (floor_unres, floor_at, floor_key) {
                                return false;
                            }
                        }
                        if let Some(times) = summary.reporter_timestamps.get(&entry.report.reporter)
                        {
                            let t = entry.report.created_at;
                            let prior_in_window = times
                                .iter()
                                .filter(|&&prev| {
                                    prev <= t && t.saturating_sub(prev) < REPORT_RATE_WINDOW_MS
                                })
                                .count();
                            if prior_in_window >= MAX_FEED_REPORTS_PER_HOUR {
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
        let ownership_transfers: Vec<AuthorizedOwnerTransfer> = self
            .ownership_transfers
            .iter()
            .filter(|t| {
                summary
                    .ownership_transfers
                    .get(&t.transfer.generation)
                    .is_none_or(|&(peer_dig, peer_tie)| {
                        (t.transfer.digest(), sig_tie(&t.signature)) < (peer_dig, peer_tie)
                    })
            })
            .cloned()
            .collect();
        let image_retirements: Vec<AuthorizedImageRetirement> = self
            .image_retirements
            .iter()
            .filter(|e| {
                let id = e.id();
                if summary.image_retirement_ids.contains(&id) {
                    return summary
                        .image_retirement_ties
                        .get(&id)
                        .is_some_and(|&peer_tie| sig_tie(&e.signature) < peer_tie);
                }
                if let Some((floor_at, floor_id)) = summary.image_retirements_floor {
                    if (e.retirement.created_at, std::cmp::Reverse(id))
                        < (floor_at, std::cmp::Reverse(floor_id))
                    {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        let warnings: Vec<AuthorizedWarning> = self
            .warnings
            .iter()
            .filter(|e| {
                let id = e.id();
                if summary.warning_ids.contains(&id) {
                    return summary
                        .warning_ties
                        .get(&id)
                        .is_some_and(|&peer_tie| sig_tie(&e.signature) < peer_tie);
                }
                if let Some((floor_at, floor_id)) = summary.warnings_floor {
                    if (e.warning.created_at, std::cmp::Reverse(id))
                        < (floor_at, std::cmp::Reverse(floor_id))
                    {
                        return false;
                    }
                }
                if let Some(&(floor_at, floor_id)) =
                    summary.warning_member_floors.get(&e.warning.target)
                {
                    if (e.warning.created_at, std::cmp::Reverse(id))
                        < (floor_at, std::cmp::Reverse(floor_id))
                    {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        let suspensions: Vec<AuthorizedSuspension> = self
            .suspensions
            .iter()
            .filter(|e| match summary.suspensions.get(&e.suspension.target).copied() {
                Some((gen, tie)) => {
                    e.suspension.generation > gen
                        || (e.suspension.generation == gen && sig_tie(&e.signature) < tie)
                }
                None => {
                    if let Some((floor_until, floor_at, floor_target)) = summary.suspensions_floor {
                        if (
                            e.suspension.until,
                            e.suspension.created_at,
                            std::cmp::Reverse(e.suspension.target),
                        ) < (floor_until, floor_at, std::cmp::Reverse(floor_target))
                        {
                            return false;
                        }
                    }
                    true
                }
            })
            .cloned()
            .collect();
        if owner_keys.is_none()
            && reports.is_empty()
            && resolutions.is_empty()
            && ownership_transfers.is_empty()
            && image_retirements.is_empty()
            && warnings.is_empty()
            && suspensions.is_empty()
        {
            None
        } else {
            Some(ReportFeedDeltaV1 {
                owner_keys,
                reports,
                resolutions,
                ownership_transfers,
                image_retirements,
                warnings,
                suspensions,
            })
        }
    }

    /// Hydrate board-wide image retirements, warnings, and suspensions from
    /// `moderation-contract` (`section: None`) into the in-memory `ChatBoardStateV1`.
    pub fn merge_into_board_moderation(&self, target: &mut ChatBoardStateV1) {
        for r in &self.image_retirements {
            let id = r.id();
            match target
                .image_retirements
                .retirements
                .iter_mut()
                .find(|e| e.id() == id)
            {
                Some(existing) => {
                    if sig_tie_hash(&r.signature) < sig_tie_hash(&existing.signature) {
                        *existing = r.clone();
                    }
                }
                None => target.image_retirements.retirements.push(r.clone()),
            }
        }
        target
            .image_retirements
            .retirements
            .compact_sort_by_cached_key(|e| e.id().0 .0);
        for w in &self.warnings {
            let id = w.id();
            match target.warnings.warnings.iter_mut().find(|e| e.id() == id) {
                Some(existing) => {
                    if sig_tie_hash(&w.signature) < sig_tie_hash(&existing.signature) {
                        *existing = w.clone();
                    }
                }
                None => target.warnings.warnings.push(w.clone()),
            }
        }
        target.warnings.warnings.compact_sort_by_cached_key(|e| e.id().0 .0);
        for s in &self.suspensions {
            match target
                .suspensions
                .suspensions
                .iter_mut()
                .find(|e| e.suspension.target == s.suspension.target)
            {
                Some(existing) => {
                    if s.suspension.generation > existing.suspension.generation
                        || (s.suspension.generation == existing.suspension.generation
                            && sig_tie_hash(&s.signature) < sig_tie_hash(&existing.signature))
                    {
                        *existing = s.clone();
                    }
                }
                None => target.suspensions.suspensions.push(s.clone()),
            }
        }
        target
            .suspensions
            .suspensions
            .compact_sort_by_key(|e| e.suspension.target.0 .0);
    }

    /// Deterministic order so independent merges produce the same bytes.
    fn normalize(&mut self) {
        self.ownership_transfers
            .compact_sort_by_key(|t| t.transfer.generation);
        self.reports.compact_sort_by_key(|entry| {
            (
                *entry.report.topic_id.as_bytes(),
                entry.report.post_id.map(|id| *id.as_bytes()),
                *entry.report.reporter.as_bytes(),
            )
        });
        self.resolutions.compact_sort_by_key(|entry| {
            (
                *entry.resolution.topic_id.as_bytes(),
                entry.resolution.post_id.map(|id| *id.as_bytes()),
                *entry.resolution.reporter.as_bytes(),
            )
        });
        self.image_retirements
            .compact_sort_by_cached_key(|entry| entry.id().0 .0);
        self.warnings.compact_sort_by_cached_key(|entry| entry.id().0 .0);
        self.suspensions
            .compact_sort_by_key(|entry| entry.suspension.target.0 .0);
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
    use crate::crypto::ForaSigningKey;
    use crate::util::sign_struct;

    fn member_proof(
        owner: &ForaSigningKey,
        member_sk: &ForaSigningKey,
    ) -> Option<Box<MemberProofV1>> {
        if member_sk.key_set_id() == owner.key_set_id() {
            return None;
        }
        let owner_id = owner.member_id();
        Some(Box::new(MemberProofV1 {
            ownership_transfers: Vec::new(),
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
                board_config: None,
                grandfathered_proof: None,
            })),
        }))
    }

    fn report(
        owner: &ForaSigningKey,
        topic: [u8; 32],
        reporter: &ForaSigningKey,
        generation: u64,
    ) -> AuthorizedTopicReportV1 {
        let value = TopicReportV1 {
            topic_id: crate::board_state::message::MessageId::from_bytes(topic),
            post_id: None,
            reporter: reporter.member_id(),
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
        reporter: &ForaSigningKey,
        resolver: &ForaSigningKey,
        generation: u64,
    ) -> AuthorizedTopicReportResolutionV1 {
        let value = TopicReportResolutionV1 {
            topic_id: crate::board_state::message::MessageId::from_bytes(topic),
            post_id: None,
            reporter: reporter.member_id(),
            resolved_by: resolver.member_id(),
            created_at: 2_000 + generation as i64,
            generation,
        };
        AuthorizedTopicReportResolutionV1 {
            signature: sign_struct(&value, resolver),
            resolution: value,
            signer_key: Some(resolver.verifying_key()),
            authority: None,
            ownership_transfers: Vec::new(),
        }
    }

    #[test]
    fn a_report_and_its_resolution_upsert_by_generation() {
        let reporter = ForaSigningKey::from_bytes(&[1u8; 32]);
        let resolver = ForaSigningKey::from_bytes(&[2u8; 32]);
        let params = ModerationParametersV1 {
            owner: resolver.key_set_id(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    owner_keys: Some(resolver.verifying_key()),
                    reports: vec![report(&resolver, [7u8; 32], &reporter, 1)],
                    resolutions: Vec::new(),
                    ..Default::default()
                },
            )
            .unwrap();
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: vec![report(&resolver, [7u8; 32], &reporter, 2)],
                    resolutions: vec![resolution([7u8; 32], &reporter, &resolver, 1)],
                    ..Default::default()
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
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.resolutions[0].resolution.generation, 1);
    }

    #[test]
    fn a_resolution_needs_its_report() {
        let reporter = ForaSigningKey::from_bytes(&[1u8; 32]);
        let resolver = ForaSigningKey::from_bytes(&[2u8; 32]);
        let params = ModerationParametersV1 {
            owner: resolver.key_set_id(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        assert!(state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    owner_keys: Some(resolver.verifying_key()),
                    reports: Vec::new(),
                    resolutions: vec![resolution([7u8; 32], &reporter, &resolver, 1)],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn unauthenticated_report_and_resolution_are_rejected() {
        let owner = ForaSigningKey::from_bytes(&[2u8; 32]);
        let stranger = ForaSigningKey::from_bytes(&[99u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.key_set_id(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        let value = TopicReportV1 {
            topic_id: crate::board_state::message::MessageId::from_bytes([9u8; 32]),
            post_id: None,
            reporter: stranger.member_id(),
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
                    owner_keys: Some(owner.verifying_key()),
                    reports: vec![bogus_report],
                    resolutions: Vec::new(),
                    ..Default::default()
                },
            )
            .is_err());

        // Legitimate owner report accepted, then unauthorized resolution rejected.
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    reports: vec![report(&owner, [9u8; 32], &owner, 1)],
                    resolutions: Vec::new(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    reports: Vec::new(),
                    resolutions: vec![resolution([9u8; 32], &owner, &stranger, 1)],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn the_caps_are_enforced() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.key_set_id(),
            section: None,
        };
        let mut state = ReportFeedStateV1::default();
        let batch: Vec<AuthorizedTopicReportV1> = (0..MAX_REPORT_FEED)
            .map(|index| {
                let mut topic = [0u8; 32];
                topic[..8].copy_from_slice(&(index as u64).to_le_bytes());
                report(&owner, topic, &owner, 1)
            })
            .collect();
        state
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    owner_keys: Some(owner.verifying_key()),
                    reports: batch,
                    resolutions: Vec::new(),
                    ..Default::default()
                },
            )
            .unwrap();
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
                    ..Default::default()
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
        let reporter = ForaSigningKey::from_bytes(&[1u8; 32]);
        let resolver = ForaSigningKey::from_bytes(&[2u8; 32]);
        let params = ModerationParametersV1 {
            owner: resolver.key_set_id(),
            section: None,
        };
        let mut peer_a = ReportFeedStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &ReportFeedDeltaV1 {
                    owner_keys: Some(resolver.verifying_key()),
                    reports: vec![report(&resolver, [1u8; 32], &reporter, 1)],
                    resolutions: Vec::new(),
                    ..Default::default()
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
                    ..Default::default()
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
        let owner = ForaSigningKey::from_bytes(&[10u8; 32]);
        let member = ForaSigningKey::from_bytes(&[11u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.key_set_id(),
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
                        owner_keys: if i == 0 {
                            Some(owner.verifying_key())
                        } else {
                            None
                        },
                        reports: vec![rep],
                        resolutions: Vec::new(),
                        ..Default::default()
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
                    ..Default::default()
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
                        ..Default::default()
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
                    ..Default::default()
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
        let owner = ForaSigningKey::from_bytes(&[2u8; 32]);
        let member = ForaSigningKey::from_bytes(&[12u8; 32]);
        let params = ModerationParametersV1 {
            owner: owner.key_set_id(),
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
                    owner_keys: if i == 0 {
                        Some(owner.verifying_key())
                    } else {
                        None
                    },
                    reports: vec![ra],
                    resolutions: Vec::new(),
                    ..Default::default()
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
                    owner_keys: if i == 0 {
                        Some(owner.verifying_key())
                    } else {
                        None
                    },
                    reports: vec![rb],
                    resolutions: Vec::new(),
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let mut ab = a.clone();
        ab.apply_delta(
            &params,
            &ReportFeedDeltaV1 {
                owner_keys: b.owner_keys.clone(),
                reports: b.reports.clone(),
                resolutions: b.resolutions.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        let mut ba = b.clone();
        ba.apply_delta(
            &params,
            &ReportFeedDeltaV1 {
                owner_keys: a.owner_keys.clone(),
                reports: a.reports.clone(),
                resolutions: a.resolutions.clone(),
                ..Default::default()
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
