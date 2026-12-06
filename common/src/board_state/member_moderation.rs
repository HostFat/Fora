//! Warnings and temporary suspensions addressed to one member.
//!
//! Both are public signed records. The contract checks who may issue them and
//! that the target is a current member. A suspension is a client-side block:
//! the contract cannot use wall-clock time deterministically, so clients stop a
//! suspended member from posting until `until` instead of removing them.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::message::MessageId;
use crate::board_state::reports::ReportReason;
use crate::board_state::roles::{resolve_signer_key, AuthorityProof};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    payload_id_hash, sig_tie_hash, sig_tie_u64, AlgId, ForaSigningKey, SignatureSet,
    VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Old warnings over this limit are dropped deterministically.
pub const MAX_WARNINGS_PER_MEMBER: usize = 20;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct WarningV1 {
    pub target: MemberId,
    pub reason: ReportReason,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedWarning {
    pub warning: WarningV1,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedWarning {
    pub fn new(warning: WarningV1, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&warning, signing_key),
            warning,
            signer: Some(signing_key.member_id()),
            signer_key: Some(signing_key.verifying_key()),
            authority: None,
        }
    }

    pub fn with_optional_authority(mut self, proof: Option<AuthorityProof>) -> Self {
        self.authority = proof.map(Box::new);
        self
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn id(&self) -> MessageId {
        MessageId::from_bytes(payload_id_hash(
            b"fora-v2-member-mod-id",
            &self.warning,
        ))
    }

    pub fn verify_signature_with(&self, key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.warning, &self.signature, key)
            .map_err(|e| format!("Invalid warning signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.warning,
            &self.signature,
            key,
            required,
        )
        .map_err(|e| format!("Invalid warning signature: {}", e))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct WarningsV1 {
    pub warnings: Vec<AuthorizedWarning>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct WarningState {
    pub count: usize,
    pub newest: i64,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct WarningsSummary {
    pub warnings: BTreeMap<MemberId, WarningState>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub warning_ids: BTreeSet<MessageId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub warning_ties: BTreeMap<MessageId, u64>,
    /// Per-member oldest retained `(created_at, id)` when that member is at
    /// `MAX_WARNINGS_PER_MEMBER`, stopping anti-entropy spin on evicted warnings.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_floors: BTreeMap<MemberId, (i64, MessageId)>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct WarningsDelta {
    #[serde(default)]
    pub warnings: Vec<AuthorizedWarning>,
}

fn warning_map(warnings: &[AuthorizedWarning]) -> BTreeMap<MemberId, WarningState> {
    let mut map: BTreeMap<MemberId, WarningState> = BTreeMap::new();
    for entry in warnings {
        let state = map.entry(entry.warning.target).or_default();
        state.count += 1;
        state.newest = state.newest.max(entry.warning.created_at);
    }
    map
}

fn verify_warning(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    entry: &AuthorizedWarning,
) -> Result<(), String> {
    let required_algs = state.required_sig_algs()?;
    let signer = entry.signer_id(parameters);
    let key = resolve_signer_key(state, parameters, &signer, entry.signer_key.as_ref())?;
    entry.verify_signature_with_algs(&key, &required_algs)?;
    let at = crate::board_state::rate_limit::system_time_from_ms(entry.warning.created_at);
    crate::board_state::roles::verify_admin_authority(
        state,
        parameters,
        &signer,
        entry.authority.as_deref(),
        8,
        at,
    )
    .map_err(|_| "Only the owner or an admin can warn a member".to_string())?;
    if entry.warning.target == state.ownership.current_owner(parameters)
        || entry.warning.target == state.ownership.owner_at(parameters, at)
    {
        return Err("The owner cannot be warned".to_string());
    }
    if !state
        .members
        .members
        .iter()
        .any(|member| member.member.id() == entry.warning.target)
    {
        return Err("Warning targets a member who is not on this board".to_string());
    }
    Ok(())
}

impl WarningsV1 {
    pub fn count_for(&self, member: MemberId) -> usize {
        self.warnings
            .iter()
            .filter(|entry| entry.warning.target == member)
            .count()
    }

    pub fn for_member(&self, member: MemberId) -> Vec<&AuthorizedWarning> {
        let mut list: Vec<&AuthorizedWarning> = self
            .warnings
            .iter()
            .filter(|entry| entry.warning.target == member)
            .collect();
        list.compact_sort_by_key(|entry| std::cmp::Reverse(entry.warning.created_at));
        list
    }

    fn enforce_per_member_cap(&mut self) {
        self.warnings
            .compact_sort_by_cached_key(|entry| (entry.id().0 .0, sig_tie_hash(&entry.signature)));
        self.warnings.dedup_by_key(|entry| entry.id());

        let mut by_member: BTreeMap<MemberId, Vec<AuthorizedWarning>> = BTreeMap::new();
        for entry in std::mem::take(&mut self.warnings) {
            by_member
                .entry(entry.warning.target)
                .or_default()
                .push(entry);
        }
        let mut kept = Vec::new();
        for mut list in by_member.into_values() {
            if list.len() > MAX_WARNINGS_PER_MEMBER {
                list.compact_sort_by_cached_key(|entry| {
                    (std::cmp::Reverse(entry.warning.created_at), entry.id().0 .0)
                });
                list.truncate(MAX_WARNINGS_PER_MEMBER);
            }
            kept.extend(list);
        }
        kept.compact_sort_by_cached_key(|entry| entry.id().0 .0);
        self.warnings = kept;
    }

    pub fn cleanup(&mut self, state: &ChatBoardStateV1, parameters: &ChatBoardParametersV1) {
        let current_owner = state.ownership.current_owner(parameters);
        let member_ids: HashSet<MemberId> = state
            .members
            .members
            .iter()
            .map(|member| member.member.id())
            .collect();
        self.warnings.retain(|entry| {
            entry.warning.target != current_owner
                && member_ids.contains(&entry.warning.target)
                && verify_warning(state, parameters, entry).is_ok()
        });
        self.enforce_per_member_cap();
    }
}

impl ComposableState for WarningsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = WarningsSummary;
    type Delta = WarningsDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let mut ids = HashSet::with_capacity(self.warnings.len());
        let mut per_member: HashMap<MemberId, usize> = HashMap::new();
        for entry in &self.warnings {
            if !ids.insert(entry.id()) {
                return Err("Duplicate warning".to_string());
            }
            let count = per_member.entry(entry.warning.target).or_insert(0);
            *count += 1;
            if *count > MAX_WARNINGS_PER_MEMBER {
                return Err("Too many warnings for one member".to_string());
            }
            verify_warning(parent_state, parameters, entry)?;
        }
        Ok(())
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        let mut by_target: BTreeMap<MemberId, Vec<&AuthorizedWarning>> = BTreeMap::new();
        for entry in &self.warnings {
            by_target
                .entry(entry.warning.target)
                .or_default()
                .push(entry);
        }
        let mut member_floors = BTreeMap::new();
        for (target, list) in by_target {
            if list.len() >= MAX_WARNINGS_PER_MEMBER {
                if let Some(floor) = list
                    .into_iter()
                    .min_by_key(|e| (e.warning.created_at, std::cmp::Reverse(e.id().0 .0)))
                {
                    member_floors.insert(target, (floor.warning.created_at, floor.id()));
                }
            }
        }
        WarningsSummary {
            warnings: warning_map(&self.warnings),
            warning_ids: self.warnings.iter().map(|entry| entry.id()).collect(),
            warning_ties: self
                .warnings
                .iter()
                .map(|entry| (entry.id(), sig_tie_u64(&entry.signature)))
                .collect(),
            member_floors,
        }
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state: &Self::Summary,
    ) -> Option<Self::Delta> {
        let current = warning_map(&self.warnings);
        let warnings: Vec<AuthorizedWarning> = self
            .warnings
            .iter()
            .filter(|entry| {
                let id = entry.id();
                if old_state.warning_ids.contains(&id) {
                    return old_state
                        .warning_ties
                        .get(&id)
                        .is_some_and(|&tie| sig_tie_u64(&entry.signature) < tie);
                }
                if let Some(&(floor_at, floor_id)) =
                    old_state.member_floors.get(&entry.warning.target)
                {
                    if (entry.warning.created_at, std::cmp::Reverse(id.0 .0))
                        < (floor_at, std::cmp::Reverse(floor_id.0 .0))
                    {
                        return false;
                    }
                }
                if !old_state.warning_ids.is_empty() {
                    return true;
                }
                old_state.warnings.get(&entry.warning.target)
                    != current.get(&entry.warning.target)
            })
            .cloned()
            .collect();
        if warnings.is_empty() {
            None
        } else {
            Some(WarningsDelta { warnings })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let Some(delta) = delta else {
            return Ok(());
        };
        let mut next = self.clone();
        for entry in &delta.warnings {
            verify_warning(parent_state, parameters, entry)?;
            let id = entry.id();
            match next.warnings.iter_mut().find(|existing| existing.id() == id) {
                Some(existing) => {
                    if sig_tie_hash(&entry.signature) < sig_tie_hash(&existing.signature) {
                        *existing = entry.clone();
                    }
                }
                None => next.warnings.push(entry.clone()),
            }
        }
        next.enforce_per_member_cap();
        *self = next;
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SuspensionV1 {
    pub target: MemberId,
    pub reason: ReportReason,
    pub until: i64,
    pub created_at: i64,
    pub generation: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedSuspension {
    pub suspension: SuspensionV1,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedSuspension {
    pub fn new(suspension: SuspensionV1, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&suspension, signing_key),
            suspension,
            signer: Some(signing_key.member_id()),
            signer_key: Some(signing_key.verifying_key()),
            authority: None,
        }
    }

    pub fn with_optional_authority(mut self, proof: Option<AuthorityProof>) -> Self {
        self.authority = proof.map(Box::new);
        self
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn verify_signature_with(&self, key: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.suspension, &self.signature, key)
            .map_err(|e| format!("Invalid suspension signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.suspension,
            &self.signature,
            key,
            required,
        )
        .map_err(|e| format!("Invalid suspension signature: {}", e))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct SuspensionsV1 {
    pub suspensions: Vec<AuthorizedSuspension>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct SuspensionState {
    pub until: i64,
    pub generation: u64,
    #[serde(default)]
    pub digest: i64,
    #[serde(default)]
    pub sig_tie: u64,
}

fn record_digest<T: serde::Serialize>(value: &T) -> i64 {
    let mut bytes = Vec::new();
    let _ = ciborium::ser::into_writer(value, &mut bytes);
    freenet_scaffold::util::fast_hash(&bytes).0
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct SuspensionsSummary {
    pub suspensions: BTreeMap<MemberId, SuspensionState>,
    /// Deterministic prune cutoff (`watermark - EXPIRED_RECORD_RETENTION_MS`) of
    /// the peer; suspensions with `until < cutoff` would be pruned on arrival.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prune_cutoff_ms: Option<i64>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct SuspensionsDelta {
    #[serde(default)]
    pub suspensions: Vec<AuthorizedSuspension>,
}

fn suspension_map(suspensions: &[AuthorizedSuspension]) -> BTreeMap<MemberId, SuspensionState> {
    suspensions
        .iter()
        .map(|entry| {
            (
                entry.suspension.target,
                SuspensionState {
                    until: entry.suspension.until,
                    generation: entry.suspension.generation,
                    digest: record_digest(&entry.suspension),
                    sig_tie: sig_tie_u64(&entry.signature),
                },
            )
        })
        .collect()
}

fn verify_suspension(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    entry: &AuthorizedSuspension,
) -> Result<(), String> {
    if entry.suspension.generation == 0 || entry.suspension.generation == u64::MAX {
        return Err("Suspension generation is out of range".to_string());
    }
    let required_algs = state.required_sig_algs()?;
    let signer = entry.signer_id(parameters);
    let key = resolve_signer_key(state, parameters, &signer, entry.signer_key.as_ref())?;
    entry.verify_signature_with_algs(&key, &required_algs)?;
    let at = crate::board_state::rate_limit::system_time_from_ms(entry.suspension.created_at);
    crate::board_state::roles::verify_admin_authority(
        state,
        parameters,
        &signer,
        entry.authority.as_deref(),
        8,
        at,
    )
    .map_err(|_| "Only the owner or an admin can suspend a member".to_string())?;
    if entry.suspension.target == state.ownership.current_owner(parameters)
        || entry.suspension.target == state.ownership.owner_at(parameters, at)
    {
        return Err("The owner cannot be suspended".to_string());
    }
    if entry.suspension.until <= entry.suspension.created_at {
        return Err("A suspension must end after it starts".to_string());
    }
    if !state
        .members
        .members
        .iter()
        .any(|member| member.member.id() == entry.suspension.target)
    {
        return Err("Suspension targets a member who is not on this board".to_string());
    }
    Ok(())
}

impl SuspensionsV1 {
    /// The end of the active suspension for this member, if any.
    pub fn active_until(&self, member: MemberId, now_ms: i64) -> Option<i64> {
        self.suspensions
            .iter()
            .filter(|entry| entry.suspension.target == member)
            .max_by_key(|entry| {
                (
                    entry.suspension.generation,
                    std::cmp::Reverse(record_digest(&entry.suspension)),
                    std::cmp::Reverse(sig_tie_hash(&entry.signature)),
                )
            })
            .filter(|entry| entry.suspension.until > now_ms)
            .map(|entry| entry.suspension.until)
    }

    pub fn cleanup(&mut self, state: &ChatBoardStateV1, parameters: &ChatBoardParametersV1) {
        let current_owner = state.ownership.current_owner(parameters);
        let member_ids: HashSet<MemberId> = state
            .members
            .members
            .iter()
            .map(|member| member.member.id())
            .collect();
        self.suspensions.retain(|entry| {
            entry.suspension.target != current_owner
                && member_ids.contains(&entry.suspension.target)
                && verify_suspension(state, parameters, entry).is_ok()
        });
        self.suspensions.compact_sort_by_cached_key(|entry| {
            (
                entry.suspension.target.0 .0,
                std::cmp::Reverse(entry.suspension.generation),
                record_digest(&entry.suspension),
                sig_tie_hash(&entry.signature),
            )
        });
        self.suspensions
            .dedup_by_key(|entry| entry.suspension.target);
        self.suspensions
            .compact_sort_by_key(|entry| entry.suspension.target.0 .0);
    }
}

impl ComposableState for SuspensionsV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = SuspensionsSummary;
    type Delta = SuspensionsDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        let mut targets = HashSet::with_capacity(self.suspensions.len());
        for entry in &self.suspensions {
            if !targets.insert(entry.suspension.target) {
                return Err("Duplicate suspension for one member".to_string());
            }
            verify_suspension(parent_state, parameters, entry)?;
        }
        Ok(())
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        let watermark = parent_state.deterministic_watermark_ms();
        let prune_cutoff_ms = (watermark > ChatBoardStateV1::EXPIRED_RECORD_RETENTION_MS)
            .then_some(watermark - ChatBoardStateV1::EXPIRED_RECORD_RETENTION_MS);
        SuspensionsSummary {
            suspensions: suspension_map(&self.suspensions),
            prune_cutoff_ms,
        }
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state: &Self::Summary,
    ) -> Option<Self::Delta> {
        let suspensions: Vec<AuthorizedSuspension> = self
            .suspensions
            .iter()
            .filter(|entry| {
                if old_state
                    .prune_cutoff_ms
                    .is_some_and(|cutoff| entry.suspension.until < cutoff)
                {
                    return false;
                }
                old_state
                    .suspensions
                    .get(&entry.suspension.target)
                    .map(|old| {
                        let dig = record_digest(&entry.suspension);
                        old.generation < entry.suspension.generation
                            || (old.generation == entry.suspension.generation
                                && (dig < old.digest
                                    || (dig == old.digest
                                        && sig_tie_u64(&entry.signature) < old.sig_tie)))
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        if suspensions.is_empty() {
            None
        } else {
            Some(SuspensionsDelta { suspensions })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let Some(delta) = delta else {
            return Ok(());
        };
        let mut next = self.clone();
        for entry in &delta.suspensions {
            verify_suspension(parent_state, parameters, entry)?;
            match next
                .suspensions
                .iter_mut()
                .find(|existing| existing.suspension.target == entry.suspension.target)
            {
                Some(existing) => {
                    let inc_rank = (
                        entry.suspension.generation,
                        std::cmp::Reverse(record_digest(&entry.suspension)),
                        std::cmp::Reverse(sig_tie_hash(&entry.signature)),
                    );
                    let cur_rank = (
                        existing.suspension.generation,
                        std::cmp::Reverse(record_digest(&existing.suspension)),
                        std::cmp::Reverse(sig_tie_hash(&existing.signature)),
                    );
                    if inc_rank > cur_rank {
                        *existing = entry.clone();
                    }
                }
                None => next.suspensions.push(entry.clone()),
            }
        }
        next.suspensions
            .compact_sort_by_key(|entry| entry.suspension.target.0 .0);
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use crate::board_state::member::{AuthorizedMember, Member, MembersV1};
    use crate::board_state::secret::BoardSecretsV1;
    use crate::board_state::OwnerKeysV1;
    use crate::ChatBoardStateV1;
    use rand::RngCore;

    fn random_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    fn board() -> (
        ChatBoardStateV1,
        ChatBoardParametersV1,
        ForaSigningKey,
        ForaSigningKey,
        MemberId,
    ) {
        let owner_sk = random_sk();
        let owner_id = owner_sk.member_id();
        let parameters = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();
        let member_id = member_sk.member_id();
        let member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk,
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk),
            members: MembersV1 {
                members: vec![member],
            },
            secrets: BoardSecretsV1::default(),
            ..Default::default()
        };
        (state, parameters, owner_sk, member_sk, member_id)
    }

    #[test]
    fn only_owner_or_admin_warn_and_suspend() {
        let (mut state, parameters, owner_sk, member_sk, member_id) = board();
        let warning = WarningV1 {
            target: member_id,
            reason: ReportReason::Spam,
            created_at: 100,
        };
        state
            .warnings
            .warnings
            .push(AuthorizedWarning::new(warning.clone(), &owner_sk));
        state
            .warnings
            .verify(&state, &parameters)
            .expect("the owner can warn a member");

        state.warnings.warnings.clear();
        state
            .warnings
            .warnings
            .push(AuthorizedWarning::new(warning, &member_sk));
        assert!(state.warnings.verify(&state, &parameters).is_err());

        let suspension = SuspensionV1 {
            target: member_id,
            reason: ReportReason::Abuse,
            until: 200,
            created_at: 100,
            generation: 1,
        };
        state
            .suspensions
            .suspensions
            .push(AuthorizedSuspension::new(suspension.clone(), &owner_sk));
        state
            .suspensions
            .verify(&state, &parameters)
            .expect("the owner can suspend a member");
        assert_eq!(state.suspensions.active_until(member_id, 150), Some(200));
        assert_eq!(state.suspensions.active_until(member_id, 250), None);
    }

    #[test]
    fn a_suspension_must_end_after_it_starts() {
        let (mut state, parameters, owner_sk, _member_sk, member_id) = board();
        let suspension = SuspensionV1 {
            target: member_id,
            reason: ReportReason::Spam,
            until: 100,
            created_at: 100,
            generation: 1,
        };
        state
            .suspensions
            .suspensions
            .push(AuthorizedSuspension::new(suspension, &owner_sk));
        assert!(state.suspensions.verify(&state, &parameters).is_err());
    }
}
