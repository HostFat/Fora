//! Reusable invite links.
//!
//! A link carries a random signing key; the board state stores its public key
//! together with the role the link grants and an optional use cap. Whoever holds
//! the link signs their own join request with it, so the state never contains a
//! secret and a leaked state cannot mint joins.
//!
//! Expiry is enforced by clients, not by the contract: the contract has no
//! trusted clock, and checking `SystemTime::now` in validation would make peers
//! disagree.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::board_state::roles::{AuthorityProof, RoleId};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    sig_tie_u64, AlgId, ForaSigningKey, KeySetId, SignatureSet, VerifyingKeySet, REQUIRED_DEFAULT,
    SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::SystemTime;

pub type TokenId = [u8; 16];

/// Cap on the admin label stored with a link.
pub const MAX_INVITE_LABEL: usize = 80;

fn is_false(value: &bool) -> bool {
    !*value
}

/// Domain separation for the proof a joiner signs with the link key.
pub fn join_message(board_owner: &KeySetId, member_id: &MemberId) -> Vec<u8> {
    let mut message = b"fora-join-v2".to_vec();
    message.extend_from_slice(board_owner.as_bytes());
    message.extend_from_slice(member_id.as_bytes());
    message
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct InviteToken {
    pub id: TokenId,
    /// Public half of the hybrid key embedded in the link.
    pub verifying_key: VerifyingKeySet,
    /// Role granted to whoever joins through this link.
    pub role_id: RoleId,
    /// `None` means unlimited until the token is revoked.
    pub max_uses: Option<u32>,
    pub not_after: Option<SystemTime>,
    pub generation: u64,
    pub deleted: bool,
    /// Human-readable label chosen when the link is created. Omitted when empty
    /// so tokens signed before the field existed keep verifying.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// Creation time, for the admin list. Omitted when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<SystemTime>,
    /// Whether the link itself carried category keys. The keys are never
    /// stored in the board; this is only the audit flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub includes_category_keys: bool,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedInviteToken {
    pub token: InviteToken,
    pub signature: SignatureSet,
    /// Who signed it. `None` means the owner. Outside the signed payload so
    /// records written before delegation existed keep verifying.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    /// Signer's public key set, kept so the record still verifies after the member
    /// is pruned from the board. It must hash to `signer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    /// Authority the signer held when the link was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedInviteToken {
    pub fn new(token: InviteToken, owner_sk: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&token, owner_sk),
            token,
            signer: None,
            signer_key: None,
            authority: None,
        }
    }

    /// A link created by a member who manages access.
    pub fn signed_by(token: InviteToken, signer: MemberId, signing_key: &ForaSigningKey) -> Self {
        Self {
            signature: sign_struct(&token, signing_key),
            token,
            signer: Some(signer),
            signer_key: Some(signing_key.verifying_key()),
            authority: None,
        }
    }

    pub fn with_authority(mut self, proof: AuthorityProof) -> Self {
        self.authority = Some(Box::new(proof));
        self
    }

    pub fn with_optional_authority(mut self, proof: Option<AuthorityProof>) -> Self {
        if self.signer.is_some() {
            self.authority = proof.map(Box::new);
        }
        self
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    pub fn verify_signature(&self, owner_vk: &VerifyingKeySet) -> Result<(), String> {
        verify_struct(&self.token, &self.signature, owner_vk)
            .map_err(|e| format!("Invalid invite token signature: {}", e))
    }

    pub fn verify_signature_with_algs(
        &self,
        signing_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.token,
            &self.signature,
            signing_key,
            required,
        )
        .map_err(|e| format!("Invalid invite token signature: {}", e))
    }
}

/// Proof that the joiner holds the link key, stored with the member record.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, Debug)]
pub struct JoinProof {
    pub token_id: TokenId,
    pub signature: SignatureSet,
}

impl JoinProof {
    pub fn new(token_id: TokenId, token_sk: &ForaSigningKey, message: &[u8]) -> Self {
        Self {
            token_id,
            signature: token_sk.sign_raw(SIGNING_DOMAIN_BOARD, message, REQUIRED_DEFAULT),
        }
    }

    pub fn verify(&self, token_vk: &VerifyingKeySet, message: &[u8]) -> Result<(), String> {
        token_vk
            .verify_exact(
                REQUIRED_DEFAULT,
                SIGNING_DOMAIN_BOARD,
                message,
                &self.signature,
            )
            .map_err(|e| format!("Invalid invite proof: {}", e))
    }
}

/// Hard cap on invite tokens retained in the root board contract.
pub const MAX_INVITE_TOKENS: usize = 64;

fn token_created_ms(t: &AuthorizedInviteToken) -> i64 {
    t.token
        .created_at
        .map(crate::board_state::rate_limit::system_time_ms)
        .unwrap_or(0)
}

fn token_retention_rank(t: &AuthorizedInviteToken) -> (bool, i64, std::cmp::Reverse<TokenId>) {
    (!t.token.deleted, token_created_ms(t), std::cmp::Reverse(t.token.id))
}

fn token_epoch_u32(state: &ChatBoardStateV1, t: &AuthorizedInviteToken) -> u32 {
    let at = t.token.created_at.unwrap_or(SystemTime::UNIX_EPOCH);
    u32::try_from(state.ownership.epoch_at(at)).unwrap_or(u32::MAX)
}

fn token_rank(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    t: &AuthorizedInviteToken,
) -> (bool, u32, u64, bool, std::cmp::Reverse<u64>) {
    let signer = t.signer_id(parameters);
    let active = crate::board_state::roles::is_active_manager_signer(state, parameters, &signer);
    (
        active,
        token_epoch_u32(state, t),
        t.token.generation,
        t.token.deleted,
        std::cmp::Reverse(sig_tie_u64(&t.signature)),
    )
}

fn verify_single_token(
    token: &AuthorizedInviteToken,
    parent_state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    required_algs: &[AlgId],
) -> Result<(), String> {
    if token.token.generation == u64::MAX {
        return Err("Invite token generation cannot be u64::MAX".to_string());
    }
    if token.token.verifying_key.get(AlgId::ED25519).is_none()
        || token.token.verifying_key.get(AlgId::ML_DSA_65).is_none()
    {
        return Err("Invite token verifying key must include Ed25519 and ML-DSA-65".to_string());
    }
    let signer = token.signer_id(parameters);
    let signing_key = crate::board_state::roles::resolve_signer_key(
        parent_state,
        parameters,
        &signer,
        token.signer_key.as_ref(),
    )?;
    token.verify_signature_with_algs(&signing_key, required_algs)?;
    crate::board_state::roles::verify_manager_authority(
        parent_state,
        parameters,
        &signer,
        token.authority.as_deref(),
        8,
        token
            .token
            .created_at
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
    )?;
    if token.token.label.chars().count() > MAX_INVITE_LABEL {
        return Err("Invite link label is too long".to_string());
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub struct InviteTokensV1 {
    pub tokens: Vec<AuthorizedInviteToken>,
}

impl ComposableState for InviteTokensV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = InviteTokensSummary;
    type Delta = InviteTokensDelta;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if self.tokens.is_empty() {
            return Ok(());
        }
        if self.tokens.len() > MAX_INVITE_TOKENS {
            return Err(format!(
                "Invite token count {} exceeds limit {}",
                self.tokens.len(),
                MAX_INVITE_TOKENS
            ));
        }
        let required_algs = parent_state.required_sig_algs()?;
        let mut ids = std::collections::HashSet::new();
        for token in &self.tokens {
            verify_single_token(token, parent_state, parameters, &required_algs)?;
            if !ids.insert(token.token.id) {
                return Err("Duplicate invite token".to_string());
            }
        }
        Ok(())
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Self::Summary {
        let mut states = BTreeMap::new();
        for token in &self.tokens {
            let signer = token.signer_id(parameters);
            states.insert(
                token.token.id,
                TokenState {
                    generation: token.token.generation,
                    deleted: token.token.deleted,
                    sig_tie: sig_tie_u64(&token.signature),
                    signer_active: crate::board_state::roles::is_active_manager_signer(
                        parent_state,
                        parameters,
                        &signer,
                    ),
                    owner_epoch: token_epoch_u32(parent_state, token),
                },
            );
        }
        let watermark = parent_state.deterministic_watermark_ms();
        let prune_cutoff_ms = (watermark > ChatBoardStateV1::EXPIRED_RECORD_RETENTION_MS)
            .then_some(watermark - ChatBoardStateV1::EXPIRED_RECORD_RETENTION_MS);
        let retention_floor = if self.tokens.len() >= MAX_INVITE_TOKENS {
            self.tokens
                .iter()
                .min_by_key(|t| token_retention_rank(t))
                .map(|t| (!t.token.deleted, token_created_ms(t), t.token.id))
        } else {
            None
        };
        InviteTokensSummary {
            states,
            prune_cutoff_ms,
            retention_floor,
        }
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let referenced_by_self: std::collections::HashSet<TokenId> = parent_state
            .members
            .members
            .iter()
            .filter_map(|m| m.member.join_proof.as_ref().map(|p| p.token_id))
            .collect();
        let tokens = self
            .tokens
            .iter()
            .filter(|t| match old_state_summary.states.get(&t.token.id) {
                Some(s) => {
                    let my_rank = token_rank(parent_state, parameters, t);
                    let peer_rank = (
                        s.signer_active,
                        s.owner_epoch,
                        s.generation,
                        s.deleted,
                        std::cmp::Reverse(s.sig_tie),
                    );
                    my_rank > peer_rank
                }
                None => {
                    if let Some((floor_active, floor_ts, floor_id)) =
                        old_state_summary.retention_floor
                    {
                        if token_retention_rank(t)
                            < (floor_active, floor_ts, std::cmp::Reverse(floor_id))
                        {
                            return false;
                        }
                    }
                    if let Some(cutoff) = old_state_summary.prune_cutoff_ms {
                        if !referenced_by_self.contains(&t.token.id) {
                            if t.token.deleted {
                                let created = token_created_ms(t);
                                if created < cutoff {
                                    return false;
                                }
                            } else if let Some(not_after) = t.token.not_after {
                                if crate::board_state::rate_limit::system_time_ms(not_after)
                                    < cutoff
                                {
                                    return false;
                                }
                            }
                        }
                    }
                    true
                }
            })
            .cloned()
            .collect::<Vec<_>>();
        if tokens.is_empty() {
            None
        } else {
            Some(InviteTokensDelta { tokens })
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            let required_algs = parent_state.required_sig_algs()?;
            for token in &delta.tokens {
                verify_single_token(token, parent_state, parameters, &required_algs)?;
            }

            let mut combined = self.clone();
            for token in &delta.tokens {
                let incoming_rank = token_rank(parent_state, parameters, token);
                match combined
                    .tokens
                    .iter()
                    .find(|t| t.token.id == token.token.id)
                {
                    Some(existing)
                        if token_rank(parent_state, parameters, existing) >= incoming_rank => {}
                    _ => {
                        combined.tokens.retain(|t| t.token.id != token.token.id);
                        combined.tokens.push(token.clone());
                    }
                }
            }

            combined.enforce_cap_and_sort();
            *self = combined;
        }
        Ok(())
    }
}

impl InviteTokensV1 {
    fn enforce_cap_and_sort(&mut self) {
        if self.tokens.len() > MAX_INVITE_TOKENS {
            self.tokens
                .compact_sort_by_key(|t| std::cmp::Reverse(token_retention_rank(t)));
            self.tokens.truncate(MAX_INVITE_TOKENS);
        }
        self.tokens.compact_sort_by_key(|t| t.token.id);
    }

    /// Prune tokens that no longer pass verification (for example after an
    /// admin or access manager is revoked without a valid historical proof),
    /// deduplicate deterministically, and enforce the cap.
    pub fn cleanup(&mut self, parent_state: &ChatBoardStateV1, parameters: &ChatBoardParametersV1) {
        let Ok(required_algs) = parent_state.required_sig_algs() else {
            return;
        };
        let mut best: BTreeMap<TokenId, AuthorizedInviteToken> = BTreeMap::new();
        for token in self.tokens.drain(..) {
            if verify_single_token(&token, parent_state, parameters, &required_algs).is_err() {
                continue;
            }
            let id = token.token.id;
            let replace = match best.get(&id) {
                None => true,
                Some(existing) => {
                    token_rank(parent_state, parameters, &token)
                        > token_rank(parent_state, parameters, existing)
                }
            };
            if replace {
                best.insert(id, token);
            }
        }
        self.tokens = best.into_values().collect();
        self.enforce_cap_and_sort();
    }
    /// Active token, i.e. not deleted. Expiry is the client's business.
    pub fn token(&self, id: &TokenId) -> Option<&InviteToken> {
        self.tokens
            .iter()
            .find(|t| t.token.id == *id && !t.token.deleted)
            .map(|t| &t.token)
    }

    pub fn token_including_deleted(&self, id: &TokenId) -> Option<&InviteToken> {
        self.tokens
            .iter()
            .find(|t| t.token.id == *id)
            .map(|t| &t.token)
    }

    pub fn next_generation(&self, id: &TokenId) -> u64 {
        self.tokens
            .iter()
            .find(|t| t.token.id == *id)
            .map(|t| t.token.generation.checked_add(1).unwrap_or(u64::MAX - 1))
            .unwrap_or(1)
    }

    pub fn active_tokens(&self) -> Vec<&InviteToken> {
        self.tokens
            .iter()
            .filter(|t| !t.token.deleted)
            .map(|t| &t.token)
            .collect()
    }
}

/// One member joined through a link; used to count uses.
pub fn members_joined_via(
    members: &[crate::board_state::member::AuthorizedMember],
    token_id: &TokenId,
) -> Vec<MemberId> {
    members
        .iter()
        .filter(|m| {
            m.member
                .join_proof
                .as_ref()
                .map(|p| p.token_id == *token_id)
                .unwrap_or(false)
        })
        .map(|m| m.member.id())
        .collect()
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct InviteTokensSummary {
    pub states: BTreeMap<TokenId, TokenState>,
    /// Deterministic prune cutoff (`watermark - EXPIRED_RECORD_RETENTION_MS`) of
    /// the peer; unreferenced expired/deleted tokens below this cutoff would be
    /// pruned on arrival.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prune_cutoff_ms: Option<i64>,
    /// Worst-priority retained token `(!deleted, created_at_ms, id)` when the
    /// peer is at `MAX_INVITE_TOKENS`, preventing endless resends of evicted
    /// tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_floor: Option<(bool, i64, TokenId)>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct TokenState {
    pub generation: u64,
    pub deleted: bool,
    #[serde(default)]
    pub sig_tie: u64,
    #[serde(default)]
    pub signer_active: bool,
    #[serde(default)]
    pub owner_epoch: u32,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct InviteTokensDelta {
    pub tokens: Vec<AuthorizedInviteToken>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use crate::board_state::member::{AuthorizedMember, Member};
    use crate::board_state::roles::{
        manager_authority_proof, AuthorizedRole, AuthorizedRoleAssignment, Role,
    };
    use crate::board_state::OwnerKeysV1;
    use freenet_scaffold::ComposableState;

    fn owner() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[1u8; 32])
    }

    fn token_key() -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[9u8; 32])
    }

    fn params(owner: &ForaSigningKey) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        }
    }

    fn base_state(
        owner: &ForaSigningKey,
        role_id: RoleId,
        max_uses: Option<u32>,
    ) -> ChatBoardStateV1 {
        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), owner),
            ..Default::default()
        };
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "membro".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            owner,
        ));
        state.invites.tokens.push(AuthorizedInviteToken::new(
            InviteToken {
                id: [3u8; 16],
                verifying_key: token_key().token_verifying_key(),
                role_id,
                max_uses,
                not_after: None,
                generation: 1,
                deleted: false,
                label: String::new(),
                created_at: None,
                includes_category_keys: false,
            },
            owner,
        ));
        state
    }

    fn joining_member(seed: u8, owner_id: MemberId) -> AuthorizedMember {
        let member_sk = ForaSigningKey::from_bytes(&[seed; 32]);
        let proof = JoinProof::new(
            [3u8; 16],
            &token_key(),
            &join_message(&owner().key_set_id(), &member_sk.member_id()),
        );
        let member = Member {
            owner_member_id: owner_id,
            invited_by: member_sk.member_id(),
            member_vk: member_sk.verifying_key(),
            join_proof: Some(proof),
            open_join: None,
        };
        AuthorizedMember::new(member, &member_sk)
    }

    #[test]
    fn manager_link_verifies_after_the_manager_loses_access() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let params = ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        let owner_id = params.owner_id();
        let manager_id = manager.member_id();

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: manager.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        ));
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: [5u8; 16],
                name: "staff".to_string(),
                generation: 1,
                can_manage_access: true,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            crate::board_state::roles::RoleAssignment {
                role_id: [5u8; 16],
                member_id: manager_id,
                generation: 1,
                revoked: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));

        let t_link = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let t_revoke = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200);
        let link_key = ForaSigningKey::from_bytes(&[4u8; 32]);
        let proof = manager_authority_proof(&state, &manager_id).expect("manager proof");
        state.invites.tokens.push(
            AuthorizedInviteToken::signed_by(
                InviteToken {
                    id: [4u8; 16],
                    verifying_key: link_key.token_verifying_key(),
                    role_id: [5u8; 16],
                    max_uses: None,
                    not_after: None,
                    generation: 1,
                    deleted: false,
                    label: "staff".to_string(),
                    created_at: Some(t_link),
                    includes_category_keys: false,
                },
                manager_id,
                &manager,
            )
            .with_authority(proof),
        );
        state.invites.verify(&state.clone(), &params).unwrap();

        // Revoke the manager's role after t_link and prune the member.
        state
            .roles
            .assignments
            .retain(|a| a.assignment.member_id != manager_id);
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            crate::board_state::roles::RoleAssignment {
                role_id: [5u8; 16],
                member_id: manager_id,
                generation: 2,
                revoked: true,
                signed_at: t_revoke,
            },
            &owner,
        ));
        state
            .members
            .members
            .retain(|m| m.member.id() != manager_id);

        state
            .invites
            .verify(&state.clone(), &params)
            .expect("historical manager proof keeps the link verifiable");
    }

    #[test]
    fn a_manager_can_create_links_and_outsiders_cannot() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let outsider = ForaSigningKey::from_bytes(&[8u8; 32]);
        let params = ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        let owner_id = params.owner_id();

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        for sk in [&manager, &outsider] {
            state.members.members.push(AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id,
                    invited_by: owner_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &owner,
            ));
        }
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: [5u8; 16],
                name: "staff".to_string(),
                generation: 1,
                can_manage_access: true,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            crate::board_state::roles::RoleAssignment {
                role_id: [5u8; 16],
                member_id: manager.member_id(),
                generation: 1,
                revoked: false,
                signed_at: std::time::SystemTime::UNIX_EPOCH,
            },
            &owner,
        ));

        let token = |signer: &ForaSigningKey, signer_id: MemberId| {
            let token_key = token_key();
            AuthorizedInviteToken::signed_by(
                InviteToken {
                    id: [4u8; 16],
                    verifying_key: token_key.token_verifying_key(),
                    role_id: [5u8; 16],
                    max_uses: Some(1),
                    not_after: None,
                    generation: 1,
                    deleted: false,
                    label: String::new(),
                    created_at: None,
                    includes_category_keys: false,
                },
                signer_id,
                signer,
            )
        };

        // A manager may create a link.
        let mut ok_state = state.clone();
        let delta = InviteTokensDelta {
            tokens: vec![token(&manager, manager.member_id())],
        };
        ok_state
            .invites
            .apply_delta(&state.clone(), &params, &Some(delta))
            .expect("manager can create links");

        // A plain member cannot.
        let mut bad_state = state.clone();
        let delta = InviteTokensDelta {
            tokens: vec![token(&outsider, outsider.member_id())],
        };
        assert!(bad_state
            .invites
            .apply_delta(&state, &params, &Some(delta))
            .is_err());
    }

    #[test]
    fn a_token_join_verifies() {
        let owner = owner();
        let role_id = [5u8; 16];
        let params = params(&owner);
        let mut state = base_state(&owner, role_id, Some(2));
        state
            .members
            .members
            .push(joining_member(7, params.owner_id()));

        state.verify(&state.clone(), &params).unwrap();
    }

    /// A token-joined member has no messages yet, so cleanup must keep the
    /// record by itself. Otherwise the join delta is accepted and immediately
    /// pruned, and the member can never be assigned a role.
    #[test]
    fn a_token_joined_member_survives_cleanup_before_their_first_message() {
        let owner = owner();
        let role_id = [5u8; 16];
        let params = params(&owner);
        let state = base_state(&owner, role_id, Some(2));
        let joined = joining_member(7, params.owner_id());

        let delta = crate::board_state::ChatBoardStateV1Delta {
            members: Some(crate::board_state::member::MembersDelta::new(vec![
                joined.clone(),
            ])),
            ..Default::default()
        };
        let mut updated = state.clone();
        updated
            .apply_delta(&state, &params, &Some(delta))
            .expect("join delta applies");

        assert_eq!(updated.members.members.len(), 1, "member survives cleanup");
        assert_eq!(updated.members.members[0].member.id(), joined.member.id());
        updated.verify(&updated, &params).unwrap();
    }

    #[test]
    fn a_forged_proof_is_rejected() {
        let owner = owner();
        let role_id = [5u8; 16];
        let params = params(&owner);
        let mut state = base_state(&owner, role_id, Some(2));

        let member_sk = ForaSigningKey::from_bytes(&[7u8; 32]);
        let wrong_key = ForaSigningKey::from_bytes(&[8u8; 32]);
        let proof = JoinProof::new(
            [3u8; 16],
            &wrong_key,
            &join_message(&owner.key_set_id(), &member_sk.member_id()),
        );
        let member = Member {
            owner_member_id: params.owner_id(),
            invited_by: member_sk.member_id(),
            member_vk: member_sk.verifying_key(),
            join_proof: Some(proof),
            open_join: None,
        };
        state
            .members
            .members
            .push(AuthorizedMember::new(member, &member_sk));

        assert!(state.verify(&state.clone(), &params).is_err());
    }

    #[test]
    fn a_revoked_or_missing_role_token_blocks_the_join() {
        let owner = owner();
        let role_id = [5u8; 16];
        let params = params(&owner);

        // Deleted token (mutated without re-signing).
        let mut state = base_state(&owner, role_id, Some(2));
        state.invites.tokens[0].token.deleted = true;
        state
            .members
            .members
            .push(joining_member(7, params.owner_id()));
        assert!(state.verify(&state.clone(), &params).is_err());

        // Token whose role no longer exists.
        let mut state = base_state(&owner, role_id, Some(2));
        state.roles.roles.clear();
        state
            .members
            .members
            .push(joining_member(7, params.owner_id()));
        assert!(state.verify(&state.clone(), &params).is_err());
    }

    #[test]
    fn the_use_cap_is_enforced_deterministically() {
        let owner = owner();
        let role_id = [5u8; 16];
        let params = params(&owner);
        let mut state = base_state(&owner, role_id, Some(1));
        state
            .members
            .members
            .push(joining_member(7, params.owner_id()));
        state
            .members
            .members
            .push(joining_member(8, params.owner_id()));

        state.enforce_invite_caps();
        assert_eq!(state.members.members.len(), 1, "cap of one use applies");
        state.verify(&state.clone(), &params).unwrap();
    }

    /// Tokens written before labels existed must keep their signed bytes.
    #[test]
    fn a_token_without_metadata_roundtrips_unchanged() {
        let owner = owner();
        let token = InviteToken {
            id: [9u8; 16],
            verifying_key: token_key().token_verifying_key(),
            role_id: [5u8; 16],
            max_uses: Some(2),
            not_after: None,
            generation: 1,
            deleted: false,
            label: String::new(),
            created_at: None,
            includes_category_keys: false,
        };

        let mut original = Vec::new();
        ciborium::into_writer(&token, &mut original).unwrap();
        let text = String::from_utf8_lossy(&original);
        assert!(!text.contains("label"));
        assert!(!text.contains("created_at"));
        assert!(!text.contains("includes_category_keys"));

        let decoded: InviteToken = ciborium::from_reader(&original[..]).unwrap();
        let mut again = Vec::new();
        ciborium::into_writer(&decoded, &mut again).unwrap();
        assert_eq!(original, again);

        let signature = sign_struct(&token, &owner);
        assert!(verify_struct(&decoded, &signature, &owner.verifying_key()).is_ok());
    }

    #[test]
    fn a_link_label_has_a_size_cap() {
        let owner = owner();
        let role_id = [5u8; 16];
        let params = params(&owner);
        let mut state = base_state(&owner, role_id, None);
        let long = "x".repeat(MAX_INVITE_LABEL + 1);
        state.invites.tokens[0].token.label = long;
        // Re-sign so only the label length can fail.
        state.invites.tokens[0] =
            AuthorizedInviteToken::new(state.invites.tokens[0].token.clone(), &owner);
        let error = state.verify(&state.clone(), &params).unwrap_err();
        assert!(error.contains("too long"), "{error}");
    }

    #[test]
    fn revoked_manager_cannot_bypass_revocation_with_missing_created_at() {
        let owner = ForaSigningKey::from_bytes(&[1u8; 32]);
        let manager = ForaSigningKey::from_bytes(&[7u8; 32]);
        let params = ChatBoardParametersV1 {
            owner: owner.key_set_id(),
        };
        let owner_id = params.owner_id();
        let manager_id = manager.member_id();
        let t_assign = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let t_revoke = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(200);

        let mut state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner.verifying_key()),
            configuration: AuthorizedConfigurationV1::new(Configuration::default(), &owner),
            ..Default::default()
        };
        state.members.members.push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: manager.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner,
        ));
        state.roles.roles.push(AuthorizedRole::new(
            Role {
                id: [5u8; 16],
                name: "staff".to_string(),
                generation: 1,
                can_manage_access: true,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: t_assign,
            },
            &owner,
        ));
        state.roles.assignments.push(AuthorizedRoleAssignment::new(
            crate::board_state::roles::RoleAssignment {
                role_id: [5u8; 16],
                member_id: manager_id,
                generation: 1,
                revoked: false,
                signed_at: t_assign,
            },
            &owner,
        ));
        let proof = manager_authority_proof(&state, &manager_id).expect("manager proof");

        // Revoke the manager's assignment.
        state.roles.assignments[0] = AuthorizedRoleAssignment::new(
            crate::board_state::roles::RoleAssignment {
                role_id: [5u8; 16],
                member_id: manager_id,
                generation: 2,
                revoked: true,
                signed_at: t_revoke,
            },
            &owner,
        );

        // Attempt to forge an invite token with `created_at: None` (UNIX_EPOCH).
        let link_key = ForaSigningKey::from_bytes(&[4u8; 32]);
        let forged_epoch_link = AuthorizedInviteToken::signed_by(
            InviteToken {
                id: [4u8; 16],
                verifying_key: link_key.token_verifying_key(),
                role_id: [5u8; 16],
                max_uses: None,
                not_after: None,
                generation: 1,
                deleted: false,
                label: "bypass".to_string(),
                created_at: None,
                includes_category_keys: false,
            },
            manager_id,
            &manager,
        )
        .with_authority(proof.clone());

        let mut attempt = state.clone();
        assert!(attempt
            .invites
            .apply_delta(
                &state,
                &params,
                &Some(InviteTokensDelta {
                    tokens: vec![forged_epoch_link],
                }),
            )
            .is_err());

        // Attempt to backdate before assignment's `signed_at` -> also rejected.
        let backdated_link = AuthorizedInviteToken::signed_by(
            InviteToken {
                id: [6u8; 16],
                verifying_key: link_key.token_verifying_key(),
                role_id: [5u8; 16],
                max_uses: None,
                not_after: None,
                generation: 1,
                deleted: false,
                label: "backdated".to_string(),
                created_at: Some(
                    std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(50),
                ),
                includes_category_keys: false,
            },
            manager_id,
            &manager,
        )
        .with_authority(proof);
        assert!(attempt
            .invites
            .apply_delta(
                &state,
                &params,
                &Some(InviteTokensDelta {
                    tokens: vec![backdated_link],
                }),
            )
            .is_err());
    }

    #[test]
    fn revoking_invite_token_keeps_existing_members_valid_but_blocks_new_joins() {
        let owner = owner();
        let role_id = [5u8; 16];
        let params = params(&owner);
        let mut state = base_state(&owner, role_id, None);

        // Alice joins while token is active.
        let alice = joining_member(7, params.owner_id());
        let parent = state.clone();
        state
            .apply_delta(
                &parent,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    members: Some(crate::board_state::member::MembersDelta::new(vec![
                        alice.clone(),
                    ])),
                    ..Default::default()
                }),
            )
            .expect("initial token join succeeds");
        state.verify(&state, &params).unwrap();

        // Owner revokes the invite token (deleted = true, generation = 2).
        let mut revoked_token = state.invites.tokens[0].token.clone();
        revoked_token.deleted = true;
        revoked_token.generation = 2;
        let parent = state.clone();
        state
            .apply_delta(
                &parent,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    invites: Some(InviteTokensDelta {
                        tokens: vec![AuthorizedInviteToken::new(revoked_token, &owner)],
                    }),
                    ..Default::default()
                }),
            )
            .expect("revoking invite token succeeds");

        // Existing member Alice must remain valid under full verify().
        state
            .verify(&state, &params)
            .expect("existing token-joined member still verifies after token revocation");

        // Bob trying to join AFTER revocation must be rejected by apply_delta().
        let bob = joining_member(8, params.owner_id());
        let parent = state.clone();
        let mut attempt = state.clone();
        assert!(attempt
            .apply_delta(
                &parent,
                &params,
                &Some(crate::board_state::ChatBoardStateV1Delta {
                    members: Some(crate::board_state::member::MembersDelta::new(vec![bob])),
                    ..Default::default()
                }),
            )
            .is_err());
    }
}
