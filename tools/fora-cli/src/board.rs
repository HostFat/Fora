//! Board state loading, member/authority proof resolution, and delta helpers.

use crate::client::{to_cbor_vec, FreenetClient};
use crate::store::{CliStore, StoredBoardEntry};
use fora_core::board_state::activity::{
    ActivityDeltaV1, ActivityEntryV1, ActivityParametersV1, ActivityStateV1,
};
use fora_core::board_state::identity_proof::{
    build_open_join_merkle_proof, OpenJoinMerkleProofV1,
};
use fora_core::board_state::invites::AuthorizedInviteToken;
use fora_core::board_state::member::{AuthorizedMember, MemberId};
use fora_core::board_state::member_info::MemberInfo;
use fora_core::board_state::member_shards::{
    member_shard_bucket, MemberProofV1, MemberShardDeltaV1, MemberShardEntryV1,
    MemberShardParametersV1, MemberShardStateV1,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::{PrivacyMode, SealedBytes};
use fora_core::board_state::profiles::{
    profile_shard_bucket, ProfileDeltaV1, ProfileEntryV1, ProfileShardParametersV1, ProfileStateV1,
};
use fora_core::board_state::rate_limit::system_time_ms;
use fora_core::board_state::roles::{
    admin_authority_proof, is_board_admin, manager_authority_proof, AuthorityProof,
};
use fora_core::board_state::sections::SectionId;
use fora_core::board_state::topics::{AuthorizedTopicActivityV1, TopicActivityV1};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1, ChatBoardStateV1Delta};
use fora_core::crypto::{ForaSigningKey, KeySetId, VerifyingKeySet};
use fora_topic_core::{
    AuthorizedParticipantV1, ParticipantCertificateV1, ParticipantRecordV1, TopicAuthorityV1,
};
use freenet_scaffold::ComposableState;
use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

pub fn now_system_time() -> SystemTime {
    SystemTime::now()
}

pub fn now_ms() -> i64 {
    system_time_ms(now_system_time())
}

pub struct BoardContext {
    pub owner: KeySetId,
    pub state: ChatBoardStateV1,
    pub self_sk: ForaSigningKey,
    pub self_member_id: MemberId,
    pub self_member: Option<AuthorizedMember>,
    pub invite_chain: Vec<AuthorizedMember>,
    pub invite_token: Option<AuthorizedInviteToken>,
    pub grandfathered_proof: Option<OpenJoinMerkleProofV1>,
}

impl BoardContext {
    pub fn params(&self) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 { owner: self.owner }
    }

    pub fn founding_owner_keys(&self) -> Result<VerifyingKeySet, String> {
        self.state.founding_owner_keys(&self.params())
    }

    pub fn is_public(&self) -> bool {
        self.state.configuration.configuration.privacy_mode == PrivacyMode::Public
    }

    pub fn require_public(&self) -> Result<(), String> {
        if !self.is_public() {
            return Err(
                "Private (encrypted) boards are not yet supported by fora-cli for plaintext topic/section operations; use a public board."
                    .to_string(),
            );
        }
        Ok(())
    }

    pub fn current_owner_id(&self) -> MemberId {
        self.state.ownership.current_owner(&self.params())
    }

    pub fn is_owner(&self) -> bool {
        self.self_member_id == self.current_owner_id()
    }

    pub fn is_admin(&self) -> bool {
        is_board_admin(&self.state, &self.self_member_id)
    }

    pub fn is_revoked_admin(&self) -> bool {
        !self.is_admin()
            && self
                .state
                .admin
                .revoked
                .iter()
                .any(|r| r.id() == self.self_member_id)
    }

    pub fn is_banned(&self) -> bool {
        self.state.bans.0.iter().any(|b| {
            b.ban.banned_user == self.self_member_id
                && !self.state.ban_revocations.revoked(&b.id())
        })
    }

    pub fn role_label(&self) -> &'static str {
        if self.is_banned() {
            "banned"
        } else if self.is_owner() {
            "owner"
        } else if self.is_admin() {
            "admin"
        } else if self.is_revoked_admin() {
            "revoked_admin"
        } else if self.self_member.is_some() {
            "member"
        } else {
            "not_a_member"
        }
    }

    /// Return the `AuthorityProof` required for an admin to sign sections,
    /// roles, or moderation flags (`None` if acting as current owner).
    pub fn admin_authority(&self) -> Result<Option<AuthorityProof>, String> {
        if self.is_banned() {
            return Err("Agent account is currently banned on this board".to_string());
        }
        if self.is_owner() {
            return Ok(None);
        }
        if !self.is_admin() {
            if self.is_revoked_admin() {
                return Err(
                    "Agent admin privileges were revoked by the board owner (kill-switch active)"
                        .to_string(),
                );
            }
            return Err(
                "Agent is not an active admin on this board; ask the owner to click Make Admin"
                    .to_string(),
            );
        }
        admin_authority_proof(&self.state, &self.self_member_id)
            .map(Some)
            .ok_or_else(|| "Could not construct admin AuthorityProof".to_string())
    }

    pub fn manager_authority(&self) -> Result<Option<AuthorityProof>, String> {
        if self.is_banned() {
            return Err("Agent account is currently banned on this board".to_string());
        }
        if self.is_owner() {
            return Ok(None);
        }
        if let Some(proof) = manager_authority_proof(&self.state, &self.self_member_id) {
            return Ok(Some(proof));
        }
        self.admin_authority()
    }

    /// Build a self-verifying `MemberShardEntryV1` for this agent.
    pub fn self_member_shard_entry(&self) -> Result<MemberShardEntryV1, String> {
        let member = self
            .self_member
            .clone()
            .ok_or_else(|| "Agent AuthorizedMember record not found on board or shard".to_string())?;
        let is_open_join = member.member.open_join.is_some();
        Ok(MemberShardEntryV1 {
            member,
            invite_chain: self.invite_chain.clone(),
            invite_token: self.invite_token.clone(),
            ownership_transfers: self.state.ownership.transfers.clone(),
            board_config: if is_open_join {
                Some(self.state.configuration.clone())
            } else {
                None
            },
            grandfathered_proof: self.grandfathered_proof.clone(),
        })
    }

    /// Build `MemberProofV1` for profile shard & activity feed writes.
    pub fn self_member_proof(&self) -> Result<Option<Box<MemberProofV1>>, String> {
        if self.self_member_id == MemberId::from(&self.owner) {
            return Ok(None);
        }
        let membership = if self.is_owner() {
            None
        } else {
            Some(Box::new(self.self_member_shard_entry()?))
        };
        Ok(Some(Box::new(MemberProofV1 {
            ownership_transfers: self.state.ownership.transfers.clone(),
            membership,
        })))
    }

    /// Build `AuthorizedParticipantV1` for creating or replying to topics.
    pub fn self_participant(&self) -> Result<Option<AuthorizedParticipantV1>, String> {
        if self.self_member_id == MemberId::from(&self.owner) || self.is_owner() {
            return Ok(None);
        }
        let member = self
            .self_member
            .clone()
            .ok_or_else(|| "Agent membership record missing; run `fora-cli join` first".to_string())?;
        let is_open_join = member.member.open_join.is_some();
        let cert = ParticipantCertificateV1 {
            member,
            chain: self.invite_chain.clone(),
            token: self.invite_token.clone(),
            join_proof: None,
            board_config: if is_open_join {
                Some(self.state.configuration.clone())
            } else {
                None
            },
            grandfathered_proof: self.grandfathered_proof.clone(),
        };
        let record = ParticipantRecordV1 {
            member_id: self.self_member_id,
            member_vk: self.self_sk.verifying_key(),
            certificate: cert,
            joined_at: now_ms(),
        };
        Ok(Some(AuthorizedParticipantV1::new(record, &self.self_sk)))
    }

    /// Build a compact `TopicAuthorityV1` snapshot from the live board state.
    pub fn topic_authority(&self) -> TopicAuthorityV1 {
        let mut roles = Vec::new();
        let mut assignments = Vec::new();
        let mut role_ids = HashSet::new();
        for role in self.state.roles.active_roles_of(&self.self_member_id) {
            role_ids.insert(role.id);
        }
        for a in &self.state.roles.assignments {
            if a.assignment.member_id == self.self_member_id {
                assignments.push(a.clone());
            }
        }
        for r in &self.state.roles.roles {
            if role_ids.contains(&r.role.id) {
                roles.push(r.clone());
            }
        }
        let mut admins = Vec::new();
        if let Some(a) = self
            .state
            .admin
            .admins
            .iter()
            .find(|a| a.admin.id() == self.self_member_id)
        {
            admins.push(a.clone());
        }
        TopicAuthorityV1 {
            ownership: self.state.ownership.clone(),
            admins: fora_core::board_state::admin::AdminsV1 {
                admins,
                revoked: self.state.admin.revoked.clone(),
            },
            roles: fora_core::board_state::roles::RolesV1 { roles, assignments },
            bans: self.state.bans.clone(),
            ban_revocations: self.state.ban_revocations.clone(),
            source_configuration: Some(self.state.configuration.clone()),
            ..Default::default()
        }
    }
}

/// Fetch live board state and resolve the CLI agent's membership & proofs.
pub async fn load_board_context(
    client: &mut FreenetClient,
    store: &mut CliStore,
    owner: KeySetId,
) -> Result<BoardContext, String> {
    let (board_key, _) = client.board_key(owner)?;
    let state: ChatBoardStateV1 = client
        .get_cbor(board_key)
        .await?
        .ok_or_else(|| {
            format!(
                "Board {} not found on the local Freenet node (contract {})",
                crate::store::key_set_id_to_b58(&owner),
                board_key.id()
            )
        })?;

    let stored = store.board_entry(&owner).cloned();
    let self_sk = stored
        .as_ref()
        .map(|s| s.self_sk.clone())
        .unwrap_or_else(|| store.identity_sk.clone());
    let self_member_id = self_sk.member_id();

    let mut self_member = stored.as_ref().and_then(|s| s.self_member.clone());
    let mut invite_chain = stored
        .as_ref()
        .map(|s| s.invite_chain.clone())
        .unwrap_or_default();
    let mut invite_token = stored.as_ref().and_then(|s| s.invite_token.clone());
    let mut grandfathered_proof: Option<OpenJoinMerkleProofV1> = None;

    // Fetch agent's member shard to pick up promotions (open-join -> full),
    // compact QR invite records, or grandfathered Merkle proofs.
    let bucket = member_shard_bucket(&self_member_id);
    let (shard_key, _) = client.member_shard_key(owner, bucket, 0)?;
    if let Some(shard) = client.get_cbor::<MemberShardStateV1>(shard_key).await? {
        if let Some(entry) = shard
            .entries
            .iter()
            .find(|e| e.member.member.id() == self_member_id)
        {
            // Prefer shard entry if we didn't have one OR if promoted to full member.
            let should_take = self_member.is_none()
                || (self_member
                    .as_ref()
                    .is_some_and(|m| m.member.open_join.is_some())
                    && entry.member.member.open_join.is_none());
            if should_take {
                self_member = Some(entry.member.clone());
                invite_chain = entry.invite_chain.clone();
                if entry.invite_token.is_some() {
                    invite_token = entry.invite_token.clone();
                }
            }
            if entry.grandfathered_proof.is_some() {
                grandfathered_proof = entry.grandfathered_proof.clone();
            }
        }
        if grandfathered_proof.is_none()
            && !shard.grandfathered_ids.is_empty()
            && state
                .configuration
                .configuration
                .open_join_grandfathered_roots
                .contains_key(&bucket)
        {
            grandfathered_proof =
                build_open_join_merkle_proof(&shard.grandfathered_ids, &self_member_id);
        }
    }

    // Fallback to inline `state.members` (e.g. legacy or direct owner-signed invites).
    if self_member.is_none() {
        if let Some(m) = state
            .members
            .members
            .iter()
            .find(|m| m.member.id() == self_member_id)
        {
            self_member = Some(m.clone());
            invite_chain = collect_inline_chain(&state, owner, m);
        }
    }

    // Resolve invite_token from board state if join_proof references one.
    if invite_token.is_none() {
        if let Some(proof) = self_member
            .as_ref()
            .and_then(|m| m.member.join_proof.as_ref())
        {
            invite_token = state
                .invites
                .tokens
                .iter()
                .find(|t| t.token.id == proof.token_id)
                .cloned();
        }
    }

    // Cache upgraded membership info back to local store if we already track this board.
    if let Some(entry) = store.board_entry_mut(&owner) {
        if self_member.is_some() {
            entry.self_member = self_member.clone();
            entry.invite_chain = invite_chain.clone();
            if invite_token.is_some() {
                entry.invite_token = invite_token.clone();
            }
        }
    }

    Ok(BoardContext {
        owner,
        state,
        self_sk,
        self_member_id,
        self_member,
        invite_chain,
        invite_token,
        grandfathered_proof,
    })
}

pub fn collect_inline_chain(
    state: &ChatBoardStateV1,
    owner: KeySetId,
    member: &AuthorizedMember,
) -> Vec<AuthorizedMember> {
    let owner_id = MemberId::from(&owner);
    let by_id: HashMap<MemberId, &AuthorizedMember> = state
        .members
        .members
        .iter()
        .map(|m| (m.member.id(), m))
        .collect();
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cursor = member.member.invited_by;
    while cursor != owner_id && cursor != member.member.id() && visited.insert(cursor) {
        let Some(parent) = by_id.get(&cursor) else {
            break;
        };
        chain.push((*parent).clone());
        if parent.member.join_proof.is_some() {
            break;
        }
        cursor = parent.member.invited_by;
    }
    chain
}

/// Locally verify a `ChatBoardStateV1Delta` against the fetched state before
/// sending an UPDATE to the Freenet node.
pub async fn apply_and_publish_board_delta(
    client: &mut FreenetClient,
    ctx: &mut BoardContext,
    delta: ChatBoardStateV1Delta,
) -> Result<(), String> {
    let params = ctx.params();
    let mut preview = ctx.state.clone();
    preview
        .apply_delta(&ctx.state, &params, &Some(delta.clone()))
        .map_err(|e| format!("Local board delta apply failed: {e}"))?;
    preview
        .verify(&preview, &params)
        .map_err(|e| format!("Local board state verification failed: {e}"))?;

    let (board_key, _) = client.board_key(ctx.owner)?;
    let delta_bytes = to_cbor_vec(&delta)?;
    client.update_delta_raw(board_key, delta_bytes).await?;
    ctx.state = preview;
    Ok(())
}

/// Publish a `MemberShardEntryV1` to its deterministic member shard (PUT if
/// shard does not exist yet, UPDATE delta otherwise).
pub async fn publish_member_shard_entry(
    client: &mut FreenetClient,
    owner: KeySetId,
    owner_keys: Option<VerifyingKeySet>,
    entry: MemberShardEntryV1,
) -> Result<(), String> {
    let bucket = member_shard_bucket(&entry.member.member.id());
    let shard_params = MemberShardParametersV1::new(owner, bucket);
    let (key, container) = client.member_shard_key(owner, bucket, 0)?;
    let existing = client.get_cbor::<MemberShardStateV1>(key).await?;

    let delta = MemberShardDeltaV1 {
        owner_keys: if existing.as_ref().and_then(|s| s.owner_keys.as_ref()).is_none() {
            owner_keys.clone()
        } else {
            None
        },
        entries: vec![entry],
        ownership_transfers: Vec::new(),
        board_config: None,
        grandfathered_ids: Vec::new(),
    };

    let mut next_state = existing.clone().unwrap_or_default();
    next_state
        .apply_delta(&shard_params, &delta)
        .map_err(|e| format!("Member shard delta verify failed: {e}"))?;
    next_state
        .verify(&shard_params)
        .map_err(|e| format!("Member shard state verify failed: {e}"))?;

    client
        .put_or_update_delta(
            key,
            container,
            existing.is_some(),
            to_cbor_vec(&next_state)?,
            to_cbor_vec(&delta)?,
        )
        .await?;
    Ok(())
}

/// Publish the agent's nickname to its deterministic profile shard so the UI
/// shows a friendly display name instead of a truncated member ID.
pub async fn publish_profile_nickname(
    client: &mut FreenetClient,
    ctx: &BoardContext,
    nickname: &str,
) -> Result<(), String> {
    let trimmed = nickname.trim();
    if trimmed.is_empty() {
        return Err("Nickname cannot be empty".to_string());
    }
    let bucket = profile_shard_bucket(&ctx.self_member_id);
    let shard_params = ProfileShardParametersV1::new(ctx.owner, bucket);
    let (key, container) = client.profile_shard_key(ctx.owner, bucket, 0)?;
    let existing = client.get_cbor::<ProfileStateV1>(key).await?;

    let next_version = existing
        .as_ref()
        .and_then(|s| {
            s.entries
                .iter()
                .find(|e| e.info.member_id == ctx.self_member_id)
                .map(|e| e.info.version + 1)
        })
        .unwrap_or(1);

    let info = MemberInfo {
        member_id: ctx.self_member_id,
        version: next_version,
        preferred_nickname: SealedBytes::public(trimmed.as_bytes().to_vec()),
    };
    let mut entry = ProfileEntryV1::new(info, &ctx.self_sk);
    if let Some(proof) = ctx.self_member_proof()? {
        entry = entry.with_proof(*proof);
    }

    let owner_keys = ctx.founding_owner_keys().ok();
    let delta = ProfileDeltaV1 {
        owner_keys: if existing.as_ref().and_then(|s| s.owner_keys.as_ref()).is_none() {
            owner_keys
        } else {
            None
        },
        entries: vec![entry],
        mail_addresses: Vec::new(),
    };

    let mut next_state = existing.clone().unwrap_or_default();
    next_state
        .apply_delta(&shard_params, &delta)
        .map_err(|e| format!("Profile shard delta verify failed: {e}"))?;
    next_state
        .verify(&shard_params)
        .map_err(|e| format!("Profile shard state verify failed: {e}"))?;

    client
        .put_or_update_delta(
            key,
            container,
            existing.is_some(),
            to_cbor_vec(&next_state)?,
            to_cbor_vec(&delta)?,
        )
        .await?;
    Ok(())
}

/// Update the section (or board) activity contract when a topic or reply is posted.
pub async fn publish_topic_activity(
    client: &mut FreenetClient,
    ctx: &BoardContext,
    section: Option<SectionId>,
    topic_id: MessageId,
    part: u32,
    reply_count: u32,
    last_post_id: Option<MessageId>,
) -> Result<(), String> {
    let params = ActivityParametersV1 {
        owner: ctx.owner,
        section,
    };
    let (key, container) = client.activity_key(ctx.owner, section)?;
    let existing = client.get_cbor::<ActivityStateV1>(key).await?;
    let next_gen = existing
        .as_ref()
        .and_then(|s| {
            s.entries
                .iter()
                .find(|e| e.topic_id == topic_id && e.part == part)
                .map(|e| e.activity.activity.generation + 1)
        })
        .unwrap_or(1);

    let activity_payload = TopicActivityV1 {
        topic_id,
        part,
        reply_count,
        last_activity: now_ms(),
        last_post_id,
        pending_approvals: 0,
        generation: next_gen,
    };
    let activity = AuthorizedTopicActivityV1 {
        signature: fora_core::util::sign_struct(&activity_payload, &ctx.self_sk),
        activity: activity_payload,
        signer: Some(ctx.self_member_id),
        signer_key: Some(ctx.self_sk.verifying_key()),
    };
    let entry = ActivityEntryV1 {
        topic_id,
        part,
        activity,
        proof: ctx.self_member_proof()?,
    };
    let owner_keys = ctx.founding_owner_keys().ok();
    let delta = ActivityDeltaV1 {
        owner_keys: if existing.as_ref().and_then(|s| s.owner_keys.as_ref()).is_none() {
            owner_keys
        } else {
            None
        },
        entries: vec![entry],
    };

    let mut next_state = existing.clone().unwrap_or_default();
    next_state
        .apply_delta(&params, &delta)
        .map_err(|e| format!("Activity delta verify failed: {e}"))?;
    next_state
        .verify(&params)
        .map_err(|e| format!("Activity state verify failed: {e}"))?;

    client
        .put_or_update_delta(
            key,
            container,
            existing.is_some(),
            to_cbor_vec(&next_state)?,
            to_cbor_vec(&delta)?,
        )
        .await?;
    Ok(())
}

/// Ensure a board entry exists in the local store and persist it.
#[allow(clippy::too_many_arguments)]
pub fn ensure_stored_board(
    store: &mut CliStore,
    owner: KeySetId,
    self_sk: ForaSigningKey,
    nickname: String,
    self_member: Option<AuthorizedMember>,
    invite_chain: Vec<AuthorizedMember>,
    invite_token: Option<AuthorizedInviteToken>,
    category_keys: Vec<(MessageId, [u8; 32])>,
) {
    store.upsert_board(StoredBoardEntry {
        board_owner: owner,
        self_sk,
        nickname,
        self_member,
        invite_chain,
        invite_token,
        category_keys,
    });
}
