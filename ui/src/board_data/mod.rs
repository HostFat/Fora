#![allow(dead_code)]

mod boards;
mod secrets;
#[cfg(test)]
mod tests;

pub use boards::{BoardIdentityMode, Boards, CurrentBoard, IdentityProfile};

use crate::util::get_current_system_time;
use crate::util::mail::MailVisibility;
use crate::{
    constants::{contract_key_for, WasmAsset},
    util::to_cbor_vec,
};
use fora_core::board_state::admin::{Admin, AuthorizedAdmin};
use fora_core::board_state::category_secrets::{CategorySecretSetDelta, CategorySecretsDelta};
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::content::CategoryContentV1;
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};
use fora_core::board_state::member_info::{AuthorizedMemberInfo, MemberInfo};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::{
    BoardCipherSpec, BoardDisplayMetadata, PrivacyMode, SealedBytes,
};
use fora_core::board_state::roles::{ModerationPower, RolesV1};
use fora_core::board_state::secret::{
    AuthorizedEncryptedSecretForMember, AuthorizedSecretVersionRecord, EncryptedSecretForMemberV1,
    SecretVersionRecordV1,
};
use fora_core::board_state::{ChatBoardParametersV1, OwnerKeysV1};
use fora_core::chat_delegate::BoardKey;
use fora_core::crypto::{ForaSigningKey, KeySetId, VerifyingKeySet};
use fora_core::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use freenet_stdlib::prelude::{ContractKey, Parameters};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, PartialEq)]
pub enum SendMessageError {
    UserNotMember,
    UserBanned,
    UserSuspended,
}

/// Client-side suspension check. The contract has no clock, so only the
/// client can tell whether a suspension is still running.
pub fn is_suspended_now(state: &ChatBoardStateV1, member: MemberId) -> bool {
    state
        .suspensions
        .active_until(member, chrono::Utc::now().timestamp_millis())
        .is_some()
}

/// Whether `member` holds `power` over `scope_chain` right now. A suspended
/// member keeps no power until the suspension ends. The contract still
/// verifies records signed before the suspension against the raw roles.
pub fn has_moderation_power(
    state: &ChatBoardStateV1,
    member: MemberId,
    power: ModerationPower,
    scope_chain: &[MessageId],
) -> bool {
    !is_suspended_now(state, member)
        && state
            .roles
            .has_moderation_power(&member, power, scope_chain)
}

pub fn can_manage_trash(state: &ChatBoardStateV1, member: MemberId) -> bool {
    !is_suspended_now(state, member) && state.roles.can_manage_trash(&member)
}

pub fn can_manage_access(state: &ChatBoardStateV1, member: MemberId) -> bool {
    !is_suspended_now(state, member) && state.roles.can_manage_access(&member)
}

/// A snapshot of the viewer's powers for closures that outlive the board data.
#[derive(Clone)]
pub struct ViewerPowers {
    roles: RolesV1,
    member: MemberId,
    suspended: bool,
}

impl Default for ViewerPowers {
    fn default() -> Self {
        Self {
            roles: RolesV1::default(),
            member: MemberId::from_bytes([0u8; 32]),
            suspended: true,
        }
    }
}

impl ViewerPowers {
    pub fn has_moderation_power(&self, power: ModerationPower, scope_chain: &[MessageId]) -> bool {
        !self.suspended
            && self
                .roles
                .has_moderation_power(&self.member, power, scope_chain)
    }
}

/// An image prepared for upload that is not published yet. It rides with the
/// board in the delegate store, so a reload can resume it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PendingUpload {
    pub id: String,
    pub name: String,
    pub alt: String,
    pub nsfw: bool,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub animated: bool,
    #[serde(default)]
    pub bytes: Vec<u8>,
    /// Board or section key that sealed the payload, kept so a reload resumes
    /// the same upload with the same bytes.
    #[serde(default)]
    pub secret: Option<([u8; 32], u32)>,
    /// Set once the blob is on the node, so a reload does not upload it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<fora_core::board_state::images::ImageRef>,
}

/// Raw copies of one uploaded blob, kept so it can be put back on the
/// network after nodes drop it.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct OwnedChunkCopy {
    pub parameters: Vec<u8>,
    pub state: Vec<u8>,
}

fn default_true() -> bool {
    true
}

/// One image this device uploaded, with what is needed to renew it and to
/// attach it again without uploading.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct OwnedImage {
    pub image: fora_core::board_state::images::ImageRef,
    pub parameters: Vec<u8>,
    pub state: Vec<u8>,
    #[serde(default)]
    pub chunks: Vec<OwnedChunkCopy>,
    pub uploaded_at: i64,
    #[serde(default)]
    pub renewed_at: i64,
    /// Set once the image has been published in a topic post. Defaults to `true`
    /// when deserializing older records so pre-existing published uploads are
    /// never mistaken for unreferenced drafts.
    #[serde(default = "default_true")]
    pub published: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
pub enum NotificationMode {
    All,
    #[default]
    MentionsAndReplies,
    Muted,
}

impl NotificationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::MentionsAndReplies => "mentions",
            Self::Muted => "muted",
        }
    }

    pub fn from_str(value: &str) -> Self {
        match value {
            "mentions" => Self::MentionsAndReplies,
            "muted" => Self::Muted,
            _ => Self::All,
        }
    }
}

fn default_topic_boards() -> bool {
    true
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ClientFeatures {
    /// New boards use section-sharded topic contracts. Defaults to `true`.
    #[serde(default = "default_topic_boards")]
    pub topic_boards: bool,
}

impl Default for ClientFeatures {
    fn default() -> Self {
        Self { topic_boards: true }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
pub enum NicknameRequestStatus {
    #[default]
    Pending,
    Approved,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NicknameRequest {
    pub id: String,
    pub member_id: MemberId,
    pub current_name: String,
    pub requested_name: String,
    pub created_at: i64,
    #[serde(default)]
    pub status: NicknameRequestStatus,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct BoardData {
    pub owner_vk: KeySetId,
    pub board_state: ChatBoardStateV1,
    /// Key used for posts, admin and membership. It is the chosen profile and
    /// may be shared with other boards.
    pub self_sk: ForaSigningKey,
    /// Key that owns this board. Older boards did not store it separately;
    /// `owner_key()` then falls back to `self_sk`.
    #[serde(default)]
    pub owner_sk: Option<ForaSigningKey>,
    /// Local root profile this board's posting key belongs to. On a private
    /// board the key may be derived from the profile and differ from it.
    /// Boards stored before profiles had this link have no id here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// Root profile that owns this board. `profile_id` follows the visible
    /// profile; this one stays on the owner's profile, so owner controls do
    /// not appear while browsing as a member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_profile_id: Option<String>,
    pub contract_key: ContractKey,
    /// All decrypted board secrets by version (if board is private)
    /// Maps secret_version -> decrypted 32-byte secret
    #[serde(skip)]
    pub secrets: HashMap<u32, [u8; 32]>,
    /// Homepage groups this user collapsed. Local UI preference, persisted in
    /// the delegate; never part of the shared board state.
    #[serde(default)]
    pub collapsed_groups: Vec<MessageId>,

    /// Last time the user marked notifications as read (milliseconds).
    #[serde(default)]
    pub last_visit: i64,

    /// Last time each topic was opened (milliseconds) for index boards.
    #[serde(default)]
    pub topic_read: HashMap<MessageId, i64>,

    /// Unsent reply drafts per topic. Local UI state, never shared.
    #[serde(default)]
    pub topic_drafts: HashMap<MessageId, String>,

    /// What this device wants to be notified about on this board.
    #[serde(default)]
    pub notification_mode: NotificationMode,

    /// Whether this board shows the profile's Freenet Mail address. Local
    /// preference; the address itself travels as a signed action.
    #[serde(default)]
    pub mail_visibility: MailVisibility,

    /// Structured nickname change requests awaiting an owner/admin decision.
    #[serde(default)]
    pub nickname_requests: Vec<NicknameRequest>,

    /// Image uploads prepared but not yet published. Kept in memory only: the
    /// records carry the file bytes (up to 24 MiB) and are stored under their
    /// own delegate key. The field still deserializes so a blob written by an
    /// older version can be migrated; new saves omit it.
    #[serde(default, skip_serializing)]
    pub pending_uploads: Vec<PendingUpload>,

    /// Sections the user follows. New topics in these sections show up in the
    /// notifications list. Local preference, persisted in the delegate.
    #[serde(default)]
    pub subscribed_categories: Vec<MessageId>,

    /// Decrypted per-category secrets: category id -> (version, key).
    ///
    /// Persisted in the delegate store because an invite link can deliver a
    /// key that never becomes an owner-signed blob; without this, it would
    /// disappear on reload.
    #[serde(default)]
    pub category_secrets: HashMap<MessageId, (u32, [u8; 32])>,

    /// Keys from earlier versions of a rotated category, so messages sealed
    /// before the rotation stay readable. Local to this member.
    #[serde(default)]
    pub old_category_secrets: HashMap<MessageId, HashMap<u32, [u8; 32]>>,
    /// The current (latest) secret version
    #[serde(skip)]
    pub current_secret_version: Option<u32>,
    /// When the secret was last rotated (for weekly rotation checks)
    #[serde(skip)]
    pub last_secret_rotation: Option<std::time::SystemTime>,
    /// Whether the signing key has been migrated to the delegate
    /// This is runtime state and not persisted - checked on each startup
    #[serde(skip)]
    pub key_migrated_to_delegate: bool,
    /// The user's own AuthorizedMember, stored so they can re-add themselves
    /// after being pruned for inactivity (no recent messages).
    #[serde(default)]
    pub self_authorized_member: Option<AuthorizedMember>,
    /// The invite chain members needed to validate self_authorized_member.
    /// Contains all members in the chain from self up to (but not including) the owner.
    #[serde(default)]
    pub invite_chain: Vec<AuthorizedMember>,
    /// The user's own AuthorizedMemberInfo, stored so their nickname survives
    /// being pruned for inactivity and re-added.
    #[serde(default)]
    pub self_member_info: Option<AuthorizedMemberInfo>,
    /// A public board opened in read-only mode: this client holds a local
    /// identity that is never published, so the contract grows by nothing.
    #[serde(default)]
    pub spectator: bool,
    /// HD derivation index if `owner_sk` was derived from the Master Seed HD.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_hd_index: Option<u32>,
    /// True when the user explicitly created/joined this board as an independent
    /// standalone key (excluded from the Personal Encrypted Vault).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub standalone: bool,
}

/// True when `state` is an uninitialized/unsigned local placeholder (such as a
/// spectator preview stub, an HD-vault restored board, or a backup import
/// waiting for its first network `GET`) rather than a signed board state whose
/// configuration belongs to `owner_vk`.
///
/// Such a state MUST NEVER be `PUT` to Freenet and MUST be replaced outright
/// (after verification) instead of `merge()`d when the real state arrives.
pub fn is_placeholder_board_state(state: &ChatBoardStateV1, owner_vk: &KeySetId) -> bool {
    state.configuration.configuration.owner_member_id != MemberId::from(owner_vk)
}

impl BoardData {
    /// True when this board only holds an uninitialized local placeholder state
    /// waiting for its first network `GET`.
    pub fn is_placeholder_state(&self) -> bool {
        is_placeholder_board_state(&self.board_state, &self.owner_vk)
    }

    /// For a sectioned board, present the union of the parent and child topic
    /// indexes as one index for the read-only UI.
    pub fn with_merged_topics(mut self) -> Self {
        if self.board_state.mode
            == fora_core::board_state::BoardModeV1::SectionedTopicIndex
        {
            self.board_state.topics = crate::components::app::section_contract::merged_index(
                self.owner_vk,
                &self.board_state.topics,
            );
        }
        // Sharded members live in deterministic bucket contracts; overlay the
        // verified entries on the parent board before resolving activity,
        // moderation and profiles.
        let mut sharded_members = std::mem::take(&mut self.board_state.members);
        crate::components::app::member_contract::apply_to_members(
            self.owner_vk,
            &self.board_state,
            &mut sharded_members,
        );
        self.board_state.members = sharded_members;
        let members: std::collections::HashSet<_> = self
            .board_state
            .members
            .members
            .iter()
            .map(|member| member.member.id())
            .collect();
        crate::components::app::activity_contract::apply_to_index(
            self.owner_vk,
            &members,
            &mut self.board_state.topics,
        );
        // Reports and resolutions live in their own contract; the moderation
        // view overlays the verified entries on the merged index.
        let mut topics = std::mem::take(&mut self.board_state.topics);
        crate::components::app::moderation_contract::apply_to_index(
            self.owner_vk,
            &self.board_state,
            &mut topics,
        );
        self.board_state.topics = topics;
        // Nicknames live in their own contract; overlay the verified entries
        // on the legacy list for display.
        let mut member_info = std::mem::take(&mut self.board_state.member_info);
        crate::components::app::profile_contract::apply_to_member_info(
            self.owner_vk,
            &self.board_state,
            &mut member_info,
        );
        self.board_state.member_info = member_info;
        self
    }

    pub fn topic_last_read(&self, topic: &MessageId) -> i64 {
        self.topic_read.get(topic).copied().unwrap_or(0)
    }

    pub fn mark_topic_read(&mut self, topic: MessageId, at: i64) {
        if at > self.topic_last_read(&topic) {
            self.topic_read.insert(topic, at);
        }
    }

    pub fn topic_draft(&self, topic: &MessageId) -> String {
        self.topic_drafts.get(topic).cloned().unwrap_or_default()
    }

    pub fn set_topic_draft(&mut self, topic: MessageId, text: &str) {
        if text.trim().is_empty() {
            self.topic_drafts.remove(&topic);
        } else {
            self.topic_drafts.insert(topic, text.to_string());
        }
    }

    /// Whether the visible identity may delete/approve content in a section.
    pub fn can_moderate(&self, scope_chain: &[MessageId]) -> bool {
        if self.is_suspended_now() {
            return false;
        }
        let self_id = MemberId::from(&self.self_sk.verifying_key());
        if self_id == self.current_owner_id() {
            return true;
        }
        if self.is_active_admin() {
            return true;
        }
        self.board_state.roles.has_moderation_power(
            &self_id,
            fora_core::board_state::roles::ModerationPower::Delete,
            scope_chain,
        )
    }

    /// Contract parameters for this board: the founding owner is the identity.
    pub fn board_parameters(&self) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: self.owner_vk,
        }
    }

    /// Current owner from the signed transfer chain.
    pub fn current_owner_id(&self) -> MemberId {
        self.board_state
            .ownership
            .current_owner(&self.board_parameters())
    }

    pub fn current_owner_key(&self) -> KeySetId {
        KeySetId::from(self.current_owner_id())
    }

    /// Founding owner's full hybrid [`VerifyingKeySet`], from board state or local `owner_sk`.
    pub fn owner_verifying_keys(&self) -> Option<VerifyingKeySet> {
        self.board_state
            .owner_keys
            .0
            .clone()
            .or_else(|| self.owner_sk.as_ref().map(|sk| sk.verifying_key()))
    }

    /// Current owner's full hybrid [`VerifyingKeySet`] resolved through the ownership chain.
    pub fn current_owner_verifying_keys(&self) -> Option<VerifyingKeySet> {
        self.board_state
            .ownership
            .current_owner_key(&self.board_state, &self.parameters())
            .ok()
            .or_else(|| {
                let candidate = self.owner_key();
                if candidate.key_set_id() == self.current_owner_key() {
                    Some(candidate.verifying_key())
                } else {
                    None
                }
            })
    }

    /// Whether this client holds the owner powers right now.
    /// Key that signs ownership and configuration. Older boards use the same
    /// key for ownership and posting. After a handover to this client's own
    /// profile, prefer the key that the signed ownership chain names.
    pub fn owner_key(&self) -> &ForaSigningKey {
        let current = self.current_owner_key();
        if let Some(owner) = &self.owner_sk {
            if owner.key_set_id() == current {
                return owner;
            }
        }
        if self.self_sk.key_set_id() == current {
            return &self.self_sk;
        }
        self.owner_sk.as_ref().unwrap_or(&self.self_sk)
    }

    pub fn is_current_owner(&self) -> bool {
        self.owner_key().key_set_id() == self.current_owner_key()
    }

    /// Recompute and sign the board authority root when the member, role, ban
    /// or suspension records changed. Members cannot sign it; they receive the
    /// owner's root through the board state.
    pub fn refresh_authority_root(&mut self) {
        if !self.is_current_owner() {
            return;
        }
        let owner_sk = self.owner_key().clone();
        let tree = fora_core::board_state::authority::AuthorityTreeV1::from_board(
            &self.board_state,
        );
        let content_hash = tree.content_hash();
        let digest = tree.root(0).digest;
        if self
            .board_state
            .authority_root
            .0
            .as_ref()
            .is_some_and(|root| {
                root.root.digest == digest && root.root.content_hash == content_hash
            })
        {
            return;
        }
        let now = fora_core::board_state::rate_limit::system_time_ms(
            get_current_system_time(),
        );
        let mut root = tree.root(now);
        root.content_hash = content_hash;
        self.board_state.authority_root =
            fora_core::board_state::authority::AuthorityRootStateV1(Some(
                fora_core::board_state::authority::AuthorizedAuthorityRootV1::new_for_board(
                    root,
                    &self.owner_vk,
                    &owner_sk,
                ),
            ));
    }

    /// Whether the visible identity is the owner, not only whether this client
    /// holds the owner key. The owner key stays available after switching to a
    /// member profile; using it must not put the owner crown or Manage on that
    /// member's name.
    pub fn is_active_owner(&self) -> bool {
        if self.self_sk.key_set_id() == self.current_owner_key() {
            return true;
        }
        self.is_current_owner()
            && match (&self.owner_profile_id, &self.profile_id) {
                (Some(owner), Some(current)) => owner == current,
                _ => false,
            }
    }

    /// Whether the visible identity holds a non-revoked board admin appointment.
    pub fn is_active_admin(&self) -> bool {
        let self_id = self.self_sk.member_id();
        self.board_state.admin.admins.iter().any(|admin| {
            admin.admin.id() == self_id
                && !self.board_state.admin.revoked.iter().any(|rev| {
                    rev.id() == self_id && rev.revocation.generation >= admin.admin.generation
                })
        })
    }

    /// Whether the visible identity is the active board owner or an active
    /// admin explicitly authorized by the owner to edit the board news banner.
    pub fn can_edit_news(&self) -> bool {
        if self.spectator {
            return false;
        }
        if self.is_active_owner() {
            return true;
        }
        let self_id = self.self_sk.member_id();
        self.board_state.admin.admins.iter().any(|admin| {
            admin.admin.id() == self_id
                && admin.admin.can_edit_news
                && !self.board_state.admin.revoked.iter().any(|rev| {
                    rev.id() == self_id && rev.revocation.generation >= admin.admin.generation
                })
        })
    }

    /// Decoded board news banner `(enabled, show_label, text, version)` if
    /// present and decryptable with this device's board secrets.
    pub fn decoded_notice(&self) -> Option<(bool, bool, String, u64)> {
        let entry = self.board_state.notice.0.as_ref()?;
        let bytes =
            crate::util::ecies::unseal_bytes_with_secrets(&entry.notice.text, &self.secrets)
                .ok()?;
        let text = String::from_utf8(bytes).ok()?;
        Some((
            entry.notice.enabled,
            entry.notice.show_label,
            text,
            entry.notice.version,
        ))
    }

    /// Legacy boards stored no owner profile. The creator profile is the first
    /// admin; when the visible profile is that admin, record it as the owner.
    /// A member profile never matches, so it cannot inherit the crown.
    pub fn backfill_owner_profile(&mut self) {
        if self.owner_profile_id.is_some() {
            return;
        }
        let Some(profile_id) = self.profile_id.clone() else {
            return;
        };
        let self_id = self.self_sk.member_id();
        let creator_is_visible = self
            .board_state
            .admin
            .admins
            .first()
            .is_some_and(|admin| admin.admin.id() == self_id);
        if creator_is_visible {
            self.owner_profile_id = Some(profile_id);
        }
    }

    /// Whether this board signs as the profile's root key. A derived board
    /// signs with another key and is not linked to the profile's other boards.
    pub fn uses_same_identity_as(&self, profile: &IdentityProfile) -> bool {
        self.self_sk == profile.signing_key
    }

    /// Key and signer id for management records. The owner signs as the owner;
    /// a profile signs as a member and must carry its authority proof.
    pub fn management_signer(&self) -> (ForaSigningKey, Option<MemberId>) {
        if self.is_current_owner() {
            (self.owner_key().clone(), None)
        } else {
            (self.self_sk.clone(), Some(self.self_sk.member_id()))
        }
    }

    /// Use another stored profile for this board without leaving it. The
    /// profile must already be a member and must not be deactivated here.
    pub fn switch_profile(&mut self, signing_key: &ForaSigningKey) -> Result<(), String> {
        let member_id = signing_key.member_id();
        let member = self
            .board_state
            .members
            .members
            .iter()
            .find(|member| member.member.id() == member_id)
            .cloned()
            .ok_or("That profile is not a member of this forum")?;
        if self
            .board_state
            .ownership
            .is_deactivated_now(&member.member.id())
        {
            return Err("That profile is deactivated on this forum".to_string());
        }
        // Keep owner authority when switching away from the owner profile;
        // otherwise settings and trash actions sign with the new member key.
        // Store the real owner key, never the visible profile (which may be a
        // member with the same permissions but a different key).
        if self.is_current_owner() {
            let owner_key = self.owner_key().clone();
            self.owner_sk = Some(owner_key);
        }
        self.self_sk = signing_key.clone();
        // The old root profile no longer explains `self_sk`; callers that know
        // the selected profile write the new id.
        self.profile_id = None;
        self.self_authorized_member = Some(member.clone());
        self.self_member_info = self
            .board_state
            .member_info
            .member_info
            .iter()
            .filter(|info| info.member_info.member_id == member.member.id())
            .max_by_key(|info| info.member_info.version)
            .cloned();
        let parameters = self.board_parameters();
        self.capture_self_membership_data(&parameters);
        Ok(())
    }

    /// Whether this client is suspended right now.
    pub fn is_suspended_now(&self) -> bool {
        is_suspended_now(&self.board_state, self.self_sk.member_id())
    }

    /// The viewer's powers as the UI should show them.
    pub fn viewer_powers(&self) -> ViewerPowers {
        let member = self.self_sk.member_id();
        ViewerPowers {
            roles: self.board_state.roles.clone(),
            member,
            suspended: is_suspended_now(&self.board_state, member),
        }
    }


    /// Check if the user can send a message in the board.
    /// A user is considered a member if they are the owner, are in the active
    /// members list, or have a stored invitation (self_authorized_member).
    pub fn can_send_message(&self) -> Result<(), SendMessageError> {
        let self_key_id = self.self_sk.key_set_id();
        let member_id = self_key_id.to_member_id();

        // Check if banned first
        if self
            .board_state
            .bans
            .0
            .iter()
            .any(|b| b.ban.banned_user == member_id)
        {
            return Err(SendMessageError::UserBanned);
        }
        if self.is_suspended_now() {
            return Err(SendMessageError::UserSuspended);
        }

        // Owner can always send
        if self_key_id == self.current_owner_key() {
            return Ok(());
        }

        // Currently in members list
        if self
            .board_state
            .members
            .members
            .iter()
            .any(|m| m.member.id() == member_id)
        {
            return Ok(());
        }

        // Has stored invite (can re-add with first message)
        if self.self_authorized_member.is_some() {
            return Ok(());
        }

        Err(SendMessageError::UserNotMember)
    }

    /// One guard for every write path: content, votes, categories and access
    /// management all go through this instead of repeating the checks.
    pub fn ensure_can_write(&self) -> Result<(), String> {
        self.can_participate().map_err(|error| match error {
            SendMessageError::UserBanned => "You are banned from this forum".to_string(),
            SendMessageError::UserSuspended => "You are suspended from this forum".to_string(),
            SendMessageError::UserNotMember => "You are not a member of this forum".to_string(),
        })
    }

    /// Whether the board refuses new content from ordinary members.
    pub fn is_read_only(&self) -> bool {
        self.board_state.configuration.configuration.read_only
    }

    /// Whether this identity may create content: the board is not read-only,
    /// or the identity is the current owner or an active admin.
    pub fn may_write_content(&self) -> bool {
        if self.is_suspended_now() {
            return false;
        }
        if self.is_read_only() {
            let self_id = MemberId::from(&self.self_sk.verifying_key());
            let is_owner = self.current_owner_id() == self_id;
            let is_admin = self.is_active_admin();
            if !is_owner && !is_admin {
                return false;
            }
        }
        self.can_participate().is_ok()
    }

    /// Whether a section allows images.
    pub fn section_images_allowed(&self, section: &MessageId) -> bool {
        self.board_state
            .sections
            .sections
            .iter()
            .find(|entry| !entry.section.deleted && entry.section.id == *section)
            .map(|entry| entry.section.images_allowed)
            .unwrap_or(true)
    }

    /// Whether the composer may offer the auto-moderated topic option here.
    /// The section override wins over the board configuration.
    pub fn auto_moderated_topics_enabled(&self, section: Option<&MessageId>) -> bool {
        section
            .and_then(|id| {
                self.board_state
                    .sections
                    .sections
                    .iter()
                    .find(|entry| !entry.section.deleted && entry.section.id == *id)
                    .and_then(|entry| entry.section.auto_moderated_topics)
            })
            .unwrap_or(
                self.board_state
                    .configuration
                    .configuration
                    .auto_moderated_topics,
            )
    }

    /// Whether the owner enabled reactions for this board.
    pub fn reactions_enabled(&self) -> bool {
        self.board_state.configuration.configuration.reactions_enabled
    }

    /// The nickname to show for a member from their published member info.
    /// Falls back to `self_member_info` for the current user so profile-shard
    /// loading delays never flash `"You"` or `"Unknown"`.
    pub fn display_nickname(&self, member_id: MemberId) -> Option<String> {
        let from_state = self
            .board_state
            .member_info
            .member_info
            .iter()
            .find(|info| info.member_info.member_id == member_id)
            .map(|info| {
                match crate::util::ecies::unseal_bytes_with_secrets(
                    &info.member_info.preferred_nickname,
                    &self.secrets,
                ) {
                    Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                    Err(_) => info.member_info.preferred_nickname.to_string_lossy(),
                }
            })
            .filter(|s| !s.trim().is_empty());
        if from_state.is_some() {
            return from_state;
        }
        let self_id = MemberId::from(&self.self_sk.verifying_key());
        if member_id == self_id {
            if let Some(info) = self.self_member_info.as_ref() {
                let fallback = match crate::util::ecies::unseal_bytes_with_secrets(
                    &info.member_info.preferred_nickname,
                    &self.secrets,
                ) {
                    Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                    Err(_) => info.member_info.preferred_nickname.to_string_lossy(),
                };
                if !fallback.trim().is_empty() {
                    return Some(fallback);
                }
            }
        }
        None
    }

    /// The member's published Freenet Mail address on this board, if any.
    /// Reads the dedicated state; old append-only actions are used only for
    /// the one-time migration path.
    pub fn mail_address_for(&self, member_id: MemberId) -> Option<String> {
        let address = self
            .board_state
            .mail_addresses
            .address_for(member_id)?;
        crate::util::ecies::unseal_bytes_with_secrets(address, &self.secrets)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
            .filter(|value| !value.trim().is_empty())
    }

    /// The board's Freenet Mail contact, if the owner set one.
    pub fn board_contact_mail(&self) -> Option<String> {
        let contact = self
            .board_state
            .configuration
            .configuration
            .contact_mail
            .as_ref()?;
        crate::util::ecies::unseal_bytes_with_secrets(contact, &self.secrets)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
            .filter(|value| !value.trim().is_empty())
    }

    /// The newest nickname request for a member, whatever its status.
    pub fn latest_nickname_request(&self, member_id: MemberId) -> Option<&NicknameRequest> {
        self.nickname_requests
            .iter()
            .filter(|request| request.member_id == member_id)
            .max_by_key(|request| request.created_at)
    }

    pub fn pending_nickname_request(&self, member_id: MemberId) -> Option<&NicknameRequest> {
        self.nickname_requests.iter().rev().find(|request| {
            request.member_id == member_id
                && request.status == NicknameRequestStatus::Pending
        })
    }

    pub fn add_nickname_request(
        &mut self,
        member_id: MemberId,
        current_name: String,
        requested_name: String,
    ) {
        let created_at = chrono::Utc::now().timestamp_millis();
        self.nickname_requests.push(NicknameRequest {
            id: format!("{created_at}-{member_id}"),
            member_id,
            current_name,
            requested_name,
            created_at,
            status: NicknameRequestStatus::Pending,
        });
    }

    pub fn decide_nickname_request(&mut self, id: &str, status: NicknameRequestStatus) {
        if let Some(request) = self.nickname_requests.iter_mut().find(|request| request.id == id) {
            request.status = status;
        }
    }

    /// Human-readable forum name unsealed with the board's known secrets,
    /// falling back to a short base58 prefix of the board's owner key.
    pub fn display_name(&self) -> String {
        crate::util::ecies::unseal_bytes_with_secrets(
            &self.board_state.configuration.configuration.display.name,
            &self.secrets,
        )
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}…",
                bs58::encode(self.owner_vk.as_bytes())
                    .into_string()
                    .chars()
                    .take(8)
                    .collect::<String>()
            )
        })
    }

    /// Every secret that could have sealed an image this client may read: the
    /// board secret (current and historical rotated versions) and each
    /// restricted section key (current and rotated).
    pub fn image_secret_candidates(&self) -> Vec<([u8; 32], u32)> {
        let mut out = Vec::new();
        let mut push_unique = |key: [u8; 32], version: u32| {
            if !out
                .iter()
                .any(|(existing_key, existing_ver)| existing_key == &key && existing_ver == &version)
            {
                out.push((key, version));
            }
        };
        if let (Some(version), Some(key)) =
            (self.current_secret_version, self.current_secret())
        {
            push_unique(*key, version);
        }
        // Include all historical board secrets (newest first) so rotating board
        // secrets never breaks decryption of older images.
        let mut historical_board: Vec<(u32, [u8; 32])> =
            self.secrets.iter().map(|(&v, &k)| (v, k)).collect();
        historical_board.sort_by(|a, b| b.0.cmp(&a.0));
        for (version, key) in historical_board {
            push_unique(key, version);
        }
        for (version, key) in self.category_secrets.values() {
            push_unique(*key, *version);
        }
        // Include all rotated category secrets so rotating section keys never
        // breaks decryption of older restricted-section images.
        for old_versions in self.old_category_secrets.values() {
            let mut sorted: Vec<(u32, [u8; 32])> =
                old_versions.iter().map(|(&v, &k)| (v, k)).collect();
            sorted.sort_by(|a, b| b.0.cmp(&a.0));
            for (version, key) in sorted {
                push_unique(key, version);
            }
        }
        out
    }

    /// Key to seal an image attached in `section`, or to a topic `target`.
    /// The section key comes first, then the board secret of a private board.
    pub fn image_upload_secret(
        &self,
        section: Option<&MessageId>,
        target: Option<&MessageId>,
    ) -> Option<([u8; 32], u32)> {
        if let Some(target) = target {
            if let (Some(section_id), _) = self.board_state.topics.section_of(target) {
                if let Some((version, key)) = self.category_secret(&section_id) {
                    return Some((key, version));
                }
            }
        }
        if let Some(section) = section {
            if let Some((version, key)) = self.category_secret(section) {
                return Some((key, version));
            }
        }
        self.current_secret()
            .copied()
            .map(|key| (key, self.current_secret_version.unwrap_or(0)))
    }

    /// Whether this identity may attach images in `section`. The section rule
    /// wins over the role, and a read-only board only lets owner and admins
    /// write at all.
    pub fn may_attach_images(&self, section: Option<&MessageId>) -> bool {
        if !self.may_write_content() {
            return false;
        }
        let parameters = self.board_parameters();
        let self_id = MemberId::from(&self.self_sk.verifying_key());
        let allowed_by_role = self_id == self.board_state.ownership.current_owner(&parameters)
            || fora_core::board_state::roles::is_board_admin(&self.board_state, &self_id)
            || self.board_state.roles.can_attach_images(&self_id, section);
        if !allowed_by_role {
            return false;
        }
        match section {
            Some(section) => self.section_images_allowed(section),
            None => true,
        }
    }

    /// Whether this identity may retire an image for the whole board.
    pub fn may_retire_images(&self) -> bool {
        if !self.may_write_content() {
            return false;
        }
        let parameters = self.board_parameters();
        let self_id = MemberId::from(&self.self_sk.verifying_key());
        if self.board_state.ownership.current_owner(&parameters) == self_id
            || fora_core::board_state::roles::is_board_admin(&self.board_state, &self_id)
        {
            return true;
        }
        self.board_state.roles.can_retire_images(&self_id)
    }

    /// Check if the user can participate in the board (send messages, edit profile).
    /// Returns Ok if user is not banned AND (is owner OR has self_authorized_member OR is in members list).
    pub fn can_participate(&self) -> Result<(), SendMessageError> {
        let self_key_id = self.self_sk.key_set_id();
        let member_id = self_key_id.to_member_id();

        // Check if banned first
        if self
            .board_state
            .bans
            .0
            .iter()
            .any(|b| b.ban.banned_user == member_id)
        {
            return Err(SendMessageError::UserBanned);
        }
        if self.is_suspended_now() {
            return Err(SendMessageError::UserSuspended);
        }

        // Owner can always participate
        if self_key_id == self.current_owner_key() {
            return Ok(());
        }

        // Currently in members list
        if self
            .board_state
            .members
            .members
            .iter()
            .any(|m| m.member.id() == member_id)
        {
            return Ok(());
        }

        // Has stored invite (was previously a member, can re-add)
        if self.self_authorized_member.is_some() {
            return Ok(());
        }

        Err(SendMessageError::UserNotMember)
    }

    /// Check if the current user can create categories (must be owner or active admin)
    pub fn can_create_categories(&self) -> bool {
        if self.is_suspended_now() {
            return false;
        }

        // Owner can always create categories
        if self.is_current_owner() {
            return true;
        }

        // Check if user is an active (non-revoked) admin
        self.is_active_admin()
    }

    /// Capture the user's AuthorizedMember and MemberInfo from the current state.
    /// AuthorizedMember is only captured once (migration path for older boards).
    /// MemberInfo is always updated to the latest version so nickname edits are preserved.
    pub fn capture_self_membership_data(&mut self, parameters: &ChatBoardParametersV1) {
        let self_key_id = self.self_sk.key_set_id();
        if self_key_id == self.current_owner_key() {
            return; // Owner doesn't need this
        }

        // Always update self_member_info to latest version
        let member_id = self_key_id.to_member_id();
        if let Some(info) = self
            .board_state
            .member_info
            .member_info
            .iter()
            .filter(|i| i.member_info.member_id == member_id)
            .max_by_key(|i| i.member_info.version)
        {
            self.self_member_info = Some(info.clone());
        }

        // Only capture authorized member once
        if self.self_authorized_member.is_some() {
            return;
        }
        if let Some(member) = self
            .board_state
            .members
            .members
            .iter()
            .find(|m| m.member.id() == member_id)
        {
            self.self_authorized_member = Some(member.clone());
            // Capture invite chain
            if let Ok(chain) = self.board_state.members.get_invite_chain(
                member,
                &self.board_state,
                parameters,
            ) {
                self.invite_chain = chain;
            }
        }
    }

    pub fn owner_id(&self) -> MemberId {
        self.owner_vk.into()
    }

    /// Replace an existing member entry with a new authorized member
    /// Returns true if the member was found and updated
    pub fn restore_member_access(
        &mut self,
        old_member_vk: KeySetId,
        new_authorized_member: AuthorizedMember,
    ) -> bool {
        let old_id = MemberId::from(&old_member_vk);
        // Find and replace the member entry
        if let Some(member) = self
            .board_state
            .members
            .members
            .iter_mut()
            .find(|m| m.member.id() == old_id)
        {
            *member = new_authorized_member;
            true
        } else {
            false
        }
    }

    pub fn parameters(&self) -> ChatBoardParametersV1 {
        ChatBoardParametersV1 {
            owner: self.owner_vk,
        }
    }

    /// Rotate the board secret, generating a new secret and encrypting it for all current members
    /// This excludes banned members from receiving the new secret
    /// Returns a SecretsDelta with the new secret version and encrypted secrets
    pub fn rotate_secret(
        &mut self,
    ) -> Result<fora_core::board_state::secret::SecretsDelta, String> {
        use fora_core::board_state::secret::SecretsDelta;

        // Only allow rotation for private boards
        if !self.is_private() {
            return Err("Cannot rotate secret for public forum".to_string());
        }

        // Only the board owner can rotate secrets
        if !self.is_current_owner() {
            return Err("Only forum owner can rotate secrets".to_string());
        }

        // Get current version and increment
        let new_version = self.board_state.secrets.current_version + 1;

        // Generate new secret
        let new_secret = crate::util::ecies::generate_board_secret();

        // Create the secret version record
        let secret_version = SecretVersionRecordV1 {
            version: new_version,
            cipher_spec: BoardCipherSpec::Aes256Gcm,
            created_at: get_current_system_time(),
            category_id: None,
        };

        let authorized_version =
            AuthorizedSecretVersionRecord::new(secret_version, self.owner_key());

        // Get all current members, excluding banned members
        let banned_members: std::collections::HashSet<MemberId> = self
            .board_state
            .bans
            .0
            .iter()
            .map(|b| b.ban.banned_user)
            .collect();

        let founding_owner_id = MemberId::from(&self.owner_vk);
        let current_owner_id = self.current_owner_id();
        let current_owner_vks = self.current_owner_verifying_keys();
        let founding_owner_vks = self.owner_verifying_keys();

        let mut current_members: Vec<MemberId> = self
            .board_state
            .members
            .members
            .iter()
            .map(|m| m.member.id())
            .filter(|id| !banned_members.contains(id))
            .collect();
        // The owner may not have a Member record, but needs the new board secret too.
        current_members.push(current_owner_id);
        current_members.sort_by_key(|member| member.0 .0);
        current_members.dedup();

        if current_members.is_empty() {
            return Err("No members to encrypt secret for".to_string());
        }

        use dioxus::logger::tracing::info;
        info!(
            "Rotating secret to version {} for {} members",
            new_version,
            current_members.len()
        );

        // Encrypt the new secret for each member
        let mut new_encrypted_secrets = Vec::new();

        for member_id in current_members {
            // Skip legacy X25519-only blob for members who already published a
            // PQ KEM key: `generate_missing_pq_secrets()` seals the rotated key
            // to them with hybrid X25519 + ML-KEM-768 so no X25519-only copy is
            // exposed to harvest-now-decrypt-later attacks.
            if self.board_state.pq_secrets.key_for(member_id).is_some() {
                continue;
            }
            // Find the member's verifying key (including owner keys not in members list)
            let member_vk = if member_id == current_owner_id {
                current_owner_vks.clone()
            } else if member_id == founding_owner_id {
                founding_owner_vks.clone()
            } else {
                self.board_state
                    .members
                    .members
                    .iter()
                    .find(|m| m.member.id() == member_id)
                    .map(|m| m.member.member_vk.clone())
            };
            if let Some(member_vk) = member_vk {
                // Encrypt the board secret for this member
                let Ok((ciphertext, nonce, ephemeral_key)) =
                    crate::util::ecies::try_encrypt_secret_for_member(&new_secret, &member_vk)
                else {
                    dioxus::logger::tracing::warn!(
                        "Skipping rotated forum secret for member with invalid public key"
                    );
                    continue;
                };

                // Create the encrypted secret record
                let encrypted_secret = EncryptedSecretForMemberV1 {
                    member_id,
                    secret_version: new_version,
                    ciphertext,
                    nonce,
                    sender_ephemeral_public_key: ephemeral_key.to_bytes(),
                    provider: current_owner_id,
                    category_id: None,
                };

                let authorized_encrypted_secret =
                    AuthorizedEncryptedSecretForMember::new(encrypted_secret, self.owner_key());

                new_encrypted_secrets.push(authorized_encrypted_secret);
            }
        }

        // Update our local secrets (add new version, keep old ones for decryption)
        self.secrets.insert(new_version, new_secret);
        self.current_secret_version = Some(new_version);
        self.last_secret_rotation = Some(get_current_system_time());
        // The PQ set is generated after the caller applies the SecretsDelta:
        // the contract rejects a set that references a not-yet-current version.

        Ok(SecretsDelta {
            current_version: Some(new_version),
            new_versions: vec![authorized_version],
            new_encrypted_secrets,
        })
    }

    /// Generate encrypted secrets for members who don't have them yet
    /// Returns a SecretsDelta if secrets were generated, None otherwise
    /// Owner-side: seal the board secret for every member that has no blob
    /// yet (new joiners, re-added members) and apply the delta locally.
    /// Returns true when the board state changed and should be published.
    pub fn distribute_missing_board_secrets(&mut self) -> bool {
        if !self.is_private() {
            return false;
        }
        self.ensure_pq_key();
        let mut changed = self.generate_missing_pq_secrets();
        if let Some(delta) = self.generate_missing_member_secrets() {
            let before = self.board_state.clone();
            let params = ChatBoardParametersV1 { owner: self.owner_vk };
            if self
                .board_state
                .apply_delta(
                    &before,
                    &params,
                    &Some(fora_core::board_state::ChatBoardStateV1Delta {
                        secrets: Some(delta),
                        ..Default::default()
                    }),
                )
                .is_ok()
            {
                changed = true;
            }
        }
        changed
    }

    pub fn generate_missing_member_secrets(
        &self,
    ) -> Option<fora_core::board_state::secret::SecretsDelta> {
        use fora_core::board_state::secret::SecretsDelta;

        // Only the current owner may generate secrets on a private board
        if !self.is_private() || !self.is_current_owner() {
            return None;
        }

        let (board_secret, current_version) = self.get_secret()?;
        let current_owner_id = self.current_owner_id();

        let banned_members: std::collections::HashSet<MemberId> = self
            .board_state
            .bans
            .0
            .iter()
            .map(|b| b.ban.banned_user)
            .collect();

        // Get all current members (excluding banned members)
        let member_ids: Vec<MemberId> = self
            .board_state
            .members
            .members
            .iter()
            .map(|m| MemberId::from(&m.member.member_vk))
            .filter(|id| !banned_members.contains(id))
            .collect();

        // Find members who don't have encrypted secrets for the current version
        let members_with_secrets: std::collections::HashSet<MemberId> = self
            .board_state
            .secrets
            .encrypted_secrets
            .iter()
            .filter(|s| s.secret.secret_version == current_version)
            .map(|s| s.secret.member_id)
            .collect();

        let members_without_secrets: Vec<_> = member_ids
            .into_iter()
            .filter(|id| {
                !members_with_secrets.contains(id)
                    && self.board_state.pq_secrets.key_for(*id).is_none()
            })
            .collect();

        if !members_without_secrets.is_empty() {
            use dioxus::logger::tracing::info;
            info!(
                "Generating encrypted secrets for {} members",
                members_without_secrets.len()
            );
        }

        // Generate encrypted secrets for each member
        let mut new_encrypted_secrets = Vec::new();

        for member_id in members_without_secrets {
            // Find the member's verifying key
            if let Some(member) = self
                .board_state
                .members
                .members
                .iter()
                .find(|m| m.member.id() == member_id)
            {
                let member_vk = &member.member.member_vk;

                // Encrypt the board secret for this member
                let Ok((ciphertext, nonce, ephemeral_key)) =
                    crate::util::ecies::try_encrypt_secret_for_member(board_secret, member_vk)
                else {
                    dioxus::logger::tracing::warn!(
                        "Skipping forum secret for member with invalid public key"
                    );
                    continue;
                };

                // Create the encrypted secret record
                let encrypted_secret = EncryptedSecretForMemberV1 {
                    member_id,
                    secret_version: current_version,
                    ciphertext,
                    nonce,
                    sender_ephemeral_public_key: ephemeral_key.to_bytes(),
                    provider: current_owner_id,
                    category_id: None,
                };

                let authorized_encrypted_secret =
                    AuthorizedEncryptedSecretForMember::new(encrypted_secret, self.owner_key());

                new_encrypted_secrets.push(authorized_encrypted_secret);
            }
        }

        // Also seal every older version. The board name and old posts may be
        // sealed with a version before the current one; a new member needs all
        // of them to read the board, not just the latest key.
        for member in &self.board_state.members.members {
            let member_id = MemberId::from(&member.member.member_vk);
            if banned_members.contains(&member_id)
                || self.board_state.pq_secrets.key_for(member_id).is_some()
            {
                continue;
            }
            for (version, secret) in &self.secrets {
                if *version == current_version {
                    continue;
                }
                let already_has = self.board_state.secrets.encrypted_secrets.iter().any(|s| {
                    s.secret.member_id == member_id && s.secret.secret_version == *version
                });
                if already_has {
                    continue;
                }
                let Ok((ciphertext, nonce, ephemeral_key)) =
                    crate::util::ecies::try_encrypt_secret_for_member(
                        secret,
                        &member.member.member_vk,
                    )
                else {
                    dioxus::logger::tracing::warn!(
                        "Skipping historical forum secret for member with invalid public key"
                    );
                    continue;
                };
                let encrypted_secret = EncryptedSecretForMemberV1 {
                    member_id,
                    secret_version: *version,
                    ciphertext,
                    nonce,
                    sender_ephemeral_public_key: ephemeral_key.to_bytes(),
                    provider: current_owner_id,
                    category_id: None,
                };
                new_encrypted_secrets.push(AuthorizedEncryptedSecretForMember::new(
                    encrypted_secret,
                    self.owner_key(),
                ));
            }
        }

        if new_encrypted_secrets.is_empty() {
            return None;
        }

        Some(SecretsDelta {
            current_version: None,
            new_versions: vec![],
            new_encrypted_secrets,
        })
    }
}

#[cfg(test)]
mod secret_and_ownership_tests {
    use super::*;
    use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};
    use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};
    use fora_core::board_state::ownership::{
        AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1, OwnershipDelta,
    };
    use fora_core::board_state::pq_secrets::{
        AuthorizedPqMemberKey, PqMemberKey, PqSecretsDelta,
    };
    use fora_core::board_state::ChatBoardStateV1Delta;

    fn test_boards() -> Boards {
        Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: std::collections::BTreeMap::new(),
            forgotten_hd_profiles: std::collections::BTreeMap::new(),
            archived_hd_profile_names: std::collections::BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        }
    }

    #[test]
    fn image_secret_candidates_retain_rotated_board_and_category_secrets() {
        let mut boards = test_boards();
        let owner_sk = ForaSigningKey::from_bytes(&[91u8; 32]);
        let owner_vk = boards.create_new_board_with_name(
            owner_sk,
            "Rotated Images".to_string(),
            "Owner".to_string(),
            true,
        );
        let board = boards.map.get_mut(&owner_vk).expect("board created");

        let v0_board = [11u8; 32];
        let v1_board = [22u8; 32];
        let v2_board = [33u8; 32];
        board.secrets.clear();
        board.secrets.insert(0, v0_board);
        board.secrets.insert(1, v1_board);
        board.secrets.insert(2, v2_board);
        board.current_secret_version = Some(2);

        let cat_id = MessageId::from_bytes([7u8; 32]);
        let v0_cat = [44u8; 32];
        let v1_cat = [55u8; 32];
        let v2_cat = [66u8; 32];
        board.category_secrets.insert(cat_id.clone(), (2, v2_cat));
        board
            .old_category_secrets
            .entry(cat_id)
            .or_default()
            .insert(0, v0_cat);
        board
            .old_category_secrets
            .entry(cat_id)
            .or_default()
            .insert(1, v1_cat);

        let candidates = board.image_secret_candidates();
        assert_eq!(
            candidates.first().copied(),
            Some((v2_board, 2)),
            "current board secret should come first"
        );
        assert!(candidates.contains(&(v1_board, 1)), "v1 board secret kept");
        assert!(candidates.contains(&(v0_board, 0)), "v0 board secret kept");
        assert!(candidates.contains(&(v2_cat, 2)), "current category secret kept");
        assert!(candidates.contains(&(v1_cat, 1)), "v1 rotated category secret kept");
        assert!(candidates.contains(&(v0_cat, 0)), "v0 rotated category secret kept");
    }

    #[test]
    fn generate_missing_member_secrets_respects_transfer_bans_and_pq_keys() {
        let mut boards = test_boards();
        let founding_sk = ForaSigningKey::from_bytes(&[81u8; 32]);
        let new_owner_sk = ForaSigningKey::from_bytes(&[82u8; 32]);
        let regular_sk = ForaSigningKey::from_bytes(&[83u8; 32]);
        let banned_sk = ForaSigningKey::from_bytes(&[84u8; 32]);
        let pq_member_sk = ForaSigningKey::from_bytes(&[85u8; 32]);

        let owner_vk = boards.create_new_board_with_name(
            founding_sk.clone(),
            "Transferred Private".to_string(),
            "Founder".to_string(),
            true,
        );
        let params = ChatBoardParametersV1 { owner: owner_vk };
        let founding_id = MemberId::from(&owner_vk);
        let new_owner_id = new_owner_sk.member_id();
        let regular_id = regular_sk.member_id();
        let banned_id = banned_sk.member_id();
        let pq_member_id = pq_member_sk.member_id();

        let board = boards.map.get_mut(&owner_vk).expect("board created");
        // Rotate once while founding owner so we have both v0 (historical) and v1 (current).
        let rot = board.rotate_secret().expect("rotate secret");
        let before = board.board_state.clone();
        board
            .board_state
            .apply_delta(
                &before,
                &params,
                &Some(ChatBoardStateV1Delta {
                    secrets: Some(rot),
                    ..Default::default()
                }),
            )
            .expect("rotation delta applies");

        // Add new_owner, regular, banned, and pq_member as members.
        let add_member = |sk: &ForaSigningKey| {
            AuthorizedMember::new(
                Member {
                    owner_member_id: founding_id,
                    invited_by: founding_id,
                    member_vk: sk.verifying_key(),
                    join_proof: None,
                    open_join: None,
                },
                &founding_sk,
            )
        };
        let banned_member_record = add_member(&banned_sk);
        let before = board.board_state.clone();
        board
            .board_state
            .apply_delta(
                &before,
                &params,
                &Some(ChatBoardStateV1Delta {
                    members: Some(fora_core::board_state::member::MembersDelta::new(vec![
                        add_member(&new_owner_sk),
                        add_member(&regular_sk),
                        banned_member_record.clone(),
                        add_member(&pq_member_sk),
                    ])),
                    ..Default::default()
                }),
            )
            .expect("members delta applies");

        // Promote new_owner_sk to admin so it can receive ownership, then transfer ownership.
        let now = get_current_system_time();
        let before = board.board_state.clone();
        board
            .board_state
            .apply_delta(
                &before,
                &params,
                &Some(ChatBoardStateV1Delta {
                    admin: Some(fora_core::board_state::admin::AdminsDelta::new(vec![
                        fora_core::board_state::admin::AuthorizedAdmin::new(
                            fora_core::board_state::admin::Admin {
                                member_id: new_owner_id,
                                generation: 0,
                                signed_at: now,
                                can_edit_news: false,
                            },
                            &founding_sk,
                        ),
                    ])),
                    ..Default::default()
                }),
            )
            .expect("admin promotion applies");

        // Transfer ownership to new_owner_sk.
        let transfer = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: founding_id,
                to: new_owner_id,
                to_key: new_owner_sk.verifying_key(),
                generation: 1,
                transferred_at: now + std::time::Duration::from_millis(5),
                outgoing: OutgoingOwnerAction::KeepAdmin,
            },
            &founding_sk,
        );
        let transferred_at = transfer.transfer.transferred_at;
        let before = board.board_state.clone();
        board
            .board_state
            .apply_delta(
                &before,
                &params,
                &Some(ChatBoardStateV1Delta {
                    ownership: Some(OwnershipDelta {
                        transfers: vec![transfer],
                        deactivations: Vec::new(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            )
            .expect("ownership transfer applies");

        // Ban banned_sk (signed by new current owner) and publish PQ KEM key for pq_member_sk.
        let ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: founding_id,
                banned_at: transferred_at + std::time::Duration::from_millis(5),
                banned_user: banned_id,
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            new_owner_id,
            &new_owner_sk,
        );
        let pq_key = AuthorizedPqMemberKey::new(
            PqMemberKey {
                member_id: pq_member_id,
                ek: crate::util::pq::kem_public_key(&pq_member_sk),
                version: 1,
            },
            &pq_member_sk,
        );
        let before = board.board_state.clone();
        board
            .board_state
            .apply_delta(
                &before,
                &params,
                &Some(ChatBoardStateV1Delta {
                    bans: Some(vec![ban]),
                    pq_secrets: Some(PqSecretsDelta {
                        keys: vec![pq_key],
                        sets: Vec::new(),
                    }),
                    ..Default::default()
                }),
            )
            .expect("ban and pq key apply");

        // Outgoing (former) owner must NOT generate member secrets.
        assert!(!board.is_current_owner());
        assert!(board.generate_missing_member_secrets().is_none());

        // Switch client view to the new current owner (holding the board secrets).
        let mut new_owner_board = board.clone();
        new_owner_board.self_sk = new_owner_sk.clone();
        new_owner_board.owner_sk = Some(new_owner_sk.clone());
        assert!(new_owner_board.is_current_owner());
        assert_eq!(new_owner_board.current_owner_id(), new_owner_id);

        // Even if the banned member's record is still present in `members`
        // (e.g., via sharded member overlay), `generate_missing_member_secrets`
        // must still exclude them from both current and historical secrets.
        let mut board_with_banned_overlay = new_owner_board.clone();
        if !board_with_banned_overlay
            .board_state
            .members
            .members
            .iter()
            .any(|m| m.member.id() == banned_id)
        {
            board_with_banned_overlay
                .board_state
                .members
                .members
                .push(banned_member_record);
        }

        let delta = board_with_banned_overlay
            .generate_missing_member_secrets()
            .expect("new owner generates missing secrets for regular member");

        // Regular member gets both v0 and v1; banned and PQ-capable members get neither.
        assert!(
            delta
                .new_encrypted_secrets
                .iter()
                .all(|s| s.secret.provider == new_owner_id),
            "all generated secrets must use current_owner_id as provider"
        );
        assert!(
            delta
                .new_encrypted_secrets
                .iter()
                .any(|s| s.secret.member_id == regular_id && s.secret.secret_version == 0),
            "regular member receives historical v0 secret"
        );
        assert!(
            delta
                .new_encrypted_secrets
                .iter()
                .any(|s| s.secret.member_id == regular_id && s.secret.secret_version == 1),
            "regular member receives current v1 secret"
        );
        assert!(
            !delta
                .new_encrypted_secrets
                .iter()
                .any(|s| s.secret.member_id == banned_id),
            "banned member must not receive current or historical secrets"
        );
        assert!(
            !delta
                .new_encrypted_secrets
                .iter()
                .any(|s| s.secret.member_id == pq_member_id),
            "PQ-capable member must not receive X25519-only current or historical secrets"
        );

        // Resulting delta must verify cleanly against the transferred board state.
        let before = new_owner_board.board_state.clone();
        new_owner_board
            .board_state
            .apply_delta(
                &before,
                &params,
                &Some(ChatBoardStateV1Delta {
                    secrets: Some(delta),
                    ..Default::default()
                }),
            )
            .expect("transferred owner's SecretsDelta verifies cleanly");

        // category_readers must include current_owner_id (not stale founding owner).
        let dummy_cat = CategoryContentV1 {
            name: "Restricted".to_string(),
            description: None,
            icon: None,
            color: String::new(),
            parent_category_id: None,
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            is_group: false,
            images_allowed: true,
            auto_moderated_topics: None,
        };
        let readers = new_owner_board.category_readers(&dummy_cat);
        assert!(readers.contains(&new_owner_id));
        assert!(!readers.contains(&founding_id));
    }
}
