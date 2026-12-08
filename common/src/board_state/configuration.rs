use crate::board_state::member::MemberId;
use crate::board_state::privacy::{BoardDisplayMetadata, PrivacyMode, SealedBytes};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    governance_required_algs, parse_required_sig_algs, sig_tie_hash,
    validate_required_alg_transition, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet,
    REQUIRED_DEFAULT, REQUIRED_GOVERNANCE, SIGNING_DOMAIN_BOARD, SIGNING_DOMAIN_GOVERNANCE,
};
use crate::util::{sign_struct, sign_struct_with_algs, truncated_base64, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::util::{fast_hash, FastHash};
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::SystemTime;

/// Compact summary for `AuthorizedConfigurationV1` that captures version,
/// ownership epoch, and a signature hash so concurrent equal-version updates
/// and post-transfer configs converge over `delta()`.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ConfigurationSummaryV1 {
    pub configuration_version: u32,
    pub owner_epoch: u32,
    pub signature_hash: [u8; 8],
    /// Count of required signature algorithms (e.g. 2 for default Ed25519+ML-DSA-65,
    /// 3 after PQ SLH-DSA upgrade), ensuring equal-(epoch, version) PQ upgrades
    /// take strict precedence in both `delta()` and `apply_delta()`.
    #[serde(default)]
    pub sig_algs_rank: u8,
}

fn config_signature_hash(signature: &SignatureSet) -> [u8; 8] {
    let digest = sig_tie_hash(signature);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

fn config_sig_algs_rank(config: &Configuration) -> u8 {
    config
        .required_sig_algs()
        .map(|algs| algs.len().min(u8::MAX as usize) as u8)
        .unwrap_or(0)
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct AuthorizedConfigurationV1 {
    pub configuration: Configuration,
    pub signature: SignatureSet,
}

impl ComposableState for AuthorizedConfigurationV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = ConfigurationSummaryV1;
    type Delta = AuthorizedConfigurationV1;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if self.configuration.owner_member_id != MemberId::from_bytes([0u8; 32])
            && self.configuration.owner_member_id != parameters.owner_id()
        {
            return Err(
                "Configuration owner_member_id does not match board parameters".to_string(),
            );
        }
        let owner_key = parent_state.ownership.owner_key_at(
            parent_state,
            parameters,
            self.configuration.updated_at,
        )?;
        let required = self.configuration.required_sig_algs()?;
        self.verify_signature_with_required(&owner_key, &required)?;
        let enforce_encrypted_name = self.configuration.configuration_version > 1
            || self.configuration.updated_at != SystemTime::UNIX_EPOCH;
        self.configuration.validate_with_mode(enforce_encrypted_name)
    }

    fn summarize(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        ConfigurationSummaryV1 {
            configuration_version: self.configuration.configuration_version,
            owner_epoch: parent_state
                .ownership
                .epoch_at(self.configuration.updated_at) as u32,
            signature_hash: config_signature_hash(&self.signature),
            sig_algs_rank: config_sig_algs_rank(&self.configuration),
        }
    }

    fn delta(
        &self,
        parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let my_epoch = parent_state
            .ownership
            .epoch_at(self.configuration.updated_at) as u32;
        if my_epoch > old_summary.owner_epoch {
            return Some(self.clone());
        }
        if my_epoch < old_summary.owner_epoch {
            return None;
        }
        if self.configuration.configuration_version > old_summary.configuration_version {
            return Some(self.clone());
        }
        if self.configuration.configuration_version == old_summary.configuration_version {
            let my_rank = config_sig_algs_rank(&self.configuration);
            let my_hash = config_signature_hash(&self.signature);
            if my_rank > old_summary.sig_algs_rank
                || (my_rank == old_summary.sig_algs_rank && my_hash != old_summary.signature_hash)
            {
                return Some(self.clone());
            }
        }
        None
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        if let Some(delta) = delta {
            let owner_key = parent_state.ownership.owner_key_at(
                parent_state,
                parameters,
                delta.configuration.updated_at,
            )?;
            let current_algs = self.configuration.required_sig_algs()?;
            let next_algs = delta.configuration.required_sig_algs()?;

            // Prevent a deposed former owner from overwriting a newer owner's
            // configuration, and treat genuinely signed strictly older epochs
            // or older versions as idempotent no-ops BEFORE enforcing monotonic
            // algorithm transitions (so stale pre-upgrade peer states merge cleanly).
            let incoming_epoch = parent_state
                .ownership
                .epoch_at(delta.configuration.updated_at);
            let current_epoch = parent_state
                .ownership
                .epoch_at(self.configuration.updated_at);
            let is_stale = incoming_epoch < current_epoch
                || (incoming_epoch == current_epoch
                    && delta.configuration.configuration_version
                        < self.configuration.configuration_version);
            if is_stale {
                delta.verify_signature_with_required(&owner_key, &next_algs)?;
                if delta.configuration.owner_member_id != self.configuration.owner_member_id {
                    return Err("Cannot change the owner_member_id".to_string());
                }
                let enforce_encrypted_name = delta.configuration.configuration_version > 1
                    || delta.configuration.updated_at != SystemTime::UNIX_EPOCH;
                delta
                    .configuration
                    .validate_with_mode(enforce_encrypted_name)?;
                return Ok(());
            }

            let equal_epoch_and_version = incoming_epoch == current_epoch
                && delta.configuration.configuration_version
                    == self.configuration.configuration_version;

            // Changing `required_sig_algs` is an irreversible governance action:
            // it must satisfy monotonic PQ rules (never drop a PQ family) AND
            // carry an SLH-DSA-backed governance signature under the current set.
            // At equal `(epoch, version)`, a validly-signed pre-upgrade config
            // arriving after a concurrent PQ upgrade is a superseded no-op, while
            // a validly-signed governance PQ upgrade unconditionally wins.
            let changing_algs =
                delta.configuration.required_sig_algs != self.configuration.required_sig_algs
                    && self.configuration.owner_member_id != MemberId::from_bytes([0u8; 32]);
            let mut equal_version_alg_upgrade = false;
            if changing_algs {
                let forward_ok = validate_required_alg_transition(&current_algs, &next_algs);
                let reverse_ok = validate_required_alg_transition(&next_algs, &current_algs);
                if equal_epoch_and_version && forward_ok.is_err() && reverse_ok.is_ok() {
                    // Concurrent pre-upgrade config at the same (epoch, version):
                    // verify it under its own declared algorithms and keep the
                    // stronger current PQ configuration (commutative no-op).
                    delta.verify_signature_with_required(&owner_key, &next_algs)?;
                    if delta.configuration.owner_member_id != self.configuration.owner_member_id {
                        return Err("Cannot change the owner_member_id".to_string());
                    }
                    let enforce_encrypted_name = delta.configuration.configuration_version > 1
                        || delta.configuration.updated_at != SystemTime::UNIX_EPOCH;
                    delta
                        .configuration
                        .validate_with_mode(enforce_encrypted_name)?;
                    return Ok(());
                }
                forward_ok?;
                let gov_algs = governance_required_algs(&current_algs);
                delta.verify_governance_signature(&owner_key, &gov_algs)?;
                if equal_epoch_and_version && reverse_ok.is_err() {
                    equal_version_alg_upgrade = true;
                }
            } else {
                delta.verify_signature_with_required(&owner_key, &current_algs)?;
            }

            if delta == self {
                return Ok(());
            }

            // Verify that the owner_member_id hasn't changed
            if delta.configuration.owner_member_id != self.configuration.owner_member_id {
                return Err("Cannot change the owner_member_id".to_string());
            }

            // Shared bounds and private-mode validation.
            let enforce_encrypted_name = delta.configuration.configuration_version > 1
                || delta.configuration.updated_at != SystemTime::UNIX_EPOCH;
            delta
                .configuration
                .validate_with_mode(enforce_encrypted_name)?;

            if incoming_epoch == current_epoch {
                if !parent_state.ownership.transfers.is_empty()
                    && delta.configuration.updated_at == std::time::SystemTime::UNIX_EPOCH
                {
                    return Err(
                        "Configuration update after ownership transfer must carry a post-transfer timestamp"
                            .to_string(),
                    );
                }
                if delta.configuration.configuration_version
                    == self.configuration.configuration_version
                {
                    // A valid PQ algorithm upgrade at equal (epoch, version) always
                    // wins unconditionally; otherwise break ties deterministically.
                    if equal_version_alg_upgrade
                        || sig_tie_hash(&delta.signature) < sig_tie_hash(&self.signature)
                    {
                        self.configuration = delta.configuration.clone();
                        self.signature = delta.signature.clone();
                    }
                    return Ok(());
                }
            }

            if !parent_state.ownership.transfers.is_empty()
                && delta.configuration.updated_at == std::time::SystemTime::UNIX_EPOCH
            {
                return Err(
                    "Configuration update after ownership transfer must carry a post-transfer timestamp"
                        .to_string(),
                );
            }

            // If all checks pass, apply the delta
            self.configuration = delta.configuration.clone();
            self.signature = delta.signature.clone();
        }

        Ok(())
    }
}

impl AuthorizedConfigurationV1 {
    pub fn new(configuration: Configuration, owner_signing_key: &ForaSigningKey) -> Self {
        let signature = sign_struct(&configuration, owner_signing_key);
        Self {
            configuration,
            signature,
        }
    }

    /// Sign a configuration update with an explicit algorithm list.
    pub fn new_with_algs(
        configuration: Configuration,
        owner_signing_key: &ForaSigningKey,
        algs: &[AlgId],
    ) -> Self {
        let signature =
            sign_struct_with_algs(SIGNING_DOMAIN_BOARD, &configuration, owner_signing_key, algs);
        Self {
            configuration,
            signature,
        }
    }

    /// Sign a governance-level configuration update (e.g. changing
    /// `required_sig_algs`) with `Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s`.
    pub fn new_governance(
        configuration: Configuration,
        owner_signing_key: &ForaSigningKey,
    ) -> Self {
        let signature = sign_struct_with_algs(
            SIGNING_DOMAIN_GOVERNANCE,
            &configuration,
            owner_signing_key,
            REQUIRED_GOVERNANCE,
        );
        Self {
            configuration,
            signature,
        }
    }

    /// Create an AuthorizedConfigurationV1 with a pre-computed signature.
    /// Use this when signing is done externally (e.g., via delegate).
    pub fn with_signature(configuration: Configuration, signature: SignatureSet) -> Self {
        Self {
            configuration,
            signature,
        }
    }

    pub fn verify_signature(
        &self,
        owner_verifying_key: &VerifyingKeySet,
    ) -> Result<(), String> {
        let required = self.configuration.required_sig_algs()?;
        self.verify_signature_with_required(owner_verifying_key, &required)
    }

    pub fn verify_signature_with_required(
        &self,
        owner_verifying_key: &VerifyingKeySet,
        required: &[AlgId],
    ) -> Result<(), String> {
        if self.signature.get(AlgId::SLH_DSA_SHA2_128S).is_some() {
            let gov_algs = governance_required_algs(required);
            if self
                .verify_governance_signature(owner_verifying_key, &gov_algs)
                .is_ok()
            {
                return Ok(());
            }
        }
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &self.configuration,
            &self.signature,
            owner_verifying_key,
            required,
        )
    }

    pub fn verify_governance_signature(
        &self,
        owner_verifying_key: &VerifyingKeySet,
        gov_algs: &[AlgId],
    ) -> Result<(), String> {
        verify_struct_with_algs(
            SIGNING_DOMAIN_GOVERNANCE,
            &self.configuration,
            &self.signature,
            owner_verifying_key,
            gov_algs,
        )
    }

    pub fn id(&self) -> FastHash {
        fast_hash(&sig_tie_hash(&self.signature))
    }
}

impl Default for AuthorizedConfigurationV1 {
    fn default() -> Self {
        let default_config = Configuration::default();
        let default_key = ForaSigningKey::from_bytes(&[0; 32]);
        Self::new(default_config, &default_key)
    }
}

impl Default for Configuration {
    fn default() -> Self {
        Configuration {
            owner_member_id: MemberId::from_bytes([0u8; 32]), // Default value, should be overwritten
            configuration_version: 1,
            privacy_mode: PrivacyMode::default(),
            display: BoardDisplayMetadata::default(),
            max_user_bans: 10,
            max_message_size: 10000,
            max_title_size: 100,
            max_nickname_size: 50,
            max_admins: 40,
            max_board_name: 100,
            max_board_description: 500,
            approval_required: false,
            read_only: false,
            rate_window_ms: crate::board_state::rate_limit::DEFAULT_RATE_WINDOW_MS,
            max_posts_per_window: crate::board_state::rate_limit::DEFAULT_MAX_POSTS_PER_WINDOW,
            max_bans_per_window: crate::board_state::rate_limit::DEFAULT_MAX_BANS_PER_WINDOW,
            max_images_per_message: DEFAULT_MAX_IMAGES_PER_MESSAGE,
            max_image_bytes: DEFAULT_MAX_IMAGE_BYTES,
            max_animated_image_bytes: DEFAULT_MAX_ANIMATED_IMAGE_BYTES,
            reactions_enabled: true,
            auto_moderated_topics: true,
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            contact_mail: None,
            succession_timelock_secs: 0,
            personal_invites_enabled: false,
            open_join_enabled: false,
            min_identity_pow_bits: 0,
            require_pow_for_invites: false,
            ghostkey_bypass_min_usd: None,
            ghostkey_only_join: false,
            allow_invites_without_ghostkey: false,
            min_post_pow_bits: 0,
            ghostkey_bypasses_post_pow: false,
            required_sig_algs: Vec::new(),
            open_join_epoch: 0,
            open_join_epoch_nonce: None,
            open_join_grandfathered_roots: std::collections::BTreeMap::new(),
            chat_url: None,
            website_url: None,
            edit_history_policy: EditHistoryPolicy::Visible,
            avatars_enabled: false,
            owner_display_badge: OwnerDisplayBadge::Unset,
        }
    }
}

impl fmt::Debug for AuthorizedConfigurationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedConfiguration")
            .field("configuration", &self.configuration)
            .field(
                "signature",
                &format_args!("{}", truncated_base64(self.signature.to_bytes())),
            )
            .finish()
    }
}

/// Controls how previous edit versions of topics and replies are handled.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EditHistoryPolicy {
    /// Previous edit versions remain in Freenet state and are visible to everyone.
    #[default]
    Visible,
    /// Previous edit versions remain in Freenet state, hidden in the UI for regular
    /// members and spectators (still visible to the forum owner and admins).
    HiddenInUi,
    /// Irreversible: `topic-contract` physically removes superseded edits and
    /// overwritten original texts/images from Freenet state while keeping the latest
    /// version and the "edited" indicator. Hidden from everyone (including owner/admins).
    PurgedOnNetwork,
}

impl EditHistoryPolicy {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Visible)
    }
}

/// Controls which member profile publicly displays the `Owner` badge on split-owner
/// forums. Omitted when `Unset` so older signed configurations verify byte for byte.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OwnerDisplayBadge {
    /// Not yet configured (legacy/pre-V5 forums or after an ownership transfer
    /// before the new owner publishes a fresh configuration).
    #[default]
    Unset,
    /// Publicly display the `Owner` badge on this `MemberId` (e.g. the owner's
    /// posting identity on a split-owner forum).
    Member(MemberId),
    /// Explicitly hidden by the owner: their split posting profile displays as
    /// `Admin` (or its normal roles) instead of `Owner`.
    Hidden,
}

impl OwnerDisplayBadge {
    pub fn is_unset(&self) -> bool {
        matches!(self, Self::Unset)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Configuration {
    pub owner_member_id: MemberId,
    pub configuration_version: u32,
    pub privacy_mode: PrivacyMode,
    pub display: BoardDisplayMetadata,
    pub max_user_bans: usize,
    pub max_message_size: usize,
    pub max_title_size: usize,
    pub max_nickname_size: usize,
    pub max_admins: usize,
    pub max_board_name: usize,
    pub max_board_description: usize,
    /// Hide posts from members without an approved post until a moderator
    /// approves them. Skipped when false so old signed configs keep verifying.
    #[serde(default, skip_serializing_if = "is_false")]
    pub approval_required: bool,
    /// Only the current owner and admins may create messages; everyone else
    /// reads. Skipped when false so old signed configs keep verifying.
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Rate-limit window in milliseconds. Zero means the built-in default, so
    /// configurations signed before the field existed keep verifying.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rate_window_ms: u64,
    /// Posts one member may add inside the window. Zero means the default.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_posts_per_window: u32,
    /// Bans one member may issue inside the window. Zero means the default.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_bans_per_window: u32,
    /// Images one message may carry. Zero means the default (4).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_images_per_message: u32,
    /// Bytes allowed for one static image. Zero means the default (4 MiB).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_image_bytes: u32,
    /// Bytes allowed for one animated image. Zero means the default (8 MiB).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_animated_image_bytes: u32,
    /// Reactions on posts and replies. Omitted at true so configurations
    /// signed before the field existed keep verifying byte for byte.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub reactions_enabled: bool,
    /// Sections allow auto-moderated topics unless they override this.
    /// Omitted at true so old signed configurations keep verifying.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub auto_moderated_topics: bool,
    /// Signed time of this configuration, used to resolve which owner key had
    /// the right to sign it. Omitted at the epoch for older configs.
    #[serde(
        default = "crate::board_state::admin::epoch_system_time",
        skip_serializing_if = "crate::board_state::admin::is_epoch"
    )]
    pub updated_at: SystemTime,

    /// Optional Freenet Mail contact for the board (reports, appeals). Owner
    /// signed; sealed by the client on private boards. Skipped when unset so
    /// older signed configurations keep verifying byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_mail: Option<SealedBytes>,

    /// Minimum waiting period (seconds) that quorum succession votes must sit
    /// on the board before an emergency ownership succession can be finalized.
    /// Gives an active owner time to notice and revoke colluding admins.
    /// Zero means immediate finalization once quorum is reached.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub succession_timelock_secs: u64,

    /// Whether regular members may generate personal 1-to-1 invite links from
    /// the Members list. Off by default; only the owner can enable it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub personal_invites_enabled: bool,

    /// Allow anyone to join this public board without an invite link, subject
    /// to `min_identity_pow_bits` (or `ghostkey_bypass_min_usd`). Forbidden on
    /// private boards.
    #[serde(default, skip_serializing_if = "is_false")]
    pub open_join_enabled: bool,

    /// Minimum global identity PoW leading zero bits required to join (native
    /// IdentityPowV1 or equivalent Viso `ante` PoW). Zero disables PoW.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub min_identity_pow_bits: u8,

    /// When true, invite-link joins also require satisfying
    /// `min_identity_pow_bits` (or GhostKey bypass). False by default so
    /// personal/link invites stay instant.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_pow_for_invites: bool,

    /// Optional minimum GhostKey donation amount (USD, >= 1) that bypasses
    /// `min_identity_pow_bits` when joining this board (or the mandatory
    /// minimum GhostKey value when `ghostkey_only_join` is true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_bypass_min_usd: Option<u32>,

    /// When true, a verified GhostKey certificate meeting
    /// `ghostkey_bypass_min_usd` (>= $1) is the ONLY accepted way to join this
    /// board (PoW and Viso `ante` alone are rejected).
    #[serde(default, skip_serializing_if = "is_false")]
    pub ghostkey_only_join: bool,

    /// Optional exception when `ghostkey_only_join` is true: allows signed
    /// invite links / personal invites to admit members without a GhostKey.
    /// Off (`false`) by default so GhostKey-only boards reject all non-GhostKey joins.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_invites_without_ghostkey: bool,

    /// Minimum posting PoW leading zero bits required for creating topics and
    /// posting replies on this board. Zero disables posting PoW by default.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub min_post_pow_bits: u8,

    /// When true, members who joined with a valid GhostKey certificate meeting
    /// `ghostkey_bypass_min_usd` (or any valid GhostKey if unset) are exempt
    /// from posting PoW.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ghostkey_bypasses_post_pow: bool,

    /// Required signature algorithms (raw `freenet_crypto::AlgId` u16 values)
    /// for ordinary board operations. Empty means [`REQUIRED_DEFAULT`]
    /// (`Ed25519 + ML-DSA-65`). Changes require an SLH-DSA governance signature
    /// and may never remove an already-required post-quantum family.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_sig_algs: Vec<u16>,

    /// Monotonic Open-Join admission wave counter (`0` by default). Rotating to
    /// a higher epoch (paired with a fresh `open_join_epoch_nonce`) invalidates
    /// all unpromoted open-join accounts from earlier epochs that are not in
    /// `open_join_grandfathered_roots` without relying on a wall clock.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub open_join_epoch: u64,

    /// Random 128-bit nonce bound to `open_join_epoch > 0` so pre-mined
    /// identities from an earlier epoch cannot replay PoW into a fresh epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_join_epoch_nonce: Option<[u8; 16]>,

    /// Per-bucket (`0..MEMBER_SHARD_COUNT`) BLAKE3 Merkle roots of open-join
    /// `MemberId`s explicitly grandfathered by the board owner (Mode A on
    /// closing open join, or selective cleanup after a PoW attack).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub open_join_grandfathered_roots: std::collections::BTreeMap<u16, [u8; 32]>,

    /// Optional official Freenet chat URL (normalized to `freenet:<contract_id>/...`,
    /// e.g. a River room). Owner-signed; sealed by the client on private boards.
    /// Skipped when unset so older signed configurations keep verifying byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_url: Option<SealedBytes>,

    /// Optional official website URL (`https://...` or `freenet:<contract_id>/...`).
    /// Owner-signed; sealed by the client on private boards. Skipped when unset
    /// so older signed configurations keep verifying byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website_url: Option<SealedBytes>,

    /// Controls edit history visibility and on-network purging for topics and replies.
    /// Skipped when `Visible` (default) so older signed configurations keep verifying
    /// byte for byte.
    #[serde(default, skip_serializing_if = "EditHistoryPolicy::is_default")]
    pub edit_history_policy: EditHistoryPolicy,

    /// Whether forum members may upload custom profile avatars (`fora-blob` pointers
    /// stored in `profile-contract`). Disabled (`false`) by default; skipped when false
    /// so older signed configurations keep verifying byte for byte.
    #[serde(default, skip_serializing_if = "is_false")]
    pub avatars_enabled: bool,

    /// Which member profile publicly displays the `Owner` badge on split-owner
    /// forums. Skipped when `Unset` so older signed configurations keep verifying
    /// byte for byte.
    #[serde(default, skip_serializing_if = "OwnerDisplayBadge::is_unset")]
    pub owner_display_badge: OwnerDisplayBadge,
}

/// Limits used when a configuration predates the fields (they decode as 0).
impl Configuration {
    pub const MAX_ALLOWED_USER_BANS: usize = 10_000;
    pub const MAX_CONTACT_MAIL_LEN: usize = 512;
    pub const MAX_CHAT_URL_LEN: usize = 512;
    pub const MAX_WEBSITE_URL_LEN: usize = 512;

    /// Effective required signature algorithms for ordinary operations.
    pub fn required_sig_algs(&self) -> Result<Vec<AlgId>, String> {
        if self.required_sig_algs.is_empty() {
            Ok(REQUIRED_DEFAULT.to_vec())
        } else {
            parse_required_sig_algs(&self.required_sig_algs)
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_mode(true)
    }

    pub(crate) fn validate_with_mode(&self, enforce_encrypted_name: bool) -> Result<(), String> {
        if self.max_user_bans == 0
            || self.max_user_bans > Self::MAX_ALLOWED_USER_BANS
            || self.max_message_size == 0
            || self.max_title_size == 0
            || self.max_nickname_size == 0
            || self.max_admins == 0
            || self.max_board_name == 0
            || self.max_board_description == 0
        {
            return Err("Invalid configuration values".to_string());
        }

        if self.display.name.declared_len() > self.max_board_name {
            return Err(format!(
                "Board name declared length {} exceeds max_board_name {}",
                self.display.name.declared_len(),
                self.max_board_name
            ));
        }

        if let Some(desc) = &self.display.description {
            if desc.declared_len() > self.max_board_description {
                return Err(format!(
                    "Board description declared length {} exceeds max_board_description {}",
                    desc.declared_len(),
                    self.max_board_description
                ));
            }
        }

        if let Some(mail) = &self.contact_mail {
            if mail.declared_len() > Self::MAX_CONTACT_MAIL_LEN {
                return Err(format!(
                    "Board contact_mail declared length {} exceeds max {}",
                    mail.declared_len(),
                    Self::MAX_CONTACT_MAIL_LEN
                ));
            }
        }

        if let Some(chat) = &self.chat_url {
            if chat.declared_len() > Self::MAX_CHAT_URL_LEN {
                return Err(format!(
                    "Board chat_url declared length {} exceeds max {}",
                    chat.declared_len(),
                    Self::MAX_CHAT_URL_LEN
                ));
            }
        }

        if let Some(site) = &self.website_url {
            if site.declared_len() > Self::MAX_WEBSITE_URL_LEN {
                return Err(format!(
                    "Board website_url declared length {} exceeds max {}",
                    site.declared_len(),
                    Self::MAX_WEBSITE_URL_LEN
                ));
            }
        }

        if self.privacy_mode == PrivacyMode::Private {
            if self.open_join_enabled {
                return Err("Private boards cannot enable open public join".to_string());
            }
            if !self.open_join_grandfathered_roots.is_empty() {
                return Err("Private boards cannot carry open-join grandfathered roots".to_string());
            }
            if enforce_encrypted_name && self.display.name.is_public() {
                return Err("Private board must have encrypted display metadata".to_string());
            }
            if self
                .display
                .description
                .as_ref()
                .is_some_and(|d| d.is_public())
            {
                return Err("Private board must have encrypted display description".to_string());
            }
            if self.contact_mail.as_ref().is_some_and(|m| m.is_public()) {
                return Err("Private board must have encrypted contact mail".to_string());
            }
            if self.chat_url.as_ref().is_some_and(|c| c.is_public()) {
                return Err("Private board must have encrypted chat URL".to_string());
            }
            if self.website_url.as_ref().is_some_and(|w| w.is_public()) {
                return Err("Private board must have encrypted website URL".to_string());
            }
        }

        if self.min_identity_pow_bits > crate::board_state::identity_proof::MAX_IDENTITY_POW_BITS {
            return Err(format!(
                "min_identity_pow_bits {} exceeds maximum {}",
                self.min_identity_pow_bits,
                crate::board_state::identity_proof::MAX_IDENTITY_POW_BITS
            ));
        }
        if self.open_join_epoch > 0 && self.open_join_epoch_nonce.is_none() {
            return Err(
                "open_join_epoch > 0 requires an open_join_epoch_nonce".to_string(),
            );
        }
        for &bucket in self.open_join_grandfathered_roots.keys() {
            if bucket >= crate::board_state::identity_proof::MEMBER_SHARD_COUNT {
                return Err(format!(
                    "open_join_grandfathered_roots bucket {} out of range (max {})",
                    bucket,
                    crate::board_state::identity_proof::MEMBER_SHARD_COUNT - 1
                ));
            }
        }
        if self.min_post_pow_bits > crate::board_state::identity_proof::MAX_POST_POW_BITS {
            return Err(format!(
                "min_post_pow_bits {} exceeds maximum {}",
                self.min_post_pow_bits,
                crate::board_state::identity_proof::MAX_POST_POW_BITS
            ));
        }
        if let Some(min_usd) = self.ghostkey_bypass_min_usd {
            if min_usd == 0 {
                return Err("ghostkey_bypass_min_usd must be at least 1 when set".to_string());
            }
        }
        if self.ghostkey_only_join && self.ghostkey_bypass_min_usd.is_none() {
            return Err(
                "ghostkey_only_join requires ghostkey_bypass_min_usd >= 1".to_string(),
            );
        }
        self.required_sig_algs()?;

        Ok(())
    }

    pub fn rate_window(&self) -> u64 {
        if self.rate_window_ms == 0 {
            crate::board_state::rate_limit::DEFAULT_RATE_WINDOW_MS
        } else {
            self.rate_window_ms
        }
    }

    pub fn post_limit(&self) -> u32 {
        if self.max_posts_per_window == 0 {
            crate::board_state::rate_limit::DEFAULT_MAX_POSTS_PER_WINDOW
        } else {
            self.max_posts_per_window
        }
    }

    pub fn ban_limit(&self) -> u32 {
        if self.max_bans_per_window == 0 {
            crate::board_state::rate_limit::DEFAULT_MAX_BANS_PER_WINDOW
        } else {
            self.max_bans_per_window
        }
    }

    pub fn images_per_message(&self) -> u32 {
        if self.max_images_per_message == 0 {
            DEFAULT_MAX_IMAGES_PER_MESSAGE
        } else {
            self.max_images_per_message
        }
    }

    pub fn image_byte_limit(&self) -> u32 {
        if self.max_image_bytes == 0 {
            DEFAULT_MAX_IMAGE_BYTES
        } else {
            self.max_image_bytes
        }
    }

    pub fn animated_image_byte_limit(&self) -> u32 {
        if self.max_animated_image_bytes == 0 {
            DEFAULT_MAX_ANIMATED_IMAGE_BYTES
        } else {
            self.max_animated_image_bytes
        }
    }
}

/// Four images per post: enough for a gallery, small enough to keep a message
/// reference list compact.
pub const DEFAULT_MAX_IMAGES_PER_MESSAGE: u32 = 4;
/// 4 MiB for a static image; the client compresses to ~1 MB by default.
pub const DEFAULT_MAX_IMAGE_BYTES: u32 = 4 * 1024 * 1024;
/// 8 MiB for a GIF or animated WebP.
pub const DEFAULT_MAX_ANIMATED_IMAGE_BYTES: u32 = 8 * 1024 * 1024;

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::OwnerKeysV1;
    use rand::RngCore;

    fn random_key() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    #[test]
    fn new_feature_defaults_are_true_and_omitted_from_the_signed_bytes() {
        let configuration = Configuration::default();
        assert!(configuration.reactions_enabled);
        assert!(configuration.auto_moderated_topics);

        let mut bytes = Vec::new();
        ciborium::into_writer(&configuration, &mut bytes).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("reactions_enabled"));
        assert!(!text.contains("auto_moderated_topics"));

        let decoded: Configuration = ciborium::from_reader(&bytes[..]).unwrap();
        assert!(decoded.reactions_enabled);
        assert!(decoded.auto_moderated_topics);

        let mut disabled = configuration.clone();
        disabled.reactions_enabled = false;
        disabled.auto_moderated_topics = false;
        let mut disabled_bytes = Vec::new();
        ciborium::into_writer(&disabled, &mut disabled_bytes).unwrap();
        let disabled_text = String::from_utf8_lossy(&disabled_bytes);
        assert!(disabled_text.contains("reactions_enabled"));
        assert!(disabled_text.contains("auto_moderated_topics"));
        let decoded: Configuration = ciborium::from_reader(&disabled_bytes[..]).unwrap();
        assert!(!decoded.reactions_enabled);
        assert!(!decoded.auto_moderated_topics);
    }

    #[test]
    fn test_verify() {
        let owner_signing_key = random_key();
        let owner_verifying_key = owner_signing_key.verifying_key();
        let configuration = Configuration::default();
        let authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        assert!(authorized_configuration
            .verify_signature(&owner_verifying_key)
            .is_ok());

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_verifying_key),
            configuration: authorized_configuration.clone(),
            ..ChatBoardStateV1::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        assert!(authorized_configuration
            .verify(&parent_state, &parameters)
            .is_ok());
    }

    #[test]
    fn test_verify_fail() {
        let owner_signing_key = random_key();
        let configuration = Configuration::default();
        let authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        let wrong_owner_signing_key = random_key();
        let wrong_owner_verifying_key = wrong_owner_signing_key.verifying_key();

        assert!(authorized_configuration
            .verify_signature(&wrong_owner_verifying_key)
            .is_err());

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(wrong_owner_verifying_key),
            configuration: authorized_configuration.clone(),
            ..ChatBoardStateV1::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: wrong_owner_signing_key.key_set_id(),
        };

        assert!(authorized_configuration
            .verify(&parent_state, &parameters)
            .is_err());
    }

    #[test]
    fn test_summarize() {
        let owner_signing_key = random_key();
        let configuration = Configuration::default();
        let authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            configuration: authorized_configuration.clone(),
            ..Default::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        assert_eq!(
            authorized_configuration.summarize(&parent_state, &parameters),
            ConfigurationSummaryV1 {
                configuration_version: configuration.configuration_version,
                owner_epoch: 0,
                signature_hash: config_signature_hash(&authorized_configuration.signature),
                sig_algs_rank: 2,
            }
        );
    }

    #[test]
    fn test_delta_new_version() {
        let owner_signing_key = random_key();
        let configuration = Configuration::default();
        let authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            configuration: authorized_configuration.clone(),
            ..Default::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };
        let old_summary = authorized_configuration.summarize(&parent_state, &parameters);

        let new_configuration = Configuration {
            configuration_version: 2,
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            ..configuration.clone()
        };
        let new_authorized_configuration =
            AuthorizedConfigurationV1::new(new_configuration.clone(), &owner_signing_key);

        assert_eq!(
            new_authorized_configuration.delta(&parent_state, &parameters, &old_summary),
            Some(new_authorized_configuration)
        );
    }

    #[test]
    fn test_delta_older_version() {
        let owner_signing_key = random_key();

        let old_configuration = Configuration {
            configuration_version: 1,
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            ..Configuration::default()
        };
        let old_authorized_configuration =
            AuthorizedConfigurationV1::new(old_configuration.clone(), &owner_signing_key);

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            configuration: old_authorized_configuration.clone(),
            ..Default::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        let newer_summary = ConfigurationSummaryV1 {
            configuration_version: 2,
            owner_epoch: 0,
            signature_hash: [0u8; 8],
            sig_algs_rank: 2,
        };
        assert_eq!(
            old_authorized_configuration.delta(&parent_state, &parameters, &newer_summary),
            None
        );
    }

    #[test]
    fn test_apply_delta_should_apply() {
        let owner_signing_key = random_key();
        let configuration = Configuration::default();
        let mut authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            configuration: authorized_configuration.clone(),
            ..Default::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        let new_configuration = Configuration {
            configuration_version: 2,
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            ..configuration.clone()
        };
        let new_authorized_configuration =
            AuthorizedConfigurationV1::new(new_configuration.clone(), &owner_signing_key);

        authorized_configuration
            .apply_delta(
                &parent_state,
                &parameters,
                &Some(new_authorized_configuration.clone()),
            )
            .unwrap();

        assert_eq!(authorized_configuration, new_authorized_configuration);
    }

    #[test]
    fn test_apply_delta_old_version() {
        let owner_signing_key = random_key();
        let configuration = Configuration::default();
        let mut authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        let orig_authorized_configuration = authorized_configuration.clone();

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            configuration: authorized_configuration.clone(),
            ..Default::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        let new_configuration = Configuration {
            configuration_version: 0,
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            ..configuration.clone()
        };
        let new_authorized_configuration =
            AuthorizedConfigurationV1::new(new_configuration.clone(), &owner_signing_key);

        let result = authorized_configuration.apply_delta(
            &parent_state,
            &parameters,
            &Some(new_authorized_configuration),
        );

        assert!(result.is_ok());
        assert_eq!(authorized_configuration, orig_authorized_configuration);
    }

    #[test]
    fn test_apply_delta_change_owner() {
        let owner_signing_key = random_key();
        let configuration = Configuration {
            owner_member_id: MemberId::from_bytes([1u8; 32]),
            updated_at: std::time::SystemTime::UNIX_EPOCH,
            ..Configuration::default()
        };
        let mut authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            configuration: authorized_configuration.clone(),
            ..Default::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        let mut new_configuration = configuration.clone();
        new_configuration.configuration_version += 1;
        new_configuration.owner_member_id = MemberId::from_bytes([2u8; 32]);
        let new_authorized_configuration =
            AuthorizedConfigurationV1::new(new_configuration, &owner_signing_key);

        let result = authorized_configuration.apply_delta(
            &parent_state,
            &parameters,
            &Some(new_authorized_configuration),
        );

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Cannot change the owner_member_id");
    }

    #[test]
    fn test_apply_delta_invalid_values() {
        let owner_signing_key = random_key();
        let configuration = Configuration::default();
        let mut authorized_configuration =
            AuthorizedConfigurationV1::new(configuration.clone(), &owner_signing_key);

        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_signing_key.verifying_key()),
            configuration: authorized_configuration.clone(),
            ..Default::default()
        };
        let parameters = ChatBoardParametersV1 {
            owner: owner_signing_key.key_set_id(),
        };

        let mut new_configuration = configuration.clone();
        new_configuration.configuration_version += 1;
        new_configuration.max_user_bans = 0;
        let new_authorized_configuration =
            AuthorizedConfigurationV1::new(new_configuration, &owner_signing_key);

        let result = authorized_configuration.apply_delta(
            &parent_state,
            &parameters,
            &Some(new_authorized_configuration),
        );

        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Invalid configuration values");
    }

    #[test]
    fn required_sig_algs_change_requires_slh_dsa_and_is_monotonic() {
        let owner_sk = ForaSigningKey::from_bytes(&[33u8; 32]);
        let owner_id = owner_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };
        let base_cfg = Configuration {
            owner_member_id: owner_id,
            configuration_version: 1,
            ..Default::default()
        };
        let mut current = AuthorizedConfigurationV1::new(base_cfg.clone(), &owner_sk);
        let parent_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: current.clone(),
            ..Default::default()
        };

        // Attempting to change required_sig_algs with only Ed25519+ML-DSA fails.
        let mut upgraded_cfg = base_cfg.clone();
        upgraded_cfg.configuration_version = 2;
        upgraded_cfg.required_sig_algs = vec![
            AlgId::ED25519.0,
            AlgId::ML_DSA_65.0,
            AlgId::SLH_DSA_SHA2_128S.0,
        ];
        let weak_upgrade = AuthorizedConfigurationV1::new(upgraded_cfg.clone(), &owner_sk);
        assert!(current
            .apply_delta(&parent_state, &params, &Some(weak_upgrade))
            .is_err());

        // Signing with SLH-DSA governance succeeds.
        let strong_upgrade =
            AuthorizedConfigurationV1::new_governance(upgraded_cfg.clone(), &owner_sk);
        current
            .apply_delta(&parent_state, &params, &Some(strong_upgrade.clone()))
            .expect("SLH-DSA governance upgrade applies");
        assert_eq!(
            current.configuration.required_sig_algs,
            upgraded_cfg.required_sig_algs
        );

        // Upgraded config signed with SIGNING_DOMAIN_GOVERNANCE must pass verify()
        // even though SLH_DSA_SHA2_128S is now in required_sig_algs.
        let upgraded_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: current.clone(),
            ..Default::default()
        };
        current
            .verify(&upgraded_state, &params)
            .expect("governance-signed upgraded config verifies");

        // Merging a stale pre-upgrade v1 config onto the upgraded v2 config is
        // an idempotent no-op instead of failing algorithm transition validation.
        let stale_v1 = AuthorizedConfigurationV1::new(base_cfg, &owner_sk);
        current
            .apply_delta(&upgraded_state, &params, &Some(stale_v1))
            .expect("stale pre-upgrade v1 is an idempotent no-op");
        assert_eq!(current, strong_upgrade);

        // Attempting to drop SLH-DSA afterwards is rejected even with SLH-DSA signature.
        let mut downgrade_cfg = upgraded_cfg;
        downgrade_cfg.configuration_version = 3;
        downgrade_cfg.required_sig_algs = vec![AlgId::ED25519.0, AlgId::ML_DSA_65.0];
        let downgrade = AuthorizedConfigurationV1::new_governance(downgrade_cfg, &owner_sk);
        assert!(current
            .apply_delta(&upgraded_state, &params, &Some(downgrade))
            .is_err());

        // Mismatched non-zero owner_member_id is rejected by verify().
        let other_board_cfg = Configuration {
            owner_member_id: MemberId::from_bytes([99u8; 32]),
            configuration_version: 1,
            ..Default::default()
        };
        let other_board_auth = AuthorizedConfigurationV1::new(other_board_cfg, &owner_sk);
        assert!(other_board_auth.verify(&parent_state, &params).is_err());
    }

    #[test]
    fn concurrent_equal_version_and_post_transfer_configs_converge_over_delta() {
        use crate::board_state::ownership::{
            AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1,
        };
        use std::time::Duration;

        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let next_owner_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let owner_id = owner_sk.member_id();
        let next_owner_id = next_owner_sk.member_id();
        let params = ChatBoardParametersV1 {
            owner: owner_sk.key_set_id(),
        };

        let mut cfg_a = Configuration {
            owner_member_id: owner_id,
            configuration_version: 2,
            max_message_size: 12_000,
            ..Default::default()
        };
        let mut cfg_b = Configuration {
            owner_member_id: owner_id,
            configuration_version: 2,
            max_message_size: 15_000,
            ..Default::default()
        };
        let auth_a = AuthorizedConfigurationV1::new(cfg_a.clone(), &owner_sk);
        let auth_b = AuthorizedConfigurationV1::new(cfg_b.clone(), &owner_sk);

        let state_a = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: auth_a.clone(),
            ..Default::default()
        };
        let state_b = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: auth_b.clone(),
            ..Default::default()
        };

        let sum_a = auth_a.summarize(&state_a, &params);
        let sum_b = auth_b.summarize(&state_b, &params);
        assert_ne!(sum_a, sum_b);

        let delta_b_to_a = auth_b.delta(&state_b, &params, &sum_a);
        let delta_a_to_b = auth_a.delta(&state_a, &params, &sum_b);
        assert!(delta_b_to_a.is_some());
        assert!(delta_a_to_b.is_some());

        let mut merged_ab = auth_a.clone();
        merged_ab
            .apply_delta(&state_a, &params, &delta_b_to_a)
            .unwrap();
        let mut merged_ba = auth_b.clone();
        merged_ba
            .apply_delta(&state_b, &params, &delta_a_to_b)
            .unwrap();
        assert_eq!(merged_ab, merged_ba);

        // Post-transfer config (epoch 1, same version 2) produces a delta against epoch 0.
        let t_transfer = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let transfer = AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: owner_id,
                to: next_owner_id,
                to_key: next_owner_sk.verifying_key(),
                generation: 1,
                transferred_at: t_transfer,
                outgoing: OutgoingOwnerAction::KeepAdmin,
            },
            &owner_sk,
        );
        cfg_a.updated_at = SystemTime::UNIX_EPOCH + Duration::from_secs(500);
        let pre_transfer = AuthorizedConfigurationV1::new(cfg_a, &owner_sk);
        cfg_b.updated_at = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000);
        let post_transfer = AuthorizedConfigurationV1::new(cfg_b, &next_owner_sk);

        let mut transferred_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: post_transfer.clone(),
            ..Default::default()
        };
        transferred_state.ownership.transfers.push(transfer);

        let pre_summary = pre_transfer.summarize(&transferred_state, &params);
        assert_eq!(pre_summary.owner_epoch, 0);
        let post_summary = post_transfer.summarize(&transferred_state, &params);
        assert_eq!(post_summary.owner_epoch, 1);

        assert_eq!(
            post_transfer.delta(&transferred_state, &params, &pre_summary),
            Some(post_transfer.clone())
        );
        assert_eq!(
            pre_transfer.delta(&transferred_state, &params, &post_summary),
            None
        );

        // Applying stale pre-transfer epoch config onto post-transfer state is an idempotent no-op.
        let mut current = post_transfer.clone();
        current
            .apply_delta(&transferred_state, &params, &Some(pre_transfer))
            .expect("stale pre-transfer config delta is an idempotent no-op");
        assert_eq!(current, post_transfer);
    }

    #[test]
    fn chat_and_website_url_validation_and_private_enforcement() {
        let mut cfg = Configuration::default();
        cfg.chat_url = Some(SealedBytes::public(
            b"freenet:raAqMhMG7KUpXBU2SxgCQ3Vh4PYjttxdSWd9ftV7RLv/?room=D7CBEs6oDj44ZYbiR1SW7XEoVsNkuz1CNpoVyu4Dn1SE"
                .to_vec(),
        ));
        cfg.website_url = Some(SealedBytes::public(b"https://freefora.org".to_vec()));
        assert!(cfg.validate().is_ok());

        // Exceeding MAX_CHAT_URL_LEN / MAX_WEBSITE_URL_LEN fails validation.
        let mut too_long = cfg.clone();
        too_long.chat_url = Some(SealedBytes::public(vec![b'a'; Configuration::MAX_CHAT_URL_LEN + 1]));
        assert!(too_long.validate().is_err());

        let mut too_long_site = cfg.clone();
        too_long_site.website_url = Some(SealedBytes::public(
            vec![b'b'; Configuration::MAX_WEBSITE_URL_LEN + 1],
        ));
        assert!(too_long_site.validate().is_err());

        // Private boards must encrypt both chat_url and website_url.
        let mut private_chat = Configuration {
            privacy_mode: PrivacyMode::Private,
            display: BoardDisplayMetadata {
                name: SealedBytes::private(vec![1; 16], [2; 12], 0, 5),
                description: None,
            },
            chat_url: Some(SealedBytes::public(b"freenet:abc".to_vec())),
            ..Default::default()
        };
        assert!(private_chat.validate().is_err());
        private_chat.chat_url = Some(SealedBytes::private(vec![3; 24], [4; 12], 0, 12));
        assert!(private_chat.validate().is_ok());

        private_chat.website_url = Some(SealedBytes::public(b"https://freefora.org".to_vec()));
        assert!(private_chat.validate().is_err());
        private_chat.website_url = Some(SealedBytes::private(vec![5; 24], [6; 12], 0, 20));
        assert!(private_chat.validate().is_ok());
    }

    #[test]
    fn owner_display_badge_roundtrip_and_skip_unset() {
        let unset_cfg = Configuration::default();
        assert_eq!(unset_cfg.owner_display_badge, OwnerDisplayBadge::Unset);
        let mut unset_bytes = Vec::new();
        ciborium::into_writer(&unset_cfg, &mut unset_bytes).unwrap();
        assert!(!String::from_utf8_lossy(&unset_bytes).contains("owner_display_badge"));
        let decoded: Configuration =
            crate::cbor_de::decode_slice(&unset_bytes).expect("decode unset config");
        assert_eq!(decoded.owner_display_badge, OwnerDisplayBadge::Unset);

        let member_id = MemberId::from(&random_key().verifying_key());
        let mut shown = unset_cfg.clone();
        shown.owner_display_badge = OwnerDisplayBadge::Member(member_id);
        let mut shown_bytes = Vec::new();
        ciborium::into_writer(&shown, &mut shown_bytes).unwrap();
        let shown_decoded: Configuration =
            crate::cbor_de::decode_slice(&shown_bytes).expect("decode shown config");
        assert_eq!(
            shown_decoded.owner_display_badge,
            OwnerDisplayBadge::Member(member_id)
        );
        assert!(shown_bytes.len() > unset_bytes.len());

        let mut hidden = unset_cfg;
        hidden.owner_display_badge = OwnerDisplayBadge::Hidden;
        let mut hidden_bytes = Vec::new();
        ciborium::into_writer(&hidden, &mut hidden_bytes).unwrap();
        let hidden_decoded: Configuration =
            crate::cbor_de::decode_slice(&hidden_bytes).expect("decode hidden config");
        assert_eq!(hidden_decoded.owner_display_badge, OwnerDisplayBadge::Hidden);
    }
}
