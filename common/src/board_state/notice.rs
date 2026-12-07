//! Board-wide top news / announcement banner (`OptionalBoardNoticeV1`).
//!
//! Editable by the active board owner or by an active board admin whom the
//! owner explicitly granted `Admin::can_edit_news`. On private boards the text
//! is stored as `SealedBytes::Private` encrypted with the board secret.

use crate::board_state::member::MemberId;
use crate::board_state::privacy::{PrivacyMode, SealedBytes};
use crate::board_state::roles::{resolve_signer_key, AuthorityProof};
use crate::board_state::ChatBoardParametersV1;
use crate::crypto::{
    sig_tie_hash, ForaSigningKey, SignatureSet, VerifyingKeySet, SIGNING_DOMAIN_BOARD,
};
use crate::util::{sign_struct, verify_struct_with_algs};
use crate::ChatBoardStateV1;
use freenet_scaffold::ComposableState;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::time::SystemTime;

/// Maximum plaintext / declared byte length for the board news banner.
pub const MAX_BOARD_NOTICE_BYTES: usize = 512;

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

/// Signed payload for the board-wide news banner.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct BoardNoticeV1 {
    /// When false, the banner is hidden from visitors while retaining `text` as
    /// a saved draft for future re-enabling.
    pub enabled: bool,
    /// Inline markdown notice text (`Public` on public boards, `Private`
    /// ciphertext on private boards).
    pub text: SealedBytes,
    /// Monotonically increasing revision counter (>= 1).
    pub version: u64,
    /// Signed timestamp used for ownership-epoch and authority checks.
    pub updated_at: SystemTime,
    /// When true (the default), show the localized "News:" label beside the
    /// megaphone icon; when false, show only the megaphone icon + notice text.
    /// Omitted at true so notices signed before this field existed keep
    /// verifying byte for byte.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub show_label: bool,
}

impl BoardNoticeV1 {
    pub fn validate(&self, privacy_mode: &PrivacyMode) -> Result<(), String> {
        if self.version == 0 {
            return Err("Board notice version must be >= 1".to_string());
        }
        if self.version == u64::MAX {
            return Err("Board notice version cannot be u64::MAX".to_string());
        }
        if self.text.declared_len() > MAX_BOARD_NOTICE_BYTES {
            return Err(format!(
                "Board notice length {} exceeds maximum {}",
                self.text.declared_len(),
                MAX_BOARD_NOTICE_BYTES
            ));
        }
        match privacy_mode {
            PrivacyMode::Public => {
                let bytes = self
                    .text
                    .as_public_bytes()
                    .ok_or_else(|| "Public board notice must be plaintext".to_string())?;
                std::str::from_utf8(bytes)
                    .map_err(|_| "Public board notice must be valid UTF-8".to_string())?;
            }
            PrivacyMode::Private => {
                if !self.text.is_private() {
                    return Err("Private board notice must be encrypted".to_string());
                }
            }
        }
        Ok(())
    }
}

/// Signed board news banner record.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct AuthorizedBoardNoticeV1 {
    pub notice: BoardNoticeV1,
    pub signature: SignatureSet,
    /// Member ID of the signer; `None` means the founding owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<MemberId>,
    /// Embedded verifying key when signed by a non-founding owner or admin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key: Option<VerifyingKeySet>,
    /// Owner-signed admin record with `can_edit_news: true` so notices signed
    /// by an authorized admin remain verifiable even if their permission is
    /// later removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<Box<AuthorityProof>>,
}

impl AuthorizedBoardNoticeV1 {
    /// Create a notice signed by the founding owner.
    pub fn new(notice: BoardNoticeV1, owner_sk: &ForaSigningKey) -> Self {
        let signature = sign_struct(&notice, owner_sk);
        Self {
            notice,
            signature,
            signer: None,
            signer_key: None,
            authority: None,
        }
    }

    /// Create a notice signed by the active owner or an authorized admin.
    pub fn new_by(
        notice: BoardNoticeV1,
        signing_key: &ForaSigningKey,
        authority: Option<AuthorityProof>,
    ) -> Self {
        let vk = signing_key.verifying_key();
        let signature = sign_struct(&notice, signing_key);
        Self {
            notice,
            signature,
            signer: Some(MemberId::from(&vk)),
            signer_key: Some(vk),
            authority: authority.map(Box::new),
        }
    }

    pub fn signer_id(&self, parameters: &ChatBoardParametersV1) -> MemberId {
        self.signer.unwrap_or_else(|| parameters.owner_id())
    }

    fn rank_in(
        &self,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> (bool, u32, u64, Reverse<[u8; 32]>) {
        let signer = self.signer_id(parameters);
        let active_editor = !state.ownership.is_deactivated_now(&signer)
            && (signer == state.ownership.current_owner(parameters)
                || state
                    .admin
                    .admins
                    .iter()
                    .any(|a| a.admin.id() == signer && a.admin.can_edit_news));
        let epoch = state
            .ownership
            .epoch_at(self.notice.updated_at)
            .min(u32::MAX as usize) as u32;
        (
            active_editor,
            epoch,
            self.notice.version,
            Reverse(sig_tie_hash(&self.signature)),
        )
    }
}

/// Compact summary for CRDT delta calculation.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct BoardNoticeSummaryV1 {
    pub version: u64,
    pub sig_tie_hash: [u8; 32],
}

/// Optional board-wide news banner stored on [`ChatBoardStateV1`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct OptionalBoardNoticeV1(pub Option<AuthorizedBoardNoticeV1>);

impl OptionalBoardNoticeV1 {
    pub fn next_version(&self) -> u64 {
        self.0
            .as_ref()
            .map(|entry| entry.notice.version.saturating_add(1))
            .unwrap_or(1)
    }

    fn verify_entry(
        entry: &AuthorizedBoardNoticeV1,
        state: &ChatBoardStateV1,
        parameters: &ChatBoardParametersV1,
    ) -> Result<(), String> {
        entry
            .notice
            .validate(&state.configuration.configuration.privacy_mode)?;

        if !state.ownership.transfers.is_empty() && entry.notice.updated_at == SystemTime::UNIX_EPOCH
        {
            return Err(
                "Board notice update after ownership transfer must carry a post-transfer timestamp"
                    .to_string(),
            );
        }

        let required = state.required_sig_algs()?;
        let signer = entry.signer_id(parameters);
        let key = resolve_signer_key(state, parameters, &signer, entry.signer_key.as_ref())?;
        verify_struct_with_algs(
            SIGNING_DOMAIN_BOARD,
            &entry.notice,
            &entry.signature,
            &key,
            &required,
        )
        .map_err(|e| format!("Invalid board notice signature: {e}"))?;

        verify_news_editor_authority(
            state,
            parameters,
            &signer,
            entry.authority.as_deref(),
            entry.notice.updated_at,
        )
    }
}

/// Verify that `signer` was either the active board owner at `at` or an admin
/// explicitly granted `can_edit_news` by the board owner.
pub fn verify_news_editor_authority(
    state: &ChatBoardStateV1,
    parameters: &ChatBoardParametersV1,
    signer: &MemberId,
    proof: Option<&AuthorityProof>,
    at: SystemTime,
) -> Result<(), String> {
    if state.ownership.is_deactivated_at(signer, at) {
        return Err("Signer's key was deactivated".to_string());
    }
    if *signer == state.ownership.owner_at(parameters, at) {
        return Ok(());
    }
    if let Some(current_admin) = state.admin.admins.iter().find(|a| a.admin.id() == *signer) {
        if current_admin.admin.can_edit_news {
            if at != SystemTime::UNIX_EPOCH
                && current_admin.admin.signed_at != SystemTime::UNIX_EPOCH
                && current_admin.admin.signed_at > at
            {
                // Fall through to historical proof check if the notice predates
                // a newer admin record update.
            } else {
                return Ok(());
            }
        }
    }

    let proof = proof.ok_or_else(|| {
        "Signer is not the forum owner or an admin authorized to edit news".to_string()
    })?;
    let Some(admin) = &proof.admin else {
        return Err("Board notice authority proof must carry an owner-signed admin record".to_string());
    };
    if admin.admin.id() != *signer {
        return Err("Board notice authority proof does not match signer".to_string());
    }
    if !admin.admin.can_edit_news {
        return Err("Admin record does not grant news banner edit permission".to_string());
    }
    let owner_key = state
        .ownership
        .owner_key_at(state, parameters, admin.admin.signed_at)?;
    let required = state.required_sig_algs()?;
    admin.verify_signature_with_algs(&owner_key, &required)?;

    if at != SystemTime::UNIX_EPOCH
        && admin.admin.signed_at != SystemTime::UNIX_EPOCH
        && admin.admin.signed_at > at
    {
        return Err("Admin appointment is newer than the board notice being verified".to_string());
    }

    // If the admin was revoked at or before `at`, reject.
    if state.admin.revoked.iter().any(|entry| {
        entry.id() == *signer
            && (at == SystemTime::UNIX_EPOCH
                || entry.revocation.signed_at == SystemTime::UNIX_EPOCH
                || entry.revocation.signed_at <= at)
    }) {
        return Err("Signer's adminship was revoked".to_string());
    }

    // If the owner later stripped `can_edit_news` at or before `at`, reject.
    if let Some(current_admin) = state.admin.admins.iter().find(|a| a.admin.id() == *signer) {
        if !current_admin.admin.can_edit_news
            && current_admin.admin.generation > admin.admin.generation
            && (at == SystemTime::UNIX_EPOCH
                || current_admin.admin.signed_at == SystemTime::UNIX_EPOCH
                || current_admin.admin.signed_at <= at)
        {
            return Err("Signer's news banner edit permission was revoked".to_string());
        }
    }

    Ok(())
}

impl ComposableState for OptionalBoardNoticeV1 {
    type ParentState = ChatBoardStateV1;
    type Summary = Option<BoardNoticeSummaryV1>;
    type Delta = OptionalBoardNoticeV1;
    type Parameters = ChatBoardParametersV1;

    fn verify(
        &self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
    ) -> Result<(), String> {
        if let Some(entry) = &self.0 {
            Self::verify_entry(entry, parent_state, parameters)?;
        }
        Ok(())
    }

    fn summarize(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
    ) -> Self::Summary {
        self.0.as_ref().map(|entry| BoardNoticeSummaryV1 {
            version: entry.notice.version,
            sig_tie_hash: sig_tie_hash(&entry.signature),
        })
    }

    fn delta(
        &self,
        _parent_state: &Self::ParentState,
        _parameters: &Self::Parameters,
        old_state_summary: &Self::Summary,
    ) -> Option<Self::Delta> {
        let mine = self.0.as_ref()?;
        match old_state_summary {
            None => Some(self.clone()),
            Some(peer) => {
                if mine.notice.version != peer.version
                    || sig_tie_hash(&mine.signature) != peer.sig_tie_hash
                {
                    Some(self.clone())
                } else {
                    None
                }
            }
        }
    }

    fn apply_delta(
        &mut self,
        parent_state: &Self::ParentState,
        parameters: &Self::Parameters,
        delta: &Option<Self::Delta>,
    ) -> Result<(), String> {
        let Some(OptionalBoardNoticeV1(Some(incoming))) = delta else {
            return Ok(());
        };
        Self::verify_entry(incoming, parent_state, parameters)?;
        let take = match &self.0 {
            None => true,
            Some(current) => {
                incoming.rank_in(parent_state, parameters)
                    > current.rank_in(parent_state, parameters)
            }
        };
        if take {
            self.0 = Some(incoming.clone());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::admin::{Admin, AdminsV1, AuthorizedAdmin, AuthorizedAdminRevocation};
    use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use crate::board_state::OwnerKeysV1;
    use crate::crypto::{identity_key_set_id, ForaSigningKey};
    use std::time::Duration;

    fn make_board(privacy_mode: PrivacyMode) -> (ChatBoardStateV1, ChatBoardParametersV1, ForaSigningKey) {
        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let owner_vk = owner_sk.verifying_key();
        let params = ChatBoardParametersV1 {
            owner: identity_key_set_id(&owner_vk),
        };
        let mut config = Configuration {
            owner_member_id: params.owner_id(),
            privacy_mode: privacy_mode.clone(),
            ..Default::default()
        };
        if privacy_mode == PrivacyMode::Private {
            config.display = crate::board_state::privacy::BoardDisplayMetadata::private(
                vec![1; 32],
                [2u8; 12],
                10,
                None,
                1,
            );
        }
        let state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_vk),
            configuration: AuthorizedConfigurationV1::new(config, &owner_sk),
            ..Default::default()
        };
        (state, params, owner_sk)
    }

    #[test]
    fn owner_can_set_and_update_notice() {
        let (mut state, params, owner_sk) = make_board(PrivacyMode::Public);
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let notice = BoardNoticeV1 {
            enabled: true,
            text: SealedBytes::public(b"Release 1.0 is live!".to_vec()),
            version: 1,
            updated_at: t1,
            show_label: true,
        };
        let delta = OptionalBoardNoticeV1(Some(AuthorizedBoardNoticeV1::new(notice, &owner_sk)));
        let parent = state.clone();
        state
            .notice
            .apply_delta(&parent, &params, &Some(delta))
            .expect("owner notice should apply");
        assert!(state.notice.verify(&state, &params).is_ok());
        assert_eq!(state.notice.next_version(), 2);

        // Update with show_label = false
        let notice_icon_only = BoardNoticeV1 {
            enabled: true,
            text: SealedBytes::public(b"Icon-only news".to_vec()),
            version: 2,
            updated_at: t1 + Duration::from_secs(5),
            show_label: false,
        };
        let delta2 = OptionalBoardNoticeV1(Some(AuthorizedBoardNoticeV1::new(
            notice_icon_only,
            &owner_sk,
        )));
        let parent2 = state.clone();
        state
            .notice
            .apply_delta(&parent2, &params, &Some(delta2))
            .expect("show_label = false notice should apply");
        assert!(state.notice.verify(&state, &params).is_ok());
        assert!(!state.notice.0.as_ref().unwrap().notice.show_label);
    }

    #[test]
    fn authorized_admin_can_edit_but_unauthorized_admin_is_rejected() {
        let (mut state, params, owner_sk) = make_board(PrivacyMode::Public);
        let admin_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let admin_id = MemberId::from(&admin_sk.verifying_key());
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);

        // Regular admin without can_edit_news
        let regular_admin = AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 1,
                signed_at: t0,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_sk,
        );
        state.admin = AdminsV1 {
            admins: vec![regular_admin.clone()],
            revoked: vec![],
        };

        let notice = BoardNoticeV1 {
            enabled: true,
            text: SealedBytes::public(b"Unauthorized".to_vec()),
            version: 1,
            updated_at: t0 + Duration::from_secs(10),
            show_label: true,
        };
        let proof = AuthorityProof {
            admin: Some(regular_admin),
            grant: None,
        };
        let entry = AuthorizedBoardNoticeV1::new_by(notice.clone(), &admin_sk, Some(proof));
        let parent = state.clone();
        assert!(state
            .notice
            .apply_delta(&parent, &params, &Some(OptionalBoardNoticeV1(Some(entry))))
            .is_err());

        // Owner grants can_edit_news at gen 2
        let enabled_admin = AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 2,
                signed_at: t0 + Duration::from_secs(20),
                appointed_at: None,
                can_edit_news: true,
            },
            &owner_sk,
        );
        state.admin.admins = vec![enabled_admin.clone()];

        let notice2 = BoardNoticeV1 {
            enabled: true,
            text: SealedBytes::public(b"Authorized update!".to_vec()),
            version: 1,
            updated_at: t0 + Duration::from_secs(30),
            show_label: true,
        };
        let proof2 = AuthorityProof {
            admin: Some(enabled_admin.clone()),
            grant: None,
        };
        let entry2 = AuthorizedBoardNoticeV1::new_by(notice2, &admin_sk, Some(proof2.clone()));
        let parent = state.clone();
        state
            .notice
            .apply_delta(&parent, &params, &Some(OptionalBoardNoticeV1(Some(entry2))))
            .expect("authorized admin should succeed");

        // Owner later strips can_edit_news at t0 + 40
        let stripped_admin = AuthorizedAdmin::new(
            Admin {
                member_id: admin_id,
                generation: 3,
                signed_at: t0 + Duration::from_secs(40),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_sk,
        );
        state.admin.admins = vec![stripped_admin];
        // Existing historical notice (at t0 + 30) STILL verifies!
        assert!(state.notice.verify(&state, &params).is_ok());

        // New notice at t0 + 50 using old proof MUST be rejected!
        let notice3 = BoardNoticeV1 {
            enabled: true,
            text: SealedBytes::public(b"Stale permission abuse".to_vec()),
            version: 2,
            updated_at: t0 + Duration::from_secs(50),
            show_label: true,
        };
        let entry3 = AuthorizedBoardNoticeV1::new_by(notice3, &admin_sk, Some(proof2.clone()));
        let parent = state.clone();
        assert!(state
            .notice
            .apply_delta(&parent, &params, &Some(OptionalBoardNoticeV1(Some(entry3))))
            .is_err());

        // Full admin revocation also keeps old notice valid and blocks new ones
        let revocation = AuthorizedAdminRevocation::new_at(
            admin_id,
            4,
            t0 + Duration::from_secs(60),
            &owner_sk,
        );
        state.admin.admins.clear();
        state.admin.revoked.push(revocation);
        assert!(state.notice.verify(&state, &params).is_ok());

        let notice4 = BoardNoticeV1 {
            enabled: true,
            text: SealedBytes::public(b"Post-revocation".to_vec()),
            version: 2,
            updated_at: t0 + Duration::from_secs(70),
            show_label: true,
        };
        let entry4 = AuthorizedBoardNoticeV1::new_by(notice4, &admin_sk, Some(proof2));
        let parent = state.clone();
        assert!(state
            .notice
            .apply_delta(&parent, &params, &Some(OptionalBoardNoticeV1(Some(entry4))))
            .is_err());
    }

    #[test]
    fn private_board_rejects_plaintext_notice_and_enforces_size_cap() {
        let (state, params, owner_sk) = make_board(PrivacyMode::Private);
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let plaintext = AuthorizedBoardNoticeV1::new(
            BoardNoticeV1 {
                enabled: true,
                text: SealedBytes::public(b"Leaked".to_vec()),
                version: 1,
                updated_at: t1,
                show_label: true,
            },
            &owner_sk,
        );
        assert!(OptionalBoardNoticeV1(Some(plaintext))
            .verify(&state, &params)
            .is_err());

        let oversized = AuthorizedBoardNoticeV1::new(
            BoardNoticeV1 {
                enabled: true,
                text: SealedBytes::private(
                    vec![0u8; MAX_BOARD_NOTICE_BYTES + 32],
                    [1u8; 12],
                    1,
                    (MAX_BOARD_NOTICE_BYTES + 16) as u32,
                ),
                version: 1,
                updated_at: t1,
                show_label: true,
            },
            &owner_sk,
        );
        assert!(OptionalBoardNoticeV1(Some(oversized))
            .verify(&state, &params)
            .is_err());

        let sealed_ok = AuthorizedBoardNoticeV1::new(
            BoardNoticeV1 {
                enabled: true,
                text: SealedBytes::private(vec![0u8; 40], [1u8; 12], 1, 24),
                version: 1,
                updated_at: t1,
                show_label: true,
            },
            &owner_sk,
        );
        assert!(OptionalBoardNoticeV1(Some(sealed_ok))
            .verify(&state, &params)
            .is_ok());
    }

    #[test]
    fn concurrent_equal_version_notices_converge_commutatively() {
        let (state, params, owner_sk) = make_board(PrivacyMode::Public);
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let a = AuthorizedBoardNoticeV1::new(
            BoardNoticeV1 {
                enabled: true,
                text: SealedBytes::public(b"Version A".to_vec()),
                version: 1,
                updated_at: t1,
                show_label: true,
            },
            &owner_sk,
        );
        let b = AuthorizedBoardNoticeV1::new(
            BoardNoticeV1 {
                enabled: true,
                text: SealedBytes::public(b"Version B".to_vec()),
                version: 1,
                updated_at: t1 + Duration::from_secs(1),
                show_label: true,
            },
            &owner_sk,
        );

        let mut left = OptionalBoardNoticeV1::default();
        left.apply_delta(&state, &params, &Some(OptionalBoardNoticeV1(Some(a.clone()))))
            .unwrap();
        left.apply_delta(&state, &params, &Some(OptionalBoardNoticeV1(Some(b.clone()))))
            .unwrap();

        let mut right = OptionalBoardNoticeV1::default();
        right
            .apply_delta(&state, &params, &Some(OptionalBoardNoticeV1(Some(b))))
            .unwrap();
        right
            .apply_delta(&state, &params, &Some(OptionalBoardNoticeV1(Some(a))))
            .unwrap();

        assert_eq!(left, right);
    }

    #[test]
    fn post_apply_cleanup_drops_notice_when_privacy_mode_flips() {
        use crate::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
        use crate::board_state::ChatBoardStateV1Delta;

        let (mut state, params, owner_sk) = make_board(PrivacyMode::Public);
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let notice = AuthorizedBoardNoticeV1::new(
            BoardNoticeV1 {
                enabled: true,
                text: SealedBytes::public(b"Public announcement".to_vec()),
                version: 1,
                updated_at: t1,
                show_label: true,
            },
            &owner_sk,
        );
        state
            .apply_delta(
                &state.clone(),
                &params,
                &Some(ChatBoardStateV1Delta {
                    notice: Some(OptionalBoardNoticeV1(Some(notice))),
                    ..Default::default()
                }),
            )
            .unwrap();
        assert!(state.notice.0.is_some());
        state.verify(&state, &params).unwrap();

        // Owner switches the board to Private without touching `notice`:
        // post_apply_cleanup must drop the now-plaintext notice so verify() passes.
        let mut next_cfg: Configuration = state.configuration.configuration.clone();
        next_cfg.privacy_mode = PrivacyMode::Private;
        next_cfg.display = crate::board_state::privacy::BoardDisplayMetadata::private(
            vec![1; 32],
            [2u8; 12],
            10,
            None,
            1,
        );
        next_cfg.configuration_version += 1;
        next_cfg.updated_at = t1 + Duration::from_secs(10);
        let auth_cfg = AuthorizedConfigurationV1::new(next_cfg, &owner_sk);
        state
            .apply_delta(
                &state.clone(),
                &params,
                &Some(ChatBoardStateV1Delta {
                    configuration: Some(auth_cfg),
                    ..Default::default()
                }),
            )
            .unwrap();
        assert!(
            state.notice.0.is_none(),
            "plaintext notice must be dropped when board switches to Private"
        );
        state.verify(&state, &params).unwrap();
    }
}
