//! Portable identity export/import for freetalk boards.
//!
//! This module provides the `IdentityExport` struct that allows users to export
//! their board identity (signing key, membership proof, invite chain) as a portable
//! token that can be imported into another client.

use crate::crypto::{ForaSigningKey, KeySetId, VerifyingKeySet};
use serde::{Deserialize, Serialize};

use super::member::{AuthorizedMember, MemberId};
use super::member_info::AuthorizedMemberInfo;
use super::message::MessageId;

const ARMOR_BEGIN: &str = "-----BEGIN FORA IDENTITY-----";
const ARMOR_END: &str = "-----END FORA IDENTITY-----";
const LINE_WIDTH: usize = 64;

/// A portable identity bundle containing everything needed to restore
/// a user's board identity on a different client.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IdentityExport {
    /// The board owner's 32-byte key set ID (identifies which board)
    pub board_owner: KeySetId,
    /// The user's private 32-byte hybrid master seed
    pub signing_key: ForaSigningKey,
    /// Board owner key, when it differs from the profile key. Older exports
    /// omit it and the signing key was also the owner key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_signing_key: Option<ForaSigningKey>,
    /// The user's signed membership proof
    pub authorized_member: AuthorizedMember,
    /// Chain of AuthorizedMembers from this member up to the owner,
    /// needed for membership validation and rejoin after pruning
    pub invite_chain: Vec<AuthorizedMember>,
    /// Optional member info (nickname etc.)
    pub member_info: Option<AuthorizedMemberInfo>,
    /// Board display name (shown immediately on import before sync completes)
    #[serde(default)]
    pub board_name: Option<String>,
    /// Category keys this identity received, including keys delivered by an
    /// invite link rather than by an owner-signed blob.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category_keys: Vec<(MessageId, [u8; 32])>,
    /// Board-level secrets (version, key). Without them a private board's
    /// name and posts stay encrypted after a delegate loss.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub board_secrets: Vec<(u32, [u8; 32])>,
    /// Version of the board secret currently in use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_board_secret: Option<u32>,
    /// Local root profile this board's key belongs to, when the exporter knew
    /// it. Older exports omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// Display name of that root profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// Root profile key. It is the key `signing_key` was derived from on a
    /// private board, or the same key on a public board.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_signing_key: Option<ForaSigningKey>,
}

impl IdentityExport {
    /// Encode as an armored string with header/footer and line wrapping.
    pub fn to_armored_string(&self) -> String {
        let mut data = Vec::new();
        ciborium::ser::into_writer(self, &mut data).expect("Serialization should not fail");
        let encoded = bs58::encode(data).into_string();

        let mut result = String::new();
        result.push_str(ARMOR_BEGIN);
        result.push('\n');
        for chunk in encoded.as_bytes().chunks(LINE_WIDTH) {
            result.push_str(std::str::from_utf8(chunk).unwrap());
            result.push('\n');
        }
        result.push_str(ARMOR_END);
        result
    }

    /// Decode from an armored string, stripping header/footer and whitespace.
    pub fn from_armored_string(s: &str) -> Result<Self, String> {
        // Strip armor markers and whitespace
        let payload: String = s
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty() && !line.starts_with("-----"))
            .collect();

        if payload.is_empty() {
            return Err("Empty identity token".to_string());
        }

        let decoded = bs58::decode(&payload)
            .into_vec()
            .map_err(|e| format!("Base58 decode error: {}", e))?;
        let export: Self = crate::cbor_de::decode_slice(&decoded[..])
            .map_err(|e| format!("Deserialization error: {}", e))?;

        // Validate that the signing key matches the authorized member's verifying key
        if export.signing_key.verifying_key() != export.authorized_member.member.member_vk {
            return Err(
                "Signing key does not match the authorized member's verifying key".to_string(),
            );
        }

        // Validate invite chain signatures where possible.
        export.validate_invite_chain()?;

        Ok(export)
    }

    /// Validate that invite chain signatures are internally consistent.
    /// We verify each member's signature against its inviter's verifying key set
    /// whenever the inviter's full verifying key set is present in the bundle
    /// (chain members, self-signed records, or an exported owner signing key).
    fn validate_invite_chain(&self) -> Result<(), String> {
        let owner_id = MemberId::from(&self.board_owner);
        if self.authorized_member.member.owner_member_id != owner_id {
            return Err("Authorized member belongs to a different board".to_string());
        }

        // Build a lookup of known members by MemberId -> VerifyingKeySet
        let mut vk_by_id: std::collections::HashMap<MemberId, VerifyingKeySet> =
            std::collections::HashMap::new();
        if let Some(owner_sk) = &self.owner_signing_key {
            let owner_vk = owner_sk.verifying_key();
            if MemberId::from(&owner_vk) == owner_id {
                vk_by_id.insert(owner_id, owner_vk);
            }
        }
        vk_by_id.insert(
            self.authorized_member.member.id(),
            self.authorized_member.member.member_vk.clone(),
        );
        for chain_member in &self.invite_chain {
            if chain_member.member.owner_member_id != owner_id {
                return Err("Invite chain member belongs to a different board".to_string());
            }
            vk_by_id.insert(
                chain_member.member.id(),
                chain_member.member.member_vk.clone(),
            );
        }

        // Verify the main member's signature when the inviter's key set is available
        let inviter_id = self.authorized_member.member.invited_by;
        if let Some(inviter_vk) = vk_by_id.get(&inviter_id) {
            self.authorized_member
                .verify_signature(inviter_vk)
                .map_err(|e| format!("Invalid authorized_member signature: {}", e))?;
        }

        // Verify each chain member's signature when its inviter's key set is available
        for chain_member in &self.invite_chain {
            let inviter_id = chain_member.member.invited_by;
            if let Some(inviter_vk) = vk_by_id.get(&inviter_id) {
                chain_member
                    .verify_signature(inviter_vk)
                    .map_err(|e| format!("Invalid invite chain signature: {}", e))?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_state::member::Member;
    use crate::board_state::member_info::MemberInfo;
    use crate::board_state::privacy::SealedBytes;
    use crate::crypto::{REQUIRED_DEFAULT, SIGNING_DOMAIN_BOARD};
    use rand::RngCore;

    fn random_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    #[test]
    fn test_roundtrip_armored() {
        let owner_sk = random_sk();
        let owner_ksid = owner_sk.key_set_id();
        let owner_id = owner_sk.member_id();

        let member_sk = random_sk();
        let member_vk = member_sk.verifying_key();

        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk,
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_sk);

        let export = IdentityExport {
            board_owner: owner_ksid,
            signing_key: member_sk,
            owner_signing_key: None,
            authorized_member,
            invite_chain: vec![],
            member_info: None,
            board_name: None,
            category_keys: vec![],
            board_secrets: Vec::new(),
            current_board_secret: None,
            profile_id: None,
            profile_name: None,
            profile_signing_key: None,
        };

        let armored = export.to_armored_string();

        // Verify format
        assert!(armored.starts_with(ARMOR_BEGIN));
        assert!(armored.trim_end().ends_with(ARMOR_END));

        // Verify all lines are within width limit
        for line in armored.lines() {
            if !line.starts_with("-----") {
                assert!(line.len() <= LINE_WIDTH, "Line too long: {}", line.len());
            }
        }

        // Roundtrip
        let decoded = IdentityExport::from_armored_string(&armored).unwrap();
        assert_eq!(
            decoded.board_owner.as_bytes(),
            export.board_owner.as_bytes()
        );
        assert_eq!(
            decoded.signing_key.to_bytes(),
            export.signing_key.to_bytes()
        );
        assert_eq!(decoded.authorized_member, export.authorized_member);
        assert_eq!(decoded.invite_chain.len(), 0);
        assert!(decoded.member_info.is_none());
        assert!(decoded.board_name.is_none());
    }

    #[test]
    fn test_rejects_mismatched_key() {
        let owner_sk = random_sk();
        let owner_ksid = owner_sk.key_set_id();
        let owner_id = owner_sk.member_id();

        let member_sk = random_sk();
        let wrong_sk = random_sk();
        let member_vk = member_sk.verifying_key();

        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk,
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_sk);

        // Use the wrong signing key
        let export = IdentityExport {
            board_owner: owner_ksid,
            signing_key: wrong_sk,
            owner_signing_key: None,
            authorized_member,
            invite_chain: vec![],
            member_info: None,
            board_name: None,
            category_keys: vec![],
            board_secrets: Vec::new(),
            current_board_secret: None,
            profile_id: None,
            profile_name: None,
            profile_signing_key: None,
        };

        let armored = export.to_armored_string();
        let result = IdentityExport::from_armored_string(&armored);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("does not match"));
    }

    #[test]
    fn test_roundtrip_with_invite_chain_and_member_info() {
        let owner_sk = random_sk();
        let owner_ksid = owner_sk.key_set_id();
        let owner_id = owner_sk.member_id();

        // Create a chain: owner -> member_a -> member_b
        let member_a_sk = random_sk();
        let member_a = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member_a_sk.verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let auth_member_a = AuthorizedMember::new(member_a, &owner_sk);

        let member_b_sk = random_sk();
        let member_b = Member {
            owner_member_id: owner_id,
            invited_by: member_a_sk.member_id(),
            member_vk: member_b_sk.verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let auth_member_b = AuthorizedMember::new(member_b, &member_a_sk);

        // Create member info with a nickname
        let member_info = MemberInfo {
            member_id: member_b_sk.member_id(),
            version: 1,
            preferred_nickname: SealedBytes::public("TestUser".as_bytes().to_vec()),
        };
        let auth_member_info = AuthorizedMemberInfo::new_with_member_key(member_info, &member_b_sk);

        let export = IdentityExport {
            board_owner: owner_ksid,
            signing_key: member_b_sk.clone(),
            owner_signing_key: None,
            authorized_member: auth_member_b.clone(),
            invite_chain: vec![auth_member_a.clone()],
            member_info: Some(auth_member_info.clone()),
            board_name: Some("Test Board".to_string()),
            category_keys: vec![],
            board_secrets: Vec::new(),
            current_board_secret: None,
            profile_id: None,
            profile_name: None,
            profile_signing_key: None,
        };

        let armored = export.to_armored_string();
        let decoded = IdentityExport::from_armored_string(&armored).unwrap();

        // Verify all fields survive roundtrip
        assert_eq!(decoded.invite_chain.len(), 1);
        assert_eq!(decoded.invite_chain[0], auth_member_a);
        assert_eq!(decoded.authorized_member, auth_member_b);
        assert!(decoded.member_info.is_some());
        assert_eq!(
            decoded
                .member_info
                .unwrap()
                .member_info
                .preferred_nickname
                .to_string_lossy(),
            "TestUser"
        );
        assert_eq!(decoded.board_name.as_deref(), Some("Test Board"));
    }

    #[test]
    fn test_imported_key_can_sign() {
        let owner_sk = random_sk();
        let owner_ksid = owner_sk.key_set_id();
        let owner_id = owner_sk.member_id();

        let member_sk = random_sk();
        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member_sk.verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_sk);

        let export = IdentityExport {
            board_owner: owner_ksid,
            signing_key: member_sk,
            owner_signing_key: None,
            authorized_member,
            invite_chain: vec![],
            member_info: None,
            board_name: None,
            category_keys: vec![],
            board_secrets: Vec::new(),
            current_board_secret: None,
            profile_id: None,
            profile_name: None,
            profile_signing_key: None,
        };

        let armored = export.to_armored_string();
        let decoded = IdentityExport::from_armored_string(&armored).unwrap();

        // Verify the imported key can produce valid hybrid PQ signatures
        let message = b"test message";
        let signature =
            decoded
                .signing_key
                .sign_raw(SIGNING_DOMAIN_BOARD, message, REQUIRED_DEFAULT);
        assert!(decoded
            .authorized_member
            .member
            .member_vk
            .verify_exact(REQUIRED_DEFAULT, SIGNING_DOMAIN_BOARD, message, &signature)
            .is_ok());
    }

    #[test]
    fn test_rejects_empty_token() {
        let result = IdentityExport::from_armored_string("");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Empty"));

        let result = IdentityExport::from_armored_string(
            "-----BEGIN FORA IDENTITY-----\n-----END FORA IDENTITY-----",
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Empty"));
    }

    #[test]
    fn test_handles_whitespace_and_formatting() {
        let owner_sk = random_sk();
        let owner_ksid = owner_sk.key_set_id();
        let owner_id = owner_sk.member_id();

        let member_sk = random_sk();
        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member_sk.verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_sk);

        let export = IdentityExport {
            board_owner: owner_ksid,
            signing_key: member_sk,
            owner_signing_key: None,
            authorized_member,
            invite_chain: vec![],
            member_info: None,
            board_name: None,
            category_keys: vec![],
            board_secrets: Vec::new(),
            current_board_secret: None,
            profile_id: None,
            profile_name: None,
            profile_signing_key: None,
        };

        let armored = export.to_armored_string();

        // Add extra whitespace and blank lines (simulating copy-paste issues)
        let messy = format!("\n  {}  \n\n", armored.replace('\n', "\n  "));
        let decoded = IdentityExport::from_armored_string(&messy).unwrap();
        assert_eq!(
            decoded.signing_key.to_bytes(),
            export.signing_key.to_bytes()
        );
    }

    #[test]
    fn test_backward_compat_no_board_name() {
        // Simulate a token exported from an older version that doesn't include board_name.
        // CBOR map without the board_name field should decode with board_name = None.
        let owner_sk = random_sk();
        let owner_ksid = owner_sk.key_set_id();
        let owner_id = owner_sk.member_id();

        let member_sk = random_sk();
        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member_sk.verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_sk);

        // Manually build a CBOR-serializable struct without board_name
        #[derive(Serialize)]
        struct OldExport {
            board_owner: KeySetId,
            signing_key: ForaSigningKey,
            authorized_member: AuthorizedMember,
            invite_chain: Vec<AuthorizedMember>,
            member_info: Option<AuthorizedMemberInfo>,
        }
        let old = OldExport {
            board_owner: owner_ksid,
            signing_key: member_sk,
            authorized_member,
            invite_chain: vec![],
            member_info: None,
        };
        let mut data = Vec::new();
        ciborium::ser::into_writer(&old, &mut data).unwrap();
        let encoded = bs58::encode(&data).into_string();
        let armored = format!("{}\n{}\n{}", ARMOR_BEGIN, encoded, ARMOR_END);

        let decoded = IdentityExport::from_armored_string(&armored).unwrap();
        assert!(decoded.board_name.is_none());
        assert!(decoded.profile_id.is_none());
        assert!(decoded.profile_name.is_none());
        assert!(decoded.profile_signing_key.is_none());
    }

    /// A derived board carries its root profile: the member key stays the
    /// board key and the profile key travels separately.
    #[test]
    fn test_roundtrip_with_root_profile() {
        let owner_sk = random_sk();
        let owner_ksid = owner_sk.key_set_id();
        let owner_id = owner_sk.member_id();
        let profile_sk = random_sk();
        let board_sk = ForaSigningKey::from_bytes(&blake3::derive_key(
            "test-only",
            &[profile_sk.to_bytes().as_slice(), owner_ksid.as_bytes()].concat(),
        ));

        let member = Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: board_sk.verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let authorized_member = AuthorizedMember::new(member, &owner_sk);

        let export = IdentityExport {
            board_owner: owner_ksid,
            signing_key: board_sk.clone(),
            owner_signing_key: Some(owner_sk.clone()),
            authorized_member,
            invite_chain: vec![],
            member_info: None,
            board_name: Some("Private board".to_string()),
            category_keys: vec![],
            board_secrets: Vec::new(),
            current_board_secret: None,
            profile_id: Some("profile-id".to_string()),
            profile_name: Some("Root profile".to_string()),
            profile_signing_key: Some(profile_sk.clone()),
        };

        let decoded = IdentityExport::from_armored_string(&export.to_armored_string()).unwrap();
        assert_eq!(decoded.profile_id.as_deref(), Some("profile-id"));
        assert_eq!(decoded.profile_name.as_deref(), Some("Root profile"));
        assert_eq!(
            decoded
                .profile_signing_key
                .as_ref()
                .map(|key| key.to_bytes()),
            Some(profile_sk.to_bytes())
        );
        assert_eq!(
            decoded.signing_key.to_bytes(),
            board_sk.to_bytes(),
            "the board key is not replaced by the root key"
        );
        assert_eq!(
            decoded
                .owner_signing_key
                .as_ref()
                .map(|key| key.to_bytes()),
            Some(owner_sk.to_bytes())
        );
    }
}
