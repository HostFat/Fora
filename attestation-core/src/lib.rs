//! Voluntary cross-identity cryptographic attestations (`fora-attestation-contract`
//! + portable verifiable tokens).
//!
//! Supports two cryptographically verifiable attestation kinds:
//! 1. **Mutual Identity Link**: dual cross-signature proving the same person
//!    controls Identity A on Forum A and Identity B on Forum B (impossible to
//!    forge without holding both private keys).
//! 2. **Portable Role / Reputation Attestation**: signed statement linking a
//!    member's key to their role & activity stats on a source forum.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL_VERSION: u16 = 1;
pub const IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-identity";
pub const LINK_SIG_DOMAIN_A: &[u8] = b"fora-v1-attest-link-a";
pub const LINK_SIG_DOMAIN_B: &[u8] = b"fora-v1-attest-link-b";
pub const ROLE_SIG_DOMAIN: &[u8] = b"fora-v1-attest-role";
pub const RECORD_SIG_DOMAIN: &[u8] = b"fora-v1-attest-record";

pub const MAX_ATTESTATIONS_PER_MEMBER: usize = 8;
pub const MAX_TOTAL_RECORDS: usize = 512;
pub const MAX_ATTESTATION_STATE_BYTES: usize = 512 * 1024;
pub const MAX_LABEL_BYTES: usize = 80;
pub const MAX_PORTABLE_TOKEN_BYTES: usize = 16 * 1024;

pub fn identity_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(IDENTITY_KEY_DOMAIN, keys).expect("static domain")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationParametersV1 {
    pub protocol_version: u16,
    pub board_owner: [u8; 32],
}

impl AttestationParametersV1 {
    pub fn new(board_owner: [u8; 32]) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            board_owner,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported attestation protocol version {}",
                self.protocol_version
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestedRoleV1 {
    Owner,
    Admin,
    Member,
}

impl AttestedRoleV1 {
    pub fn label(self) -> &'static str {
        match self {
            Self::Owner => "Owner",
            Self::Admin => "Admin",
            Self::Member => "Member",
        }
    }
}

#[derive(Serialize)]
struct MutualLinkToSign<'a> {
    board_a: [u8; 32],
    board_a_name: &'a str,
    member_a: [u8; 32],
    label_a: &'a str,
    board_b: [u8; 32],
    board_b_name: &'a str,
    member_b: [u8; 32],
    label_b: &'a str,
    issued_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutualIdentityLinkV1 {
    pub board_a: [u8; 32],
    pub board_a_name: String,
    pub member_a_keys: VerifyingKeySet,
    pub label_a: String,
    pub board_b: [u8; 32],
    pub board_b_name: String,
    pub member_b_keys: VerifyingKeySet,
    pub label_b: String,
    pub issued_at_ms: i64,
    pub sig_a: SignatureSet,
    pub sig_b: SignatureSet,
}

impl MutualIdentityLinkV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        board_a: [u8; 32],
        board_a_name: String,
        member_a_keys: VerifyingKeySet,
        member_a_sk: &SigningKeySet,
        label_a: String,
        board_b: [u8; 32],
        board_b_name: String,
        member_b_keys: VerifyingKeySet,
        member_b_sk: &SigningKeySet,
        label_b: String,
        issued_at_ms: i64,
    ) -> Result<Self, String> {
        let member_a = identity_key_set_id(&member_a_keys);
        let member_b = identity_key_set_id(&member_b_keys);
        let board_a_name = truncate_utf8(&board_a_name, MAX_LABEL_BYTES);
        let board_b_name = truncate_utf8(&board_b_name, MAX_LABEL_BYTES);
        let label_a = truncate_utf8(&label_a, MAX_LABEL_BYTES);
        let label_b = truncate_utf8(&label_b, MAX_LABEL_BYTES);
        let to_sign = MutualLinkToSign {
            board_a,
            board_a_name: &board_a_name,
            member_a,
            label_a: &label_a,
            board_b,
            board_b_name: &board_b_name,
            member_b,
            label_b: &label_b,
            issued_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let sig_a = member_a_sk
            .sign(LINK_SIG_DOMAIN_A, &msg)
            .map_err(|e| format!("link sig_a failed: {e:?}"))?;
        let sig_b = member_b_sk
            .sign(LINK_SIG_DOMAIN_B, &msg)
            .map_err(|e| format!("link sig_b failed: {e:?}"))?;
        let link = Self {
            board_a,
            board_a_name,
            member_a_keys,
            label_a,
            board_b,
            board_b_name,
            member_b_keys,
            label_b,
            issued_at_ms,
            sig_a,
            sig_b,
        };
        link.verify()?;
        Ok(link)
    }

    pub fn member_a_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.member_a_keys)
    }

    pub fn member_b_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.member_b_keys)
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.board_a_name.len() > MAX_LABEL_BYTES
            || self.board_b_name.len() > MAX_LABEL_BYTES
            || self.label_a.len() > MAX_LABEL_BYTES
            || self.label_b.len() > MAX_LABEL_BYTES
        {
            return Err("attestation label exceeds length cap".to_string());
        }
        let member_a = self.member_a_id();
        let member_b = self.member_b_id();
        if self.board_a == self.board_b && member_a == member_b {
            return Err("cannot link an identity to itself on the same forum".to_string());
        }
        let to_sign = MutualLinkToSign {
            board_a: self.board_a,
            board_a_name: &self.board_a_name,
            member_a,
            label_a: &self.label_a,
            board_b: self.board_b,
            board_b_name: &self.board_b_name,
            member_b,
            label_b: &self.label_b,
            issued_at_ms: self.issued_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.member_a_keys
            .verify_exact(HYBRID_DEFAULT, LINK_SIG_DOMAIN_A, &msg, &self.sig_a)
            .map_err(|e| format!("invalid identity A signature: {e:?}"))?;
        self.member_b_keys
            .verify_exact(HYBRID_DEFAULT, LINK_SIG_DOMAIN_B, &msg, &self.sig_b)
            .map_err(|e| format!("invalid identity B signature: {e:?}"))?;
        Ok(())
    }
}

#[derive(Serialize)]
struct RoleReputationToSign<'a> {
    source_board: [u8; 32],
    source_board_name: &'a str,
    member_id: [u8; 32],
    member_label: &'a str,
    role: AttestedRoleV1,
    topic_count: u32,
    reply_count: u32,
    issued_at_ms: i64,
    issuer_id: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleReputationAttestationV1 {
    pub source_board: [u8; 32],
    pub source_board_name: String,
    pub member_id: [u8; 32],
    pub member_label: String,
    pub role: AttestedRoleV1,
    pub topic_count: u32,
    pub reply_count: u32,
    pub issued_at_ms: i64,
    pub issuer_keys: VerifyingKeySet,
    pub issuer_sig: SignatureSet,
}

impl RoleReputationAttestationV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        source_board: [u8; 32],
        source_board_name: String,
        member_id: [u8; 32],
        member_label: String,
        role: AttestedRoleV1,
        topic_count: u32,
        reply_count: u32,
        issued_at_ms: i64,
        issuer_keys: VerifyingKeySet,
        issuer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let source_board_name = truncate_utf8(&source_board_name, MAX_LABEL_BYTES);
        let member_label = truncate_utf8(&member_label, MAX_LABEL_BYTES);
        let issuer_id = identity_key_set_id(&issuer_keys);
        let to_sign = RoleReputationToSign {
            source_board,
            source_board_name: &source_board_name,
            member_id,
            member_label: &member_label,
            role,
            topic_count,
            reply_count,
            issued_at_ms,
            issuer_id,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let issuer_sig = issuer_sk
            .sign(ROLE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("role attestation sign failed: {e:?}"))?;
        let att = Self {
            source_board,
            source_board_name,
            member_id,
            member_label,
            role,
            topic_count,
            reply_count,
            issued_at_ms,
            issuer_keys,
            issuer_sig,
        };
        att.verify()?;
        Ok(att)
    }

    pub fn issuer_id(&self) -> [u8; 32] {
        identity_key_set_id(&self.issuer_keys)
    }

    /// True if signed directly by the source forum's founding owner key.
    pub fn is_board_owner_signed(&self) -> bool {
        self.issuer_id() == self.source_board
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.source_board_name.len() > MAX_LABEL_BYTES
            || self.member_label.len() > MAX_LABEL_BYTES
        {
            return Err("role attestation label exceeds length cap".to_string());
        }
        let issuer_id = self.issuer_id();
        // Self-signed reputation statements or founding-owner-issued statements are valid.
        if issuer_id != self.member_id && issuer_id != self.source_board {
            return Err("role attestation issuer must be member or source forum owner".to_string());
        }
        let to_sign = RoleReputationToSign {
            source_board: self.source_board,
            source_board_name: &self.source_board_name,
            member_id: self.member_id,
            member_label: &self.member_label,
            role: self.role,
            topic_count: self.topic_count,
            reply_count: self.reply_count,
            issued_at_ms: self.issued_at_ms,
            issuer_id,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.issuer_keys
            .verify_exact(HYBRID_DEFAULT, ROLE_SIG_DOMAIN, &msg, &self.issuer_sig)
            .map_err(|e| format!("invalid role attestation signature: {e:?}"))?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttestationPayloadV1 {
    MutualLink(Box<MutualIdentityLinkV1>),
    RoleReputation(Box<RoleReputationAttestationV1>),
}

impl AttestationPayloadV1 {
    pub fn verify(&self) -> Result<(), String> {
        match self {
            Self::MutualLink(link) => link.verify(),
            Self::RoleReputation(rep) => rep.verify(),
        }
    }

    pub fn deterministic_id(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        ciborium::ser::into_writer(self, &mut buf).expect("payload serializes");
        *blake3::hash(&buf).as_bytes()
    }

    pub fn involves_member(&self, member_id: [u8; 32]) -> bool {
        match self {
            Self::MutualLink(link) => {
                link.member_a_id() == member_id || link.member_b_id() == member_id
            }
            Self::RoleReputation(rep) => rep.member_id == member_id,
        }
    }
}

/// Encode a verified payload as a portable copy/paste token (`[fora-attest:...]`).
pub fn encode_portable_token(payload: &AttestationPayloadV1) -> Result<String, String> {
    payload.verify()?;
    let mut cbor = Vec::new();
    ciborium::ser::into_writer(payload, &mut cbor).map_err(|e| e.to_string())?;
    let b64 = URL_SAFE_NO_PAD.encode(&cbor);
    if b64.len() > MAX_PORTABLE_TOKEN_BYTES {
        return Err("portable attestation token too large".to_string());
    }
    Ok(format!("[fora-attest:{b64}]"))
}

/// Decode and cryptographically verify a portable attestation token (`[fora-attest:...]` or raw base64).
pub fn decode_and_verify_portable_token(raw: &str) -> Result<AttestationPayloadV1, String> {
    let trimmed = raw.trim();
    let b64 = trimmed
        .strip_prefix("[fora-attest:")
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if b64.is_empty() || b64.len() > MAX_PORTABLE_TOKEN_BYTES {
        return Err("invalid portable attestation token size".to_string());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| format!("invalid attestation base64: {e}"))?;
    let payload: AttestationPayloadV1 = ciborium::de::from_reader(&bytes[..])
        .map_err(|e| format!("invalid attestation CBOR: {e}"))?;
    payload.verify()?;
    Ok(payload)
}

#[derive(Serialize)]
struct AttestationRecordToSign<'a> {
    board_owner: [u8; 32],
    subject_member_id: [u8; 32],
    attestation_id: [u8; 32],
    payload: &'a Option<AttestationPayloadV1>,
    revision: u64,
    updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRecordV1 {
    pub subject_member_id: [u8; 32],
    pub attestation_id: [u8; 32],
    pub subject_keys: VerifyingKeySet,
    /// `None` represents a signed revocation tombstone.
    pub payload: Option<AttestationPayloadV1>,
    pub revision: u64,
    pub updated_at_ms: i64,
    pub signature: SignatureSet,
}

impl AttestationRecordV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        params: &AttestationParametersV1,
        attestation_id: [u8; 32],
        payload: Option<AttestationPayloadV1>,
        subject_keys: VerifyingKeySet,
        subject_sk: &SigningKeySet,
        revision: u64,
        updated_at_ms: i64,
    ) -> Result<Self, String> {
        let subject_member_id = identity_key_set_id(&subject_keys);
        let to_sign = AttestationRecordToSign {
            board_owner: params.board_owner,
            subject_member_id,
            attestation_id,
            payload: &payload,
            revision,
            updated_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let signature = subject_sk
            .sign(RECORD_SIG_DOMAIN, &msg)
            .map_err(|e| format!("attestation record sign failed: {e:?}"))?;
        let rec = Self {
            subject_member_id,
            attestation_id,
            subject_keys,
            payload,
            revision,
            updated_at_ms,
            signature,
        };
        rec.verify(params)?;
        Ok(rec)
    }

    pub fn verify(&self, params: &AttestationParametersV1) -> Result<(), String> {
        params.verify()?;
        if identity_key_set_id(&self.subject_keys) != self.subject_member_id {
            return Err("subject keys mismatch".to_string());
        }
        if let Some(ref payload) = self.payload {
            payload.verify()?;
            if payload.deterministic_id() != self.attestation_id {
                return Err("attestation_id does not match payload hash".to_string());
            }
            if !payload.involves_member(self.subject_member_id) {
                return Err("attestation payload does not involve subject member".to_string());
            }
        }
        let to_sign = AttestationRecordToSign {
            board_owner: params.board_owner,
            subject_member_id: self.subject_member_id,
            attestation_id: self.attestation_id,
            payload: &self.payload,
            revision: self.revision,
            updated_at_ms: self.updated_at_ms,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        self.subject_keys
            .verify_exact(HYBRID_DEFAULT, RECORD_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid attestation record signature: {e:?}"))?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationDeltaV1 {
    pub records: Vec<AttestationRecordV1>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationStateV1 {
    pub records: Vec<AttestationRecordV1>,
}

impl AttestationStateV1 {
    pub fn verify(&self, params: &AttestationParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.records.len() > MAX_TOTAL_RECORDS {
            return Err("too many attestation records".to_string());
        }
        let mut seen = BTreeMap::new();
        for rec in &self.records {
            rec.verify(params)?;
            let key = (rec.subject_member_id, rec.attestation_id);
            if seen.insert(key, ()).is_some() {
                return Err("duplicate attestation key in state".to_string());
            }
        }
        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        params: &AttestationParametersV1,
        delta: &AttestationDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        let mut map: BTreeMap<([u8; 32], [u8; 32]), AttestationRecordV1> = self
            .records
            .drain(..)
            .map(|r| ((r.subject_member_id, r.attestation_id), r))
            .collect();
        for rec in &delta.records {
            rec.verify(params)?;
            let key = (rec.subject_member_id, rec.attestation_id);
            let replace = match map.get(&key) {
                None => true,
                Some(cur) => {
                    (rec.revision, rec.updated_at_ms, rec.payload.is_none())
                        > (cur.revision, cur.updated_at_ms, cur.payload.is_none())
                }
            };
            if replace {
                map.insert(key, rec.clone());
            }
        }
        // Per-member deterministic cap: keep newest MAX_ATTESTATIONS_PER_MEMBER records per member.
        let mut by_member: BTreeMap<[u8; 32], Vec<AttestationRecordV1>> = BTreeMap::new();
        for rec in map.into_values() {
            by_member
                .entry(rec.subject_member_id)
                .or_default()
                .push(rec);
        }
        let mut all = Vec::new();
        for (_, mut list) in by_member {
            list.sort_by(|a, b| {
                b.updated_at_ms
                    .cmp(&a.updated_at_ms)
                    .then_with(|| b.revision.cmp(&a.revision))
                    .then_with(|| a.attestation_id.cmp(&b.attestation_id))
            });
            list.truncate(MAX_ATTESTATIONS_PER_MEMBER);
            all.extend(list);
        }
        all.sort_by(|a, b| {
            b.updated_at_ms
                .cmp(&a.updated_at_ms)
                .then_with(|| a.subject_member_id.cmp(&b.subject_member_id))
                .then_with(|| a.attestation_id.cmp(&b.attestation_id))
        });
        all.truncate(MAX_TOTAL_RECORDS);
        // Canonical sort order so merge(a,b) == merge(b,a).
        all.sort_by_key(|r| (r.subject_member_id, r.attestation_id));
        self.records = all;
        Ok(())
    }

    pub fn merge_state(
        &mut self,
        params: &AttestationParametersV1,
        other: &Self,
    ) -> Result<(), String> {
        other.verify(params)?;
        self.apply_delta(
            params,
            &AttestationDeltaV1 {
                records: other.records.clone(),
            },
        )
    }

    pub fn active_for_member(&self, member_id: [u8; 32]) -> Vec<&AttestationRecordV1> {
        self.records
            .iter()
            .filter(|r| r.subject_member_id == member_id && r.payload.is_some())
            .collect()
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in s.trim().chars() {
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_link_portable_token_and_revocation_merge_commutatively() {
        let sk_a = SigningKeySet::from_seed(&[0x11; 32], HYBRID_DEFAULT).unwrap();
        let vk_a = sk_a.verifying_keys();
        let sk_b = SigningKeySet::from_seed(&[0x22; 32], HYBRID_DEFAULT).unwrap();
        let vk_b = sk_b.verifying_keys();

        let link = MutualIdentityLinkV1::sign(
            [0xAA; 32],
            "Forum A".into(),
            vk_a.clone(),
            &sk_a,
            "AliceA".into(),
            [0xBB; 32],
            "Forum B".into(),
            vk_b.clone(),
            &sk_b,
            "AliceB".into(),
            1_700_000_000_000,
        )
        .unwrap();
        let payload = AttestationPayloadV1::MutualLink(Box::new(link));
        let token = encode_portable_token(&payload).unwrap();
        let decoded = decode_and_verify_portable_token(&token).unwrap();
        assert_eq!(decoded, payload);

        let params = AttestationParametersV1::new([0xBB; 32]);
        let att_id = payload.deterministic_id();
        let pin = AttestationRecordV1::sign(
            &params,
            att_id,
            Some(payload),
            vk_b.clone(),
            &sk_b,
            1,
            1_700_000_000_100,
        )
        .unwrap();
        let revoke = AttestationRecordV1::sign(
            &params,
            att_id,
            None,
            vk_b.clone(),
            &sk_b,
            2,
            1_700_000_000_200,
        )
        .unwrap();

        let mut s1 = AttestationStateV1::default();
        s1.apply_delta(&params, &AttestationDeltaV1 { records: vec![pin.clone()] })
            .unwrap();
        let mut s2 = AttestationStateV1::default();
        s2.apply_delta(&params, &AttestationDeltaV1 { records: vec![revoke.clone()] })
            .unwrap();

        let mut ab = s1.clone();
        ab.merge_state(&params, &s2).unwrap();
        let mut ba = s2.clone();
        ba.merge_state(&params, &s1).unwrap();
        assert_eq!(ab, ba);
        assert!(ab.active_for_member(identity_key_set_id(&vk_b)).is_empty());
    }
}
