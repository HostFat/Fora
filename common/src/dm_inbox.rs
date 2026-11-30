//! Personal per-member DM inbox contract state.
//!
//! Kept completely outside the board contract (`0 bytes` added to the board):
//! each member's public verifying key defines a deterministic personal inbox
//! contract where other members can deposit ECIES-encrypted DM invite tokens
//! (~250 bytes). Actual DM messages live in separate 1:1 `plaza-dm` contracts.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const DM_INBOX_PROTOCOL_VERSION: u16 = 1;
pub const MAX_DM_INBOX_ENTRIES: usize = 64;
pub const MAX_DM_INBOX_DISMISSED: usize = 256;
pub const MAX_DM_INBOX_CIPHERTEXT_BYTES: usize = 2048;

const ENTRY_SIGN_DOMAIN: &[u8] = b"plaza-dm-inbox-entry-v1\0";
const DISMISS_SIGN_DOMAIN: &[u8] = b"plaza-dm-inbox-dismiss-v1\0";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxParametersV1 {
    pub protocol_version: u16,
    pub recipient_vk: VerifyingKey,
}

impl DmInboxParametersV1 {
    pub fn new(recipient_vk: VerifyingKey) -> Self {
        Self {
            protocol_version: DM_INBOX_PROTOCOL_VERSION,
            recipient_vk,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != DM_INBOX_PROTOCOL_VERSION {
            return Err(format!(
                "unsupported dm inbox protocol version {}",
                self.protocol_version
            ));
        }
        Ok(())
    }
}

/// Decrypted payload inside `DmInboxEntryV1::ciphertext`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxPayloadV1 {
    pub contract_id: [u8; 32],
    pub token: [u8; 32],
    pub key_version: u32,
    pub key: [u8; 32],
    pub board_owner: VerifyingKey,
    pub sender_nickname: String,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxEntryV1 {
    pub id: [u8; 32],
    pub sender_vk: VerifyingKey,
    pub created_at: i64,
    pub ephemeral_pk: [u8; 32],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub signature: Signature,
}

impl DmInboxEntryV1 {
    fn sign_bytes(
        recipient_vk: &VerifyingKey,
        id: &[u8; 32],
        sender_vk: &VerifyingKey,
        created_at: i64,
        ephemeral_pk: &[u8; 32],
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            ENTRY_SIGN_DOMAIN.len() + 32 + 32 + 32 + 8 + 32 + 12 + ciphertext.len(),
        );
        buf.extend_from_slice(ENTRY_SIGN_DOMAIN);
        buf.extend_from_slice(recipient_vk.as_bytes());
        buf.extend_from_slice(id);
        buf.extend_from_slice(sender_vk.as_bytes());
        buf.extend_from_slice(&created_at.to_le_bytes());
        buf.extend_from_slice(ephemeral_pk);
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(ciphertext);
        buf
    }

    pub fn new(
        recipient_vk: &VerifyingKey,
        id: [u8; 32],
        sender_sk: &SigningKey,
        created_at: i64,
        ephemeral_pk: [u8; 32],
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    ) -> Self {
        let sender_vk = sender_sk.verifying_key();
        let msg = Self::sign_bytes(
            recipient_vk,
            &id,
            &sender_vk,
            created_at,
            &ephemeral_pk,
            &nonce,
            &ciphertext,
        );
        let signature = sender_sk.sign(&msg);
        Self {
            id,
            sender_vk,
            created_at,
            ephemeral_pk,
            nonce,
            ciphertext,
            signature,
        }
    }

    pub fn verify(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_DM_INBOX_CIPHERTEXT_BYTES {
            return Err("dm inbox entry ciphertext size out of range".to_string());
        }
        let msg = Self::sign_bytes(
            &params.recipient_vk,
            &self.id,
            &self.sender_vk,
            self.created_at,
            &self.ephemeral_pk,
            &self.nonce,
            &self.ciphertext,
        );
        self.sender_vk
            .verify(&msg, &self.signature)
            .map_err(|e| format!("invalid dm inbox entry signature: {e}"))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxDismissalV1 {
    pub entry_id: [u8; 32],
    pub dismissed_at: i64,
    pub signature: Signature,
}

impl DmInboxDismissalV1 {
    fn sign_bytes(entry_id: &[u8; 32], dismissed_at: i64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(DISMISS_SIGN_DOMAIN.len() + 32 + 8);
        buf.extend_from_slice(DISMISS_SIGN_DOMAIN);
        buf.extend_from_slice(entry_id);
        buf.extend_from_slice(&dismissed_at.to_le_bytes());
        buf
    }

    pub fn new(entry_id: [u8; 32], dismissed_at: i64, recipient_sk: &SigningKey) -> Self {
        let msg = Self::sign_bytes(&entry_id, dismissed_at);
        let signature = recipient_sk.sign(&msg);
        Self {
            entry_id,
            dismissed_at,
            signature,
        }
    }

    pub fn verify(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        let msg = Self::sign_bytes(&self.entry_id, self.dismissed_at);
        params
            .recipient_vk
            .verify(&msg, &self.signature)
            .map_err(|e| format!("invalid dm inbox dismissal signature: {e}"))
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DmInboxStateV1 {
    #[serde(default)]
    pub entries: Vec<DmInboxEntryV1>,
    #[serde(default)]
    pub dismissed: Vec<DmInboxDismissalV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DmInboxDeltaV1 {
    #[serde(default)]
    pub entries: Vec<DmInboxEntryV1>,
    #[serde(default)]
    pub dismissed: Vec<DmInboxDismissalV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DmInboxSummaryV1 {
    #[serde(default)]
    pub entry_ids: Vec<[u8; 32]>,
    #[serde(default)]
    pub dismissed_ids: Vec<[u8; 32]>,
}

impl DmInboxStateV1 {
    pub fn verify(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.entries.len() > MAX_DM_INBOX_ENTRIES {
            return Err("too many dm inbox entries".to_string());
        }
        if self.dismissed.len() > MAX_DM_INBOX_DISMISSED {
            return Err("too many dm inbox dismissals".to_string());
        }
        let mut seen_dismissed = HashSet::new();
        for d in &self.dismissed {
            d.verify(params)?;
            if !seen_dismissed.insert(d.entry_id) {
                return Err("duplicate dm inbox dismissal".to_string());
            }
        }
        let mut seen_entries = HashSet::new();
        for e in &self.entries {
            e.verify(params)?;
            if !seen_entries.insert(e.id) {
                return Err("duplicate dm inbox entry".to_string());
            }
            if seen_dismissed.contains(&e.id) {
                return Err("dismissed entry still present in dm inbox".to_string());
            }
        }
        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        params: &DmInboxParametersV1,
        delta: &DmInboxDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        for d in &delta.dismissed {
            d.verify(params)?;
        }
        for e in &delta.entries {
            e.verify(params)?;
        }

        let mut dismissed_ids: HashSet<[u8; 32]> =
            self.dismissed.iter().map(|d| d.entry_id).collect();
        for d in &delta.dismissed {
            if dismissed_ids.insert(d.entry_id) {
                self.dismissed.push(d.clone());
            }
        }
        self.dismissed.sort_by(|a, b| {
            b.dismissed_at
                .cmp(&a.dismissed_at)
                .then_with(|| a.entry_id.cmp(&b.entry_id))
        });
        self.dismissed.truncate(MAX_DM_INBOX_DISMISSED);
        let dismissed_set: HashSet<[u8; 32]> =
            self.dismissed.iter().map(|d| d.entry_id).collect();

        // Drop entries that have been dismissed.
        self.entries.retain(|e| !dismissed_set.contains(&e.id));

        let mut entry_ids: HashSet<[u8; 32]> = self.entries.iter().map(|e| e.id).collect();
        for e in &delta.entries {
            if !dismissed_set.contains(&e.id) && entry_ids.insert(e.id) {
                self.entries.push(e.clone());
            }
        }
        self.entries.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        self.entries.truncate(MAX_DM_INBOX_ENTRIES);
        Ok(())
    }

    pub fn summarize(&self) -> DmInboxSummaryV1 {
        DmInboxSummaryV1 {
            entry_ids: self.entries.iter().map(|e| e.id).collect(),
            dismissed_ids: self.dismissed.iter().map(|d| d.entry_id).collect(),
        }
    }

    pub fn delta(&self, summary: &DmInboxSummaryV1) -> Option<DmInboxDeltaV1> {
        let known_entries: HashSet<[u8; 32]> = summary.entry_ids.iter().copied().collect();
        let known_dismissed: HashSet<[u8; 32]> = summary.dismissed_ids.iter().copied().collect();
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter(|e| !known_entries.contains(&e.id) && !known_dismissed.contains(&e.id))
            .cloned()
            .collect();
        let dismissed: Vec<_> = self
            .dismissed
            .iter()
            .filter(|d| !known_dismissed.contains(&d.entry_id))
            .cloned()
            .collect();
        if entries.is_empty() && dismissed.is_empty() {
            None
        } else {
            Some(DmInboxDeltaV1 { entries, dismissed })
        }
    }
}
