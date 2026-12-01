//! Personal per-member DM inbox contract state.
//!
//! Kept completely outside the board contract (`0 bytes` added to the board):
//! each member's public verifying key defines a deterministic personal inbox
//! contract where other members can deposit ECIES-encrypted DM invite tokens
//! (~250 bytes). Actual DM messages live in separate 1:1 `plaza-dm` contracts.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const DM_INBOX_PROTOCOL_VERSION: u16 = 1;
pub const MAX_DM_INBOX_ENTRIES: usize = 64;
pub const MAX_DM_INBOX_ENTRIES_PER_SENDER: usize = 4;
pub const MAX_DM_INBOX_DISMISSED: usize = 256;
pub const MAX_DM_INBOX_CIPHERTEXT_BYTES: usize = 2048;
pub const MAX_DM_INBOX_STATE_BYTES: usize = 256 * 1024;
/// Minimum leading zero bits required on `blake3(POW_DOMAIN || ... || pow_nonce)`
/// for every `DmInboxEntryV1` (~32,768 blake3 hashes, ~5-15ms in browser WASM).
pub const DM_INBOX_POW_BITS: u8 = 15;

const ENTRY_SIGN_DOMAIN: &[u8] = b"plaza-dm-inbox-entry-v1\0";
const DISMISS_SIGN_DOMAIN: &[u8] = b"plaza-dm-inbox-dismiss-v1\0";
const POW_DOMAIN: &[u8] = b"plaza-dm-inbox-pow-v1\0";

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut count = 0u32;
    for &byte in hash {
        if byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}

/// Compute the domain-separated blake3 PoW digest for a DM inbox entry.
pub fn dm_inbox_pow_hash(
    recipient_vk: &VerifyingKey,
    sender_vk: &VerifyingKey,
    created_at: i64,
    ephemeral_pk: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    pow_nonce: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(POW_DOMAIN);
    hasher.update(recipient_vk.as_bytes());
    hasher.update(sender_vk.as_bytes());
    hasher.update(&created_at.to_le_bytes());
    hasher.update(ephemeral_pk);
    hasher.update(nonce);
    hasher.update(ciphertext);
    hasher.update(&pow_nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Deterministically grind a `pow_nonce` satisfying at least `min_bits` leading
/// zero bits on `dm_inbox_pow_hash`.
pub fn grind_pow(
    recipient_vk: &VerifyingKey,
    sender_vk: &VerifyingKey,
    created_at: i64,
    ephemeral_pk: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    min_bits: u8,
) -> u64 {
    let mut base = blake3::Hasher::new();
    base.update(POW_DOMAIN);
    base.update(recipient_vk.as_bytes());
    base.update(sender_vk.as_bytes());
    base.update(&created_at.to_le_bytes());
    base.update(ephemeral_pk);
    base.update(nonce);
    base.update(ciphertext);
    let required = u32::from(min_bits);
    let mut pow_nonce = 0u64;
    loop {
        let mut h = base.clone();
        h.update(&pow_nonce.to_le_bytes());
        let digest = *h.finalize().as_bytes();
        if leading_zero_bits(&digest) >= required {
            return pow_nonce;
        }
        pow_nonce = pow_nonce.wrapping_add(1);
    }
}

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
    #[serde(default)]
    pub pow_nonce: u64,
    pub signature: Signature,
}

impl DmInboxEntryV1 {
    #[allow(clippy::too_many_arguments)]
    fn sign_bytes(
        recipient_vk: &VerifyingKey,
        id: &[u8; 32],
        sender_vk: &VerifyingKey,
        created_at: i64,
        ephemeral_pk: &[u8; 32],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        pow_nonce: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            ENTRY_SIGN_DOMAIN.len() + 32 + 32 + 32 + 8 + 32 + 12 + ciphertext.len() + 8,
        );
        buf.extend_from_slice(ENTRY_SIGN_DOMAIN);
        buf.extend_from_slice(recipient_vk.as_bytes());
        buf.extend_from_slice(id);
        buf.extend_from_slice(sender_vk.as_bytes());
        buf.extend_from_slice(&created_at.to_le_bytes());
        buf.extend_from_slice(ephemeral_pk);
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(ciphertext);
        buf.extend_from_slice(&pow_nonce.to_le_bytes());
        buf
    }

    pub fn new(
        recipient_vk: &VerifyingKey,
        _id: [u8; 32],
        sender_sk: &SigningKey,
        created_at: i64,
        ephemeral_pk: [u8; 32],
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    ) -> Self {
        let sender_vk = sender_sk.verifying_key();
        let pow_nonce = grind_pow(
            recipient_vk,
            &sender_vk,
            created_at,
            &ephemeral_pk,
            &nonce,
            &ciphertext,
            DM_INBOX_POW_BITS,
        );
        let zero_id = [0u8; 32];
        let msg = Self::sign_bytes(
            recipient_vk,
            &zero_id,
            &sender_vk,
            created_at,
            &ephemeral_pk,
            &nonce,
            &ciphertext,
            pow_nonce,
        );
        let signature = sender_sk.sign(&msg);
        let id = *blake3::hash(&signature.to_bytes()).as_bytes();
        Self {
            id,
            sender_vk,
            created_at,
            ephemeral_pk,
            nonce,
            ciphertext,
            pow_nonce,
            signature,
        }
    }

    pub fn verify_pow(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        let digest = dm_inbox_pow_hash(
            &params.recipient_vk,
            &self.sender_vk,
            self.created_at,
            &self.ephemeral_pk,
            &self.nonce,
            &self.ciphertext,
            self.pow_nonce,
        );
        if leading_zero_bits(&digest) < u32::from(DM_INBOX_POW_BITS) {
            return Err(format!(
                "dm inbox entry proof-of-work below {DM_INBOX_POW_BITS} bits"
            ));
        }
        Ok(())
    }

    pub fn verify(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_DM_INBOX_CIPHERTEXT_BYTES {
            return Err("dm inbox entry ciphertext size out of range".to_string());
        }
        let expected_id = *blake3::hash(&self.signature.to_bytes()).as_bytes();
        if self.id != expected_id {
            return Err("dm inbox entry id does not match signature".to_string());
        }
        self.verify_pow(params)?;
        let zero_id = [0u8; 32];
        let msg = Self::sign_bytes(
            &params.recipient_vk,
            &zero_id,
            &self.sender_vk,
            self.created_at,
            &self.ephemeral_pk,
            &self.nonce,
            &self.ciphertext,
            self.pow_nonce,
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
    /// Minimum retained `(created_at, id)` when `entries` is at `MAX_DM_INBOX_ENTRIES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries_horizon: Option<(i64, [u8; 32])>,
    /// Minimum retained `(dismissed_at, entry_id)` when `dismissed` is at `MAX_DM_INBOX_DISMISSED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed_horizon: Option<(i64, [u8; 32])>,
}

impl DmInboxStateV1 {
    /// Minimum `dismissed_at` floor when `dismissed` is at capacity.
    /// Entries older than this timestamp are dropped deterministically so evicted
    /// dismissals cannot resurrect ancient entries.
    pub fn min_dismissed_at(&self) -> Option<i64> {
        if self.dismissed.len() >= MAX_DM_INBOX_DISMISSED {
            self.dismissed.last().map(|d| d.dismissed_at)
        } else {
            None
        }
    }

    pub fn verify(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.entries.len() > MAX_DM_INBOX_ENTRIES {
            return Err("too many dm inbox entries".to_string());
        }
        if self.dismissed.len() > MAX_DM_INBOX_DISMISSED {
            return Err("too many dm inbox dismissals".to_string());
        }
        let mut seen_dismissed = HashSet::new();
        for (idx, d) in self.dismissed.iter().enumerate() {
            d.verify(params)?;
            if !seen_dismissed.insert(d.entry_id) {
                return Err("duplicate dm inbox dismissal".to_string());
            }
            if idx > 0 {
                let prev = &self.dismissed[idx - 1];
                let prev_key = (prev.dismissed_at, prev.entry_id);
                let curr_key = (d.dismissed_at, d.entry_id);
                if prev_key <= curr_key {
                    return Err("dm inbox dismissals are not in canonical order".to_string());
                }
            }
        }
        let min_dismissed_at = self.min_dismissed_at();
        let mut seen_entries = HashSet::new();
        let mut per_sender: HashMap<[u8; 32], usize> = HashMap::new();
        for (idx, e) in self.entries.iter().enumerate() {
            e.verify(params)?;
            if !seen_entries.insert(e.id) {
                return Err("duplicate dm inbox entry".to_string());
            }
            if seen_dismissed.contains(&e.id) {
                return Err("dismissed entry still present in dm inbox".to_string());
            }
            if let Some(floor) = min_dismissed_at {
                if e.created_at < floor {
                    return Err(
                        "dm inbox entry older than dismissed retention floor".to_string(),
                    );
                }
            }
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                let prev_key = (prev.created_at, prev.id);
                let curr_key = (e.created_at, e.id);
                if prev_key <= curr_key {
                    return Err("dm inbox entries are not in canonical order".to_string());
                }
            }
            let count = per_sender.entry(e.sender_vk.to_bytes()).or_insert(0);
            *count += 1;
            if *count > MAX_DM_INBOX_ENTRIES_PER_SENDER {
                return Err("too many dm inbox entries from one sender".to_string());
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

        let mut dismissed_by_id: HashMap<[u8; 32], DmInboxDismissalV1> =
            HashMap::with_capacity(self.dismissed.len() + delta.dismissed.len());
        for d in self.dismissed.iter().chain(delta.dismissed.iter()) {
            dismissed_by_id
                .entry(d.entry_id)
                .and_modify(|existing| {
                    let take = (d.dismissed_at, std::cmp::Reverse(d.signature.to_bytes()))
                        > (
                            existing.dismissed_at,
                            std::cmp::Reverse(existing.signature.to_bytes()),
                        );
                    if take {
                        *existing = d.clone();
                    }
                })
                .or_insert_with(|| d.clone());
        }
        let mut dismissed: Vec<DmInboxDismissalV1> = dismissed_by_id.into_values().collect();
        dismissed.sort_by(|a, b| {
            (b.dismissed_at, b.entry_id)
                .cmp(&(a.dismissed_at, a.entry_id))
                .then_with(|| a.signature.to_bytes().cmp(&b.signature.to_bytes()))
        });
        dismissed.truncate(MAX_DM_INBOX_DISMISSED);
        let min_dismissed_at = if dismissed.len() >= MAX_DM_INBOX_DISMISSED {
            dismissed.last().map(|d| d.dismissed_at)
        } else {
            None
        };
        let dismissed_set: HashSet<[u8; 32]> = dismissed.iter().map(|d| d.entry_id).collect();
        self.dismissed = dismissed;

        let mut entries_by_id: HashMap<[u8; 32], DmInboxEntryV1> =
            HashMap::with_capacity(self.entries.len() + delta.entries.len());
        for e in self.entries.iter().chain(delta.entries.iter()) {
            if dismissed_set.contains(&e.id) {
                continue;
            }
            if min_dismissed_at.is_some_and(|floor| e.created_at < floor) {
                continue;
            }
            entries_by_id
                .entry(e.id)
                .and_modify(|existing| {
                    let take = (e.created_at, std::cmp::Reverse(e.signature.to_bytes()))
                        > (
                            existing.created_at,
                            std::cmp::Reverse(existing.signature.to_bytes()),
                        );
                    if take {
                        *existing = e.clone();
                    }
                })
                .or_insert_with(|| e.clone());
        }
        let mut entries: Vec<DmInboxEntryV1> = entries_by_id.into_values().collect();
        entries.sort_by(|a, b| {
            (b.created_at, b.id)
                .cmp(&(a.created_at, a.id))
                .then_with(|| a.signature.to_bytes().cmp(&b.signature.to_bytes()))
        });

        // Enforce per-sender cap (keeping newest per sender) before truncating
        // globally so no single sender can evict entries from other senders.
        let mut sender_counts: HashMap<[u8; 32], usize> = HashMap::new();
        entries.retain(|e| {
            let count = sender_counts.entry(e.sender_vk.to_bytes()).or_insert(0);
            if *count >= MAX_DM_INBOX_ENTRIES_PER_SENDER {
                false
            } else {
                *count += 1;
                true
            }
        });
        entries.truncate(MAX_DM_INBOX_ENTRIES);
        self.entries = entries;
        Ok(())
    }

    pub fn summarize(&self) -> DmInboxSummaryV1 {
        let entries_horizon = if self.entries.len() >= MAX_DM_INBOX_ENTRIES {
            self.entries.last().map(|e| (e.created_at, e.id))
        } else {
            None
        };
        let dismissed_horizon = if self.dismissed.len() >= MAX_DM_INBOX_DISMISSED {
            self.dismissed.last().map(|d| (d.dismissed_at, d.entry_id))
        } else {
            None
        };
        DmInboxSummaryV1 {
            entry_ids: self.entries.iter().map(|e| e.id).collect(),
            dismissed_ids: self.dismissed.iter().map(|d| d.entry_id).collect(),
            entries_horizon,
            dismissed_horizon,
        }
    }

    pub fn delta(&self, summary: &DmInboxSummaryV1) -> Option<DmInboxDeltaV1> {
        let known_entries: HashSet<[u8; 32]> = summary.entry_ids.iter().copied().collect();
        let known_dismissed: HashSet<[u8; 32]> = summary.dismissed_ids.iter().copied().collect();
        let dismissed_floor_ts = summary.dismissed_horizon.map(|(ts, _)| ts);
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter(|e| {
                !known_entries.contains(&e.id)
                    && !known_dismissed.contains(&e.id)
                    && !summary
                        .entries_horizon
                        .is_some_and(|horizon| (e.created_at, e.id) < horizon)
                    && !dismissed_floor_ts.is_some_and(|floor| e.created_at < floor)
            })
            .cloned()
            .collect();
        let dismissed: Vec<_> = self
            .dismissed
            .iter()
            .filter(|d| {
                !known_dismissed.contains(&d.entry_id)
                    && !summary
                        .dismissed_horizon
                        .is_some_and(|horizon| (d.dismissed_at, d.entry_id) < horizon)
            })
            .cloned()
            .collect();
        if entries.is_empty() && dismissed.is_empty() {
            None
        } else {
            Some(DmInboxDeltaV1 { entries, dismissed })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn make_entry(
        recipient: &VerifyingKey,
        sender: &SigningKey,
        created_at: i64,
        tag: u8,
    ) -> DmInboxEntryV1 {
        DmInboxEntryV1::new(
            recipient,
            [0u8; 32],
            sender,
            created_at,
            [tag; 32],
            [tag; 12],
            vec![tag, 1, 2, 3],
        )
    }

    #[test]
    fn pow_validates_and_rejects_bad_nonce() {
        let recipient_sk = key(1);
        let sender_sk = key(2);
        let params = DmInboxParametersV1::new(recipient_sk.verifying_key());
        let entry = make_entry(&params.recipient_vk, &sender_sk, 1_000, 7);
        entry.verify(&params).expect("valid PoW and signature");

        // Changing pow_nonce without re-signing fails PoW or signature.
        let mut tampered_nonce = entry.clone();
        tampered_nonce.pow_nonce = tampered_nonce.pow_nonce.wrapping_add(1);
        assert!(tampered_nonce.verify(&params).is_err());

        // Even if re-signed by the sender with a bad pow_nonce, PoW check rejects it.
        let bad_nonce = (0u64..1_000_000)
            .find(|&n| {
                let d = dm_inbox_pow_hash(
                    &params.recipient_vk,
                    &entry.sender_vk,
                    entry.created_at,
                    &entry.ephemeral_pk,
                    &entry.nonce,
                    &entry.ciphertext,
                    n,
                );
                leading_zero_bits(&d) < u32::from(DM_INBOX_POW_BITS)
            })
            .expect("find bad nonce");
        let zero_id = [0u8; 32];
        let msg = DmInboxEntryV1::sign_bytes(
            &params.recipient_vk,
            &zero_id,
            &entry.sender_vk,
            entry.created_at,
            &entry.ephemeral_pk,
            &entry.nonce,
            &entry.ciphertext,
            bad_nonce,
        );
        let sig = sender_sk.sign(&msg);
        let forged = DmInboxEntryV1 {
            id: *blake3::hash(&sig.to_bytes()).as_bytes(),
            pow_nonce: bad_nonce,
            signature: sig,
            ..entry
        };
        let err = forged.verify(&params).expect_err("insufficient PoW");
        assert!(err.contains("proof-of-work"), "{err}");
    }

    #[test]
    fn verify_enforces_canonical_order_fixpoint() {
        let recipient_sk = key(10);
        let sender_a = key(11);
        let sender_b = key(12);
        let params = DmInboxParametersV1::new(recipient_sk.verifying_key());
        let e1 = make_entry(&params.recipient_vk, &sender_a, 1_000, 1);
        let e2 = make_entry(&params.recipient_vk, &sender_b, 2_000, 2);

        let mut state = DmInboxStateV1::default();
        state
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: vec![e1.clone(), e2.clone()],
                    dismissed: Vec::new(),
                },
            )
            .expect("apply");
        state.verify(&params).expect("normalized verifies");
        assert_eq!(state.entries[0].id, e2.id);
        assert_eq!(state.entries[1].id, e1.id);

        // Reversing entries violates canonical descending order and must be rejected.
        let mut unsorted = state.clone();
        unsorted.entries.reverse();
        let err = unsorted.verify(&params).expect_err("unsorted entries rejected");
        assert!(err.contains("canonical order"), "{err}");

        // Same for dismissed ordering.
        let d1 = DmInboxDismissalV1::new([1u8; 32], 1_000, &recipient_sk);
        let d2 = DmInboxDismissalV1::new([2u8; 32], 2_000, &recipient_sk);
        state
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: Vec::new(),
                    dismissed: vec![d1, d2],
                },
            )
            .expect("apply dismissals");
        state.verify(&params).expect("normalized with dismissals verifies");

        let mut unsorted_d = state.clone();
        unsorted_d.dismissed.reverse();
        let err = unsorted_d
            .verify(&params)
            .expect_err("unsorted dismissals rejected");
        assert!(err.contains("canonical order"), "{err}");
    }

    #[test]
    fn entries_and_dismissed_horizons_stop_anti_entropy_spin_and_prevent_resurrection() {
        let recipient_sk = key(20);
        let params = DmInboxParametersV1::new(recipient_sk.verifying_key());

        // Fill peer_a to MAX_DM_INBOX_ENTRIES with timestamps 1000..1064 across 20 senders.
        let mut peer_a = DmInboxStateV1::default();
        let mut entries = Vec::new();
        for i in 0..MAX_DM_INBOX_ENTRIES {
            let sender = key(30 + (i / 4) as u8);
            entries.push(make_entry(
                &params.recipient_vk,
                &sender,
                1_000 + i as i64,
                i as u8,
            ));
        }
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries,
                    dismissed: Vec::new(),
                },
            )
            .expect("fill peer_a");
        assert_eq!(peer_a.entries.len(), MAX_DM_INBOX_ENTRIES);
        let summary_a = peer_a.summarize();
        assert!(summary_a.entries_horizon.is_some());
        assert_eq!(summary_a.entries_horizon.unwrap().0, 1_000);

        // peer_b holds an older entry (ts = 500) that peer_a would evict.
        let mut peer_b = DmInboxStateV1::default();
        let old_sender = key(99);
        let old_entry = make_entry(&params.recipient_vk, &old_sender, 500, 99);
        peer_b
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: vec![old_entry.clone()],
                    dismissed: Vec::new(),
                },
            )
            .expect("old entry on peer_b");

        // peer_b's delta to peer_a must be None because old_entry is strictly below peer_a's horizon.
        assert!(peer_b.delta(&summary_a).is_none());

        // Now fill dismissed to MAX_DM_INBOX_DISMISSED with timestamps 2000..2256.
        let mut dismissals = Vec::new();
        for i in 0..MAX_DM_INBOX_DISMISSED {
            let mut eid = [0u8; 32];
            eid[0] = (i & 0xff) as u8;
            eid[1] = ((i >> 8) & 0xff) as u8;
            dismissals.push(DmInboxDismissalV1::new(eid, 2_000 + i as i64, &recipient_sk));
        }
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: Vec::new(),
                    dismissed: dismissals,
                },
            )
            .expect("fill dismissed");
        assert_eq!(peer_a.dismissed.len(), MAX_DM_INBOX_DISMISSED);
        // All entries from 1000..1064 are older than min_dismissed_at (2000), so dropped!
        assert!(peer_a.entries.is_empty());
        peer_a.verify(&params).expect("peer_a verifies");

        let summary_a_full = peer_a.summarize();
        assert_eq!(summary_a_full.dismissed_horizon.unwrap().0, 2_000);
        // peer_b has an ancient entry (ts = 500) and an ancient dismissal (ts = 1500):
        // neither should be sent to peer_a!
        let old_dismissal = DmInboxDismissalV1::new([255u8; 32], 1_500, &recipient_sk);
        peer_b
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: Vec::new(),
                    dismissed: vec![old_dismissal],
                },
            )
            .expect("old dismissal on peer_b");
        assert!(peer_b.delta(&summary_a_full).is_none());

        // Applying old_entry directly into peer_a cannot resurrect it.
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: vec![old_entry.clone()],
                    dismissed: Vec::new(),
                },
            )
            .expect("apply old entry");
        assert!(peer_a.entries.is_empty());

        // Manually stuffing old_entry into peer_a fails verify() (fixpoint).
        let mut forged_resurrection = peer_a.clone();
        forged_resurrection.entries.push(old_entry);
        assert!(forged_resurrection.verify(&params).is_err());
    }
}
