//! Isolated per-board topic metadata contract core: topic tags (public or
//! E2E-encrypted for private forums) and Q&A accepted answer ("Solved") markers.
//!
//! Security & CRDT properties:
//! - Keyed per board by `TopicMetaParametersV1 { board_owner }`.
//! - Zero modifications to existing board/topic/member contracts.
//! - Records are keyed by `(topic_id, signer_id)` with hybrid post-quantum
//!   signatures (`Ed25519 + ML-DSA-65`), so an unauthorized outsider can NEVER
//!   overwrite an author's, owner's, or admin's record; clients resolve the
//!   authoritative metadata strictly among `(topic.author | owner | active_admin)`.
//! - Private forums store tags as `TagsPayloadV1::Sealed` encrypted with the
//!   board secret so tags never leak in plaintext on Freenet.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
fn contract_getrandom_unsupported(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
getrandom::register_custom_getrandom!(contract_getrandom_unsupported);

pub const TOPIC_META_IDENTITY_DOMAIN: &[u8] = b"fora-v2-identity";
const TOPIC_META_SIG_DOMAIN: &[u8] = b"fora-topic-meta-v1";

pub const MAX_TIMESTAMP_MS: i64 = 32_503_680_000_000;
pub const MAX_META_STATE_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_TAGS_PER_TOPIC: usize = 5;
pub const MAX_TAG_BYTES: usize = 24;
pub const MAX_SEALED_TAGS_BYTES: usize = 512;
pub const MAX_SIGNERS_PER_TOPIC: usize = 4;
pub const MAX_META_RECORDS: usize = 1024;

pub fn meta_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(TOPIC_META_IDENTITY_DOMAIN, keys).expect("non-empty static domain")
}

fn cbor_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| format!("CBOR encode failed: {e}"))?;
    Ok(buf)
}

fn blake3_cbor<T: Serialize>(value: &T) -> [u8; 32] {
    match cbor_bytes(value) {
        Ok(bytes) => *blake3::hash(&bytes).as_bytes(),
        Err(_) => [0xff; 32],
    }
}

fn is_zero_id(id: &[u8; 32]) -> bool {
    id.iter().all(|&b| b == 0)
}

/// Normalize a user-supplied tag into a compact lowercase identifier (`<= 24` bytes).
pub fn normalize_tag(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .trim_start_matches('#')
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else if c.is_whitespace() {
                '-'
            } else {
                '\0'
            }
        })
        .filter(|&c| c != '\0')
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        return None;
    }
    let mut end = trimmed.len().min(MAX_TAG_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let out = trimmed[..end].trim_end_matches('-').to_string();
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parse a comma/space-separated tag list into up to `MAX_TAGS_PER_TOPIC` deduplicated normalized tags.
pub fn parse_tags_input(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split([',', ';']) {
        if let Some(tag) = normalize_tag(part) {
            if !out.contains(&tag) {
                out.push(tag);
                if out.len() >= MAX_TAGS_PER_TOPIC {
                    break;
                }
            }
        }
    }
    out
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TopicMetaParametersV1 {
    pub board_owner: [u8; 32],
}

impl TopicMetaParametersV1 {
    pub fn new(board_owner: [u8; 32]) -> Self {
        Self { board_owner }
    }

    pub fn verify(&self) -> Result<(), String> {
        if is_zero_id(&self.board_owner) {
            return Err("board_owner cannot be all zeros".to_string());
        }
        Ok(())
    }
}

/// Topic tags payload: plaintext on public forums, E2E-encrypted with the board
/// secret on private forums.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum TagsPayloadV1 {
    Public(Vec<String>),
    Sealed {
        ciphertext: Vec<u8>,
        nonce: [u8; 12],
        secret_version: u32,
    },
}

impl Default for TagsPayloadV1 {
    fn default() -> Self {
        Self::Public(Vec::new())
    }
}

impl TagsPayloadV1 {
    pub fn verify(&self) -> Result<(), String> {
        match self {
            Self::Public(tags) => {
                if tags.len() > MAX_TAGS_PER_TOPIC {
                    return Err("too many tags on topic".to_string());
                }
                let mut seen = HashSet::with_capacity(tags.len());
                for tag in tags {
                    if tag.is_empty() || tag.len() > MAX_TAG_BYTES {
                        return Err("tag length out of bounds".to_string());
                    }
                    if normalize_tag(tag).as_deref() != Some(tag.as_str()) {
                        return Err("tag is not in canonical normalized form".to_string());
                    }
                    if !seen.insert(tag.as_str()) {
                        return Err("duplicate tag".to_string());
                    }
                }
                Ok(())
            }
            Self::Sealed { ciphertext, .. } => {
                if ciphertext.is_empty() || ciphertext.len() > MAX_SEALED_TAGS_BYTES {
                    return Err("sealed tags payload length out of bounds".to_string());
                }
                Ok(())
            }
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TopicMetaRecordV1 {
    pub topic_id: [u8; 32],
    pub tags: TagsPayloadV1,
    pub accepted_answer: Option<[u8; 32]>,
    pub signer_keys: VerifyingKeySet,
    pub signer_id: [u8; 32],
    pub revision: u32,
    pub updated_at_ms: i64,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct RecordSigningPayload<'a> {
    board_owner: &'a [u8; 32],
    topic_id: &'a [u8; 32],
    tags: &'a TagsPayloadV1,
    accepted_answer: &'a Option<[u8; 32]>,
    signer_id: &'a [u8; 32],
    revision: u32,
    updated_at_ms: i64,
}

impl TopicMetaRecordV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        params: &TopicMetaParametersV1,
        topic_id: [u8; 32],
        tags: TagsPayloadV1,
        accepted_answer: Option<[u8; 32]>,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
        revision: u32,
        updated_at_ms: i64,
    ) -> Result<Self, String> {
        let signer_id = meta_key_set_id(&signer_keys);
        let payload = cbor_bytes(&RecordSigningPayload {
            board_owner: &params.board_owner,
            topic_id: &topic_id,
            tags: &tags,
            accepted_answer: &accepted_answer,
            signer_id: &signer_id,
            revision,
            updated_at_ms,
        })?;
        let signature = signer_sk
            .sign(TOPIC_META_SIG_DOMAIN, &payload)
            .map_err(|e| format!("failed to sign topic metadata: {e:?}"))?;
        let record = Self {
            topic_id,
            tags,
            accepted_answer,
            signer_keys,
            signer_id,
            revision,
            updated_at_ms,
            signature,
        };
        record.verify(params)?;
        Ok(record)
    }

    pub fn key(&self) -> ([u8; 32], [u8; 32]) {
        (self.topic_id, self.signer_id)
    }

    pub fn verify(&self, params: &TopicMetaParametersV1) -> Result<(), String> {
        if is_zero_id(&self.topic_id) || is_zero_id(&self.signer_id) {
            return Err("topic_id and signer_id cannot be all zeros".to_string());
        }
        if let Some(ans) = &self.accepted_answer {
            if is_zero_id(ans) {
                return Err("accepted_answer cannot be all zeros".to_string());
            }
        }
        if self.revision == 0 {
            return Err("revision must be >= 1".to_string());
        }
        if self.updated_at_ms <= 0 || self.updated_at_ms > MAX_TIMESTAMP_MS {
            return Err("updated_at_ms out of bounds".to_string());
        }
        self.tags.verify()?;
        if meta_key_set_id(&self.signer_keys) != self.signer_id {
            return Err("signer_keys does not match signer_id".to_string());
        }
        let payload = cbor_bytes(&RecordSigningPayload {
            board_owner: &params.board_owner,
            topic_id: &self.topic_id,
            tags: &self.tags,
            accepted_answer: &self.accepted_answer,
            signer_id: &self.signer_id,
            revision: self.revision,
            updated_at_ms: self.updated_at_ms,
        })?;
        self.signer_keys
            .verify_exact(HYBRID_DEFAULT, TOPIC_META_SIG_DOMAIN, &payload, &self.signature)
            .map_err(|e| format!("topic metadata signature invalid: {e:?}"))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TopicMetaStateV1 {
    #[serde(default)]
    pub records: Vec<TopicMetaRecordV1>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TopicMetaDeltaV1 {
    #[serde(default)]
    pub records: Vec<TopicMetaRecordV1>,
}

impl TopicMetaDeltaV1 {
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TopicMetaSummaryV1 {
    /// `(topic_id, signer_id, revision, updated_at_ms, sig_hash_prefix)`
    #[serde(default)]
    pub records: Vec<([u8; 32], [u8; 32], u32, i64, [u8; 8])>,
}

fn sig_prefix(sig: &SignatureSet) -> [u8; 8] {
    let h = blake3_cbor(sig);
    let mut out = [0u8; 8];
    out.copy_from_slice(&h[..8]);
    out
}

fn record_beats(cand: &TopicMetaRecordV1, curr: &TopicMetaRecordV1) -> bool {
    let ck = (
        cand.revision,
        cand.updated_at_ms,
        std::cmp::Reverse(blake3_cbor(&cand.signature)),
    );
    let ok = (
        curr.revision,
        curr.updated_at_ms,
        std::cmp::Reverse(blake3_cbor(&curr.signature)),
    );
    ck > ok
}

impl TopicMetaStateV1 {
    pub fn verify(&self, params: &TopicMetaParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.records.len() > MAX_META_RECORDS {
            return Err("topic metadata records exceed cap".to_string());
        }
        let mut seen = HashSet::with_capacity(self.records.len());
        let mut per_topic: BTreeMap<[u8; 32], usize> = BTreeMap::new();
        for rec in &self.records {
            rec.verify(params)?;
            if !seen.insert(rec.key()) {
                return Err("duplicate (topic_id, signer_id) record".to_string());
            }
            let c = per_topic.entry(rec.topic_id).or_default();
            *c += 1;
            if *c > MAX_SIGNERS_PER_TOPIC {
                return Err("too many signers for a single topic".to_string());
            }
        }
        let encoded = cbor_bytes(self)?;
        if encoded.len() > MAX_META_STATE_BYTES {
            return Err(format!(
                "topic meta state exceeds {} byte cap ({} bytes)",
                MAX_META_STATE_BYTES,
                encoded.len()
            ));
        }
        Ok(())
    }

    fn canonicalize_and_prune(&mut self, board_owner: &[u8; 32]) {
        // Bound per-topic signers deterministically: always prioritize board_owner,
        // then highest (updated_at_ms, revision, signer_id).
        let mut by_topic: BTreeMap<[u8; 32], Vec<TopicMetaRecordV1>> = BTreeMap::new();
        for rec in std::mem::take(&mut self.records) {
            by_topic.entry(rec.topic_id).or_default().push(rec);
        }
        let mut all = Vec::new();
        for (_, mut group) in by_topic {
            group.sort_by(|a, b| {
                let a_owner = &a.signer_id == board_owner;
                let b_owner = &b.signer_id == board_owner;
                (b_owner, b.updated_at_ms, b.revision, b.signer_id).cmp(&(
                    a_owner,
                    a.updated_at_ms,
                    a.revision,
                    a.signer_id,
                ))
            });
            group.truncate(MAX_SIGNERS_PER_TOPIC);
            all.extend(group);
        }
        if all.len() > MAX_META_RECORDS {
            all.sort_by(|a, b| {
                (b.updated_at_ms, b.revision, b.key()).cmp(&(a.updated_at_ms, a.revision, a.key()))
            });
            all.truncate(MAX_META_RECORDS);
        }
        all.sort_by(|a, b| a.key().cmp(&b.key()));
        self.records = all;
    }

    pub fn apply_delta(
        &mut self,
        params: &TopicMetaParametersV1,
        delta: &TopicMetaDeltaV1,
    ) -> Result<bool, String> {
        params.verify()?;
        if delta.is_empty() {
            return Ok(false);
        }
        let mut map: BTreeMap<([u8; 32], [u8; 32]), TopicMetaRecordV1> = self
            .records
            .iter()
            .cloned()
            .map(|r| (r.key(), r))
            .collect();
        for inc in &delta.records {
            inc.verify(params)?;
            let key = inc.key();
            match map.get(&key) {
                None => {
                    map.insert(key, inc.clone());
                }
                Some(curr) if record_beats(inc, curr) => {
                    map.insert(key, inc.clone());
                }
                _ => {}
            }
        }
        let mut next = TopicMetaStateV1 {
            records: map.into_values().collect(),
        };
        next.canonicalize_and_prune(&params.board_owner);

        // Enforce hard byte cap deterministically if ever exceeded.
        while cbor_bytes(&next)?.len() > MAX_META_STATE_BYTES && !next.records.is_empty() {
            if let Some((idx, _)) = next
                .records
                .iter()
                .enumerate()
                .min_by_key(|(_, r)| (r.updated_at_ms, r.revision, r.key()))
            {
                next.records.remove(idx);
            } else {
                break;
            }
        }

        let changed = next != *self;
        *self = next;
        Ok(changed)
    }

    pub fn merge_state(
        &mut self,
        params: &TopicMetaParametersV1,
        other: &TopicMetaStateV1,
    ) -> Result<bool, String> {
        if other.records.is_empty() {
            return Ok(false);
        }
        other.verify(params)?;
        self.apply_delta(
            params,
            &TopicMetaDeltaV1 {
                records: other.records.clone(),
            },
        )
    }

    pub fn summarize(&self) -> TopicMetaSummaryV1 {
        TopicMetaSummaryV1 {
            records: self
                .records
                .iter()
                .map(|r| {
                    (
                        r.topic_id,
                        r.signer_id,
                        r.revision,
                        r.updated_at_ms,
                        sig_prefix(&r.signature),
                    )
                })
                .collect(),
        }
    }

    pub fn delta_against(&self, summary: &TopicMetaSummaryV1) -> Option<TopicMetaDeltaV1> {
        let peer: BTreeMap<([u8; 32], [u8; 32]), (u32, i64, [u8; 8])> = summary
            .records
            .iter()
            .map(|&(tid, sid, rev, ts, sp)| ((tid, sid), (rev, ts, sp)))
            .collect();
        let mut diff = Vec::new();
        for rec in &self.records {
            let mine = (rec.revision, rec.updated_at_ms, sig_prefix(&rec.signature));
            if peer.get(&rec.key()) != Some(&mine) {
                diff.push(rec.clone());
            }
        }
        if diff.is_empty() {
            None
        } else {
            Some(TopicMetaDeltaV1 { records: diff })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sk(seed: u8) -> SigningKeySet {
        SigningKeySet::from_seed(&[seed; 32], HYBRID_DEFAULT).unwrap()
    }

    #[test]
    fn public_and_sealed_tags_and_qa_solution_merge_commutatively() {
        let owner_sk = test_sk(1);
        let author_sk = test_sk(2);
        let outsider_sk = test_sk(3);

        let params = TopicMetaParametersV1::new(meta_key_set_id(&owner_sk.verifying_keys()));
        let topic_a = [11u8; 32];
        let topic_b = [22u8; 32];
        let answer_id = [33u8; 32];

        let r_author = TopicMetaRecordV1::sign(
            &params,
            topic_a,
            TagsPayloadV1::Public(parse_tags_input("Guide, #Bug-Fix, Q&A")),
            Some(answer_id),
            author_sk.verifying_keys(),
            &author_sk,
            1,
            1_750_000_000_000,
        )
        .unwrap();

        let r_sealed = TopicMetaRecordV1::sign(
            &params,
            topic_b,
            TagsPayloadV1::Sealed {
                ciphertext: vec![1, 2, 3, 4, 5, 6],
                nonce: [7u8; 12],
                secret_version: 1,
            },
            None,
            owner_sk.verifying_keys(),
            &owner_sk,
            1,
            1_750_000_001_000,
        )
        .unwrap();

        // Outsider record stays isolated under outsider's signer_id and CANNOT overwrite author's record!
        let r_outsider = TopicMetaRecordV1::sign(
            &params,
            topic_a,
            TagsPayloadV1::Public(vec!["spam".to_string()]),
            None,
            outsider_sk.verifying_keys(),
            &outsider_sk,
            99,
            1_750_000_999_000,
        )
        .unwrap();

        let mut peer1 = TopicMetaStateV1::default();
        peer1
            .apply_delta(
                &params,
                &TopicMetaDeltaV1 {
                    records: vec![r_author.clone(), r_outsider.clone()],
                },
            )
            .unwrap();

        let mut peer2 = TopicMetaStateV1::default();
        peer2
            .apply_delta(
                &params,
                &TopicMetaDeltaV1 {
                    records: vec![r_sealed.clone(), r_author.clone()],
                },
            )
            .unwrap();

        let d12 = peer1.delta_against(&peer2.summarize()).unwrap();
        let d21 = peer2.delta_against(&peer1.summarize()).unwrap();

        let mut m1 = peer1.clone();
        m1.apply_delta(&params, &d21).unwrap();
        let mut m2 = peer2.clone();
        m2.apply_delta(&params, &d12).unwrap();

        assert_eq!(m1, m2);
        // Author's record is completely intact despite outsider submitting rev 99!
        assert!(m1.records.iter().any(|r| r == &r_author));
        assert!(m1.records.iter().any(|r| r == &r_sealed));
        assert!(!m1.merge_state(&params, &m2).unwrap());
    }
}
