//! Isolated CRDT core for Fora Owner Canary / Dead-Man's Switch
//! (`fora-canary-contract`).
//!
//! Stores a single owner-signed heartbeat & canary configuration record per
//! forum so the UI can warn the community when an opt-in owner canary expires
//! (suggesting a Community Fork on public forums), without touching `fora-contract`.

pub use freenet_crypto::{key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 1;
pub const IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-identity";
pub const IDENTITY_KEY_ALGS: &[AlgId] = &[AlgId::ED25519, AlgId::ML_DSA_65, AlgId::SLH_DSA_SHA2_128S];
pub const CANARY_SIG_DOMAIN: &[u8] = b"fora-v1-canary";

pub const MIN_INTERVAL_DAYS: u16 = 7;
pub const MAX_INTERVAL_DAYS: u16 = 365;
pub const MAX_STATEMENT_BYTES: usize = 512;
pub const MAX_CIPHERTEXT_BYTES: usize = 2048;
pub const MAX_STATE_BYTES: usize = 16 * 1024;

pub fn identity_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(IDENTITY_KEY_DOMAIN, keys).expect("static domain")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CanaryModeV1 {
    /// Automatically refreshed when the owner opens the forum (>24h throttle).
    AutoOnOpen,
    /// Requires explicit manual renewal by the owner (true warrant canary).
    ManualOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanaryTextV1 {
    Plain(String),
    Sealed {
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
        nonce: [u8; 12],
        secret_version: u32,
    },
}

impl CanaryTextV1 {
    pub fn verify_size(&self) -> Result<(), String> {
        match self {
            Self::Plain(s) => {
                if s.len() > MAX_STATEMENT_BYTES {
                    return Err("canary statement too long".to_string());
                }
                Ok(())
            }
            Self::Sealed { ciphertext, .. } => {
                if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
                    return Err("sealed canary statement invalid length".to_string());
                }
                Ok(())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryParametersV1 {
    pub protocol_version: u16,
    /// Root `board_owner_id` (derived from board parameters' owner verifying key).
    pub board_owner: [u8; 32],
}

impl CanaryParametersV1 {
    pub fn new(board_owner: [u8; 32]) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            board_owner,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported canary protocol version {}",
                self.protocol_version
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryPayloadV1 {
    pub board_owner: [u8; 32],
    pub enabled: bool,
    pub interval_days: u16,
    pub mode: CanaryModeV1,
    pub statement: Option<CanaryTextV1>,
    pub heartbeat_ms: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryRecordV1 {
    pub payload: CanaryPayloadV1,
    pub signer_vk: VerifyingKeySet,
    pub signature: SignatureSet,
}

impl CanaryRecordV1 {
    pub fn sign(payload: CanaryPayloadV1, sk: &SigningKeySet) -> Result<Self, String> {
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&payload, &mut msg).map_err(|e| e.to_string())?;
        let signature = sk
            .sign(CANARY_SIG_DOMAIN, &msg)
            .map_err(|e| format!("canary sign failed: {e:?}"))?;
        Ok(Self {
            payload,
            signer_vk: sk.verifying_keys(),
            signature,
        })
    }

    pub fn verify(&self, params: &CanaryParametersV1) -> Result<(), String> {
        if self.payload.board_owner != params.board_owner {
            return Err("canary board_owner mismatch".to_string());
        }
        let signer_id = identity_key_set_id(&self.signer_vk);
        if signer_id != params.board_owner {
            return Err("canary record must be signed by the board owner key".to_string());
        }
        if !(MIN_INTERVAL_DAYS..=MAX_INTERVAL_DAYS).contains(&self.payload.interval_days) {
            return Err("canary interval_days out of allowed range".to_string());
        }
        if self.payload.heartbeat_ms < 0 || self.payload.updated_at < 0 {
            return Err("canary timestamps must be non-negative".to_string());
        }
        if let Some(stmt) = &self.payload.statement {
            stmt.verify_size()?;
        }
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&self.payload, &mut msg).map_err(|e| e.to_string())?;
        self.signer_vk
            .verify_exact(IDENTITY_KEY_ALGS, CANARY_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|_| "invalid canary signature".to_string())?;
        Ok(())
    }

    pub fn tie_hash(&self) -> [u8; 32] {
        let mut bytes = Vec::new();
        let _ = ciborium::ser::into_writer(self, &mut bytes);
        *blake3::hash(&bytes).as_bytes()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryStateV1 {
    pub record: Option<CanaryRecordV1>,
}

impl CanaryStateV1 {
    pub fn verify(&self, params: &CanaryParametersV1) -> Result<(), String> {
        params.verify()?;
        if let Some(rec) = &self.record {
            rec.verify(params)?;
        }
        Ok(())
    }

    pub fn merge(&mut self, params: &CanaryParametersV1, other: &Self) -> Result<(), String> {
        other.verify(params)?;
        match (&self.record, &other.record) {
            (None, Some(inc)) => {
                self.record = Some(inc.clone());
            }
            (Some(cur), Some(inc)) => {
                let inc_key = (inc.payload.updated_at, inc.payload.heartbeat_ms, inc.tie_hash());
                let cur_key = (cur.payload.updated_at, cur.payload.heartbeat_ms, cur.tie_hash());
                if inc_key > cur_key {
                    self.record = Some(inc.clone());
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_sign_verify_commutative_merge_and_reject_impostor() {
        let owner_sk = SigningKeySet::from_seed(&[11u8; 32], IDENTITY_KEY_ALGS).unwrap();
        let impostor_sk = SigningKeySet::from_seed(&[22u8; 32], IDENTITY_KEY_ALGS).unwrap();
        let owner_id = identity_key_set_id(&owner_sk.verifying_keys());
        let params = CanaryParametersV1::new(owner_id);

        let rec1 = CanaryRecordV1::sign(
            CanaryPayloadV1 {
                board_owner: owner_id,
                enabled: true,
                interval_days: 90,
                mode: CanaryModeV1::ManualOnly,
                statement: Some(CanaryTextV1::Plain("Keys intact".to_string())),
                heartbeat_ms: 1_000,
                updated_at: 1_000,
            },
            &owner_sk,
        )
        .unwrap();

        let rec2 = CanaryRecordV1::sign(
            CanaryPayloadV1 {
                board_owner: owner_id,
                enabled: true,
                interval_days: 60,
                mode: CanaryModeV1::AutoOnOpen,
                statement: Some(CanaryTextV1::Plain("Renewed".to_string())),
                heartbeat_ms: 5_000,
                updated_at: 5_000,
            },
            &owner_sk,
        )
        .unwrap();

        let mut a = CanaryStateV1 { record: Some(rec1.clone()) };
        let b = CanaryStateV1 { record: Some(rec2.clone()) };
        a.merge(&params, &b).unwrap();

        let mut b2 = CanaryStateV1 { record: Some(rec2) };
        b2.merge(&params, &CanaryStateV1 { record: Some(rec1) }).unwrap();
        assert_eq!(a, b2);
        assert_eq!(a.record.as_ref().unwrap().payload.heartbeat_ms, 5_000);

        let forged = CanaryRecordV1::sign(
            CanaryPayloadV1 {
                board_owner: owner_id,
                enabled: false,
                interval_days: 30,
                mode: CanaryModeV1::ManualOnly,
                statement: None,
                heartbeat_ms: 9_000,
                updated_at: 9_000,
            },
            &impostor_sk,
        )
        .unwrap();
        assert!(forged.verify(&params).is_err());
    }
}
