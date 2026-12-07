//! Shared types and rules for the image blob contract.
//!
//! One blob = one immutable payload addressed by its SHA-256. The parameters
//! name the content hash and the 32-byte hybrid key-set IDs allowed to retire
//! it; the state carries the bytes (with uploader verifying keys + hybrid
//! metadata signature), or the signed retirement proof once they are gone.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Domain for deriving an uploader's 32-byte KeySetId (matches `common::crypto::IDENTITY_KEY_DOMAIN`).
pub const UPLOADER_KEY_DOMAIN: &[u8] = b"fora-v2-identity";

/// Domain for deriving a board owner's 32-byte KeySetId (matches `common::crypto::IDENTITY_KEY_DOMAIN`).
pub const BOARD_OWNER_KEY_DOMAIN: &[u8] = b"fora-v2-identity";

/// Signing domain for live blob metadata (`LiveMetadataV1`).
pub const BLOB_LIVE_SIG_DOMAIN: &[u8] = b"fora-v2-blob-live-sig";

/// Signing domain for blob retirement proofs (`RetirementV1`).
pub const BLOB_RETIREMENT_SIG_DOMAIN: &[u8] = b"fora-v2-blob-retire-sig";

/// Payload pieces: a larger image is split into chunks of this size, each in
/// its own contract, and a manifest lists them.
pub const CHUNK_BYTES: usize = 1024 * 1024;

/// Hard safety bound enforced by the contract itself, independent of the board
/// limits: a single blob contract (or one chunk of a larger image) never
/// exceeds 1 MiB, keeping every contract comfortably within Freenet transfer
/// and cache limits. Larger images (up to `MAX_CHUNKS * CHUNK_BYTES`) use a
/// manifest referencing 1 MiB chunk contracts.
pub const MAX_BLOB_BYTES: usize = CHUNK_BYTES;

/// Raw CBOR envelope bound for a single blob contract state or delta: payload
/// cap plus hybrid PQ verifying keys, signatures, and CBOR metadata overhead.
pub const MAX_BLOB_STATE_BYTES: usize = MAX_BLOB_BYTES + 64 * 1024;

/// Upper bound on the chunks of one image. Twenty chunks cover the 20 MiB
/// animated ceiling.
pub const MAX_CHUNKS: usize = 20;

pub const MAX_DIMENSION: u32 = 20_000;

/// Mime types the client renders without plugins.
pub const ALLOWED_MIME_TYPES: [&str; 4] =
    ["image/jpeg", "image/png", "image/webp", "image/gif"];

/// Derive the 32-byte KeySetId for an uploader (`UPLOADER_KEY_DOMAIN`).
pub fn uploader_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(UPLOADER_KEY_DOMAIN, keys).expect("non-empty static domain")
}

/// Derive the 32-byte KeySetId for a board owner (`BOARD_OWNER_KEY_DOMAIN`).
pub fn board_owner_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(BOARD_OWNER_KEY_DOMAIN, keys).expect("non-empty static domain")
}

/// Key-set ID domain corresponding to a [`RetirementRole`].
pub const fn key_domain_for_role(role: RetirementRole) -> &'static [u8] {
    match role {
        RetirementRole::Uploader => UPLOADER_KEY_DOMAIN,
        RetirementRole::OwnerFounding | RetirementRole::OwnerCurrent => BOARD_OWNER_KEY_DOMAIN,
    }
}

/// Derive the 32-byte KeySetId for `keys` under the domain for `role`.
pub fn key_set_id_for_role(role: RetirementRole, keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(key_domain_for_role(role), keys).expect("non-empty static domain")
}

/// Contract parameters: the content hash and the 32-byte KeySetIds allowed to retire it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct BlobParametersV1 {
    pub sha256: [u8; 32],
    /// Uploader's 32-byte KeySetId (`uploader_key_set_id(&uploader_keys)`, domain `UPLOADER_KEY_DOMAIN`).
    pub uploader: [u8; 32],
    /// Founding owner of the board the image was uploaded to (`board_owner_key_set_id`, domain `BOARD_OWNER_KEY_DOMAIN`).
    /// A permanent emergency key, even after an ownership transfer.
    pub owner_founding: [u8; 32],
    /// Owner of the board at the time of the upload (`board_owner_key_set_id`, domain `BOARD_OWNER_KEY_DOMAIN`).
    pub owner_current: [u8; 32],
}

/// Contract state: the bytes, the chunk manifest, or the proof that they were
/// retired.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct BlobStateV1 {
    /// 32-byte KeySetId of the uploader (must match `BlobParametersV1::uploader`).
    pub uploader: [u8; 32],
    /// Full verifying key set of the uploader. Required on live blobs so peers
    /// can check `key_set_id(UPLOADER_KEY_DOMAIN, &keys) == parameters.uploader`
    /// and verify `live_signature`; must be `None` on retired blobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uploader_keys: Option<VerifyingKeySet>,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    /// Payload of a single-contract blob. Empty for a manifest.
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    /// Chunks of a larger payload. Empty for a single-contract blob. Both are
    /// skipped when empty so single-contract records keep their bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<ChunkRef>,
    /// Nonce of the symmetric seal, when the image belongs to a private board
    /// or a restricted section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<[u8; 12]>,
    /// Version of the secret used to seal the payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_version: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<RetirementProof>,
    /// Uploader hybrid signature (`HYBRID_DEFAULT`) over `LiveMetadataV1`
    /// (sha256, mime, width, height, nonce, secret_version), preventing peers
    /// from tampering with live blob metadata or grinding lower canonical hashes
    /// to corrupt images.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_signature: Option<SignatureSet>,
}

/// Live blob metadata covered by `BlobStateV1::live_signature`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct LiveMetadataV1 {
    pub sha256: [u8; 32],
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub nonce: Option<[u8; 12]>,
    pub secret_version: Option<u32>,
    #[serde(default)]
    pub is_manifest: bool,
}

/// One chunk of a larger payload, with the contract that holds it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct ChunkRef {
    pub instance: [u8; 32],
    pub sha256: [u8; 32],
    pub bytes: u32,
}

/// What the manifest hash in the parameters covers.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct BlobManifestV1 {
    pub chunks: Vec<ChunkRef>,
}

struct Sha256Writer(Sha256);

impl std::io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Deterministic hash of a chunk list, used as the manifest contract's
/// content hash.
pub fn manifest_sha256(chunks: &[ChunkRef]) -> [u8; 32] {
    #[derive(Serialize)]
    struct ManifestRef<'a> {
        chunks: &'a [ChunkRef],
    }
    let mut writer = Sha256Writer(Sha256::new());
    ciborium::ser::into_writer(&ManifestRef { chunks }, &mut writer).expect("serializes");
    writer.0.finalize().into()
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Signed statement that the uploader or a board owner retired the blob.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct RetirementProof {
    pub signer_keys: VerifyingKeySet,
    pub signature: SignatureSet,
    /// Who the signer was: `Uploader`, `OwnerFounding` or `OwnerCurrent`.
    pub role: RetirementRole,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum RetirementRole {
    Uploader,
    OwnerFounding,
    OwnerCurrent,
}

/// Payload covered by the retirement signature, binding the retirement strictly
/// to the specific blob contract parameters and signer role.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct RetirementV1 {
    pub sha256: [u8; 32],
    pub uploader: [u8; 32],
    pub owner_founding: [u8; 32],
    pub owner_current: [u8; 32],
    pub role: RetirementRole,
}

impl RetirementV1 {
    pub fn from_parameters(parameters: &BlobParametersV1, role: RetirementRole) -> Self {
        Self {
            sha256: parameters.sha256,
            uploader: parameters.uploader,
            owner_founding: parameters.owner_founding,
            owner_current: parameters.owner_current,
            role,
        }
    }
}

/// Digest of an image payload.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// Sign `LiveMetadataV1` under [`BLOB_LIVE_SIG_DOMAIN`] using `uploader_sk`.
///
/// `uploader_sk` must contain [`HYBRID_DEFAULT`] algorithms so the resulting
/// [`SignatureSet`] satisfies `verify_exact(HYBRID_DEFAULT, ...)`.
pub fn blob_live_sign(
    meta: &LiveMetadataV1,
    uploader_sk: &SigningKeySet,
) -> Result<SignatureSet, String> {
    let payload = encode_cbor(meta)?;
    uploader_sk
        .sign(BLOB_LIVE_SIG_DOMAIN, &payload)
        .map_err(|e| format!("failed to sign live blob metadata: {e}"))
}

/// Verify a live blob metadata signature against `expected_uploader_id`
/// (`UPLOADER_KEY_DOMAIN`) and `uploader_keys` using `verify_exact(HYBRID_DEFAULT, ...)`.
pub fn blob_verify_live(
    meta: &LiveMetadataV1,
    expected_uploader_id: &[u8; 32],
    uploader_keys: &VerifyingKeySet,
    signature: &SignatureSet,
) -> Result<(), String> {
    if uploader_key_set_id(uploader_keys) != *expected_uploader_id {
        return Err("Uploader verifying keys do not match parameter key set id".to_string());
    }
    let payload = encode_cbor(meta)?;
    uploader_keys
        .verify_exact(HYBRID_DEFAULT, BLOB_LIVE_SIG_DOMAIN, &payload, signature)
        .map_err(|e| format!("Invalid live blob metadata signature: {e}"))
}

/// Sign a [`RetirementV1`] payload under [`BLOB_RETIREMENT_SIG_DOMAIN`] using `signer_sk`.
///
/// `signer_sk` must contain [`HYBRID_DEFAULT`] algorithms (even when the signer's
/// full identity [`VerifyingKeySet`] also carries `SLH_DSA_SHA2_128S`).
pub fn blob_retirement_sign(
    payload: &RetirementV1,
    signer_sk: &SigningKeySet,
) -> Result<SignatureSet, String> {
    let bytes = encode_cbor(payload)?;
    signer_sk
        .sign(BLOB_RETIREMENT_SIG_DOMAIN, &bytes)
        .map_err(|e| format!("failed to sign blob retirement: {e}"))
}

/// Verify a [`RetirementProof`] against `parameters` using `key_set_id` for the
/// claimed role's domain and `verify_exact(HYBRID_DEFAULT, ...)`.
pub fn blob_verify_retirement(
    parameters: &BlobParametersV1,
    proof: &RetirementProof,
) -> Result<(), String> {
    let expected_id = parameters.key_for_role(proof.role);
    if &key_set_id_for_role(proof.role, &proof.signer_keys) != expected_id {
        return Err("Retirement signer keys do not match the claimed role".to_string());
    }
    let payload = RetirementV1::from_parameters(parameters, proof.role);
    let bytes = encode_cbor(&payload)?;
    proof
        .signer_keys
        .verify_exact(
            HYBRID_DEFAULT,
            BLOB_RETIREMENT_SIG_DOMAIN,
            &bytes,
            &proof.signature,
        )
        .map_err(|e| format!("Invalid retirement signature: {e}"))
}

impl BlobParametersV1 {
    pub fn new(
        sha256: [u8; 32],
        uploader: [u8; 32],
        owner_founding: [u8; 32],
        owner_current: [u8; 32],
    ) -> Self {
        Self {
            sha256,
            uploader,
            owner_founding,
            owner_current,
        }
    }

    /// 32-byte KeySetId authorized for a specific retirement role.
    pub fn key_for_role(&self, role: RetirementRole) -> &[u8; 32] {
        match role {
            RetirementRole::Uploader => &self.uploader,
            RetirementRole::OwnerFounding => &self.owner_founding,
            RetirementRole::OwnerCurrent => &self.owner_current,
        }
    }

    /// Which role, if any, this [`VerifyingKeySet`] holds for the blob.
    pub fn role_of(&self, keys: &VerifyingKeySet) -> Option<RetirementRole> {
        if uploader_key_set_id(keys) == self.uploader {
            return Some(RetirementRole::Uploader);
        }
        let owner_id = board_owner_key_set_id(keys);
        if owner_id == self.owner_founding {
            Some(RetirementRole::OwnerFounding)
        } else if owner_id == self.owner_current {
            Some(RetirementRole::OwnerCurrent)
        } else {
            None
        }
    }
}

impl BlobStateV1 {
    pub fn live(
        parameters: &BlobParametersV1,
        mime: String,
        width: u32,
        height: u32,
        data: Vec<u8>,
    ) -> Self {
        Self {
            uploader: parameters.uploader,
            uploader_keys: None,
            mime,
            width,
            height,
            data,
            chunks: Vec::new(),
            nonce: None,
            secret_version: None,
            retired: false,
            retirement: None,
            live_signature: None,
        }
    }

    /// Manifest state for a payload split into chunks.
    pub fn manifest(
        parameters: &BlobParametersV1,
        mime: String,
        width: u32,
        height: u32,
        chunks: Vec<ChunkRef>,
    ) -> Self {
        Self {
            uploader: parameters.uploader,
            uploader_keys: None,
            mime,
            width,
            height,
            data: Vec::new(),
            chunks,
            nonce: None,
            secret_version: None,
            retired: false,
            retirement: None,
            live_signature: None,
        }
    }

    /// Mark the payload as sealed with the board or section secret.
    pub fn sealed(mut self, nonce: [u8; 12], secret_version: u32) -> Self {
        self.nonce = Some(nonce);
        self.secret_version = Some(secret_version);
        self
    }

    /// Sign the live blob metadata and parameter hash with a `HYBRID_DEFAULT`
    /// uploader [`SigningKeySet`], deriving `uploader_keys` directly from it.
    /// Must be called after any `.sealed(...)` call.
    pub fn sign_live(
        self,
        parameters: &BlobParametersV1,
        uploader_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let uploader_keys = uploader_sk.verifying_keys();
        self.sign_live_with_keys(parameters, uploader_keys, uploader_sk)
    }

    /// Sign the live blob metadata with an explicit `uploader_keys` identity
    /// (for identities carrying extra algorithms beyond `HYBRID_DEFAULT`) and a
    /// `HYBRID_DEFAULT` [`SigningKeySet`].
    pub fn sign_live_with_keys(
        mut self,
        parameters: &BlobParametersV1,
        uploader_keys: VerifyingKeySet,
        uploader_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let meta = self.live_metadata(parameters);
        self.uploader_keys = Some(uploader_keys);
        self.live_signature = Some(blob_live_sign(&meta, uploader_sk)?);
        Ok(self)
    }

    pub fn live_metadata(&self, parameters: &BlobParametersV1) -> LiveMetadataV1 {
        LiveMetadataV1 {
            sha256: parameters.sha256,
            mime: self.mime.clone(),
            width: self.width,
            height: self.height,
            nonce: self.nonce,
            secret_version: self.secret_version,
            is_manifest: self.is_manifest(),
        }
    }

    /// Total stored bytes: the data itself or the sum of the chunks.
    pub fn stored_len(&self) -> usize {
        if self.chunks.is_empty() {
            self.data.len()
        } else {
            self.chunks
                .iter()
                .fold(0usize, |acc, chunk| acc.saturating_add(chunk.bytes as usize))
        }
    }

    pub fn is_manifest(&self) -> bool {
        !self.chunks.is_empty()
    }

    pub fn validate(&self, parameters: &BlobParametersV1) -> Result<(), String> {
        if self.uploader != parameters.uploader {
            return Err("Blob uploader does not match the contract parameters".to_string());
        }
        if self.retired {
            let Some(proof) = self.retirement.as_ref() else {
                return Err("Retired blob has no retirement proof".to_string());
            };
            if self.uploader_keys.is_some() {
                return Err("Retired blob cannot carry uploader verifying keys".to_string());
            }
            if self.live_signature.is_some() {
                return Err("Retired blob cannot carry a live metadata signature".to_string());
            }
            if !self.mime.is_empty() {
                return Err("Retired blob must have an empty mime type".to_string());
            }
            if self.width != 0 || self.height != 0 {
                return Err("Retired blob must have zero dimensions".to_string());
            }
            if !self.data.is_empty() || !self.chunks.is_empty() {
                return Err("Retired blob still carries content".to_string());
            }
            if self.nonce.is_some() || self.secret_version.is_some() {
                return Err("Retired blob still carries a seal".to_string());
            }
            blob_verify_retirement(parameters, proof)?;
            return Ok(());
        }

        // Perform all cheap O(1) structural and bounds checks BEFORE running
        // expensive ML-DSA-65 signature verification or hashing up to 1 MiB.
        if self.retirement.is_some() {
            return Err("A live blob cannot carry a retirement proof".to_string());
        }
        if self.nonce.is_some() != self.secret_version.is_some() {
            return Err("A sealed blob needs both a nonce and a secret version".to_string());
        }
        if !ALLOWED_MIME_TYPES.contains(&self.mime.as_str()) {
            return Err(format!("Blob mime type not allowed: {}", self.mime));
        }
        if self.width == 0
            || self.height == 0
            || self.width > MAX_DIMENSION
            || self.height > MAX_DIMENSION
        {
            return Err(format!(
                "Blob dimensions {}x{} are not valid",
                self.width, self.height
            ));
        }

        if self.chunks.is_empty() {
            if self.data.is_empty() {
                return Err("Blob payload is empty".to_string());
            }
            if self.data.len() > MAX_BLOB_BYTES {
                return Err(format!(
                    "Blob payload {} exceeds the {} bytes limit",
                    self.data.len(),
                    MAX_BLOB_BYTES
                ));
            }
        } else {
            if !self.data.is_empty() {
                return Err("A manifest cannot also carry payload bytes".to_string());
            }
            if self.chunks.len() > MAX_CHUNKS {
                return Err(format!(
                    "Blob has {} chunks, the limit is {}",
                    self.chunks.len(),
                    MAX_CHUNKS
                ));
            }
            let mut seen = std::collections::HashSet::with_capacity(self.chunks.len());
            for chunk in &self.chunks {
                if chunk.instance == [0u8; 32] || chunk.sha256 == [0u8; 32] {
                    return Err("A chunk needs a contract and a hash".to_string());
                }
                if chunk.bytes == 0 || chunk.bytes as usize > CHUNK_BYTES {
                    return Err(format!(
                        "Chunk size {} is outside 1..={}",
                        chunk.bytes, CHUNK_BYTES
                    ));
                }
                if !seen.insert(chunk.instance) {
                    return Err("Duplicate chunk contract".to_string());
                }
            }
        }

        let Some(uploader_keys) = self.uploader_keys.as_ref() else {
            return Err("Live blob is missing uploader verifying keys".to_string());
        };
        let Some(live_sig) = self.live_signature.as_ref() else {
            return Err("Live blob is missing uploader metadata signature".to_string());
        };
        let meta = self.live_metadata(parameters);
        blob_verify_live(&meta, &parameters.uploader, uploader_keys, live_sig)?;

        if self.chunks.is_empty() {
            if sha256(&self.data) != parameters.sha256 {
                return Err("Blob payload does not match the parameter hash".to_string());
            }
        } else if manifest_sha256(&self.chunks) != parameters.sha256 {
            return Err("Chunk manifest does not match the parameter hash".to_string());
        }
        Ok(())
    }

    /// Build the retired state given the blob contract parameters and a signer
    /// whose role the caller knows. The signature binds `(sha256, uploader,
    /// owner_founding, owner_current, role)` so retirement proofs cannot be
    /// replayed across contracts or roles.
    ///
    /// `signer_keys` is the signer's full [`VerifyingKeySet`] (e.g. 3-alg for
    /// board owners), while `signer_sk` must be the matching [`HYBRID_DEFAULT`]
    /// [`SigningKeySet`].
    pub fn retired_by(
        parameters: &BlobParametersV1,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
        role: RetirementRole,
    ) -> Result<BlobStateV1, String> {
        let payload = RetirementV1::from_parameters(parameters, role);
        let signature = blob_retirement_sign(&payload, signer_sk)?;
        Ok(BlobStateV1 {
            uploader: parameters.uploader,
            uploader_keys: None,
            mime: String::new(),
            width: 0,
            height: 0,
            data: Vec::new(),
            chunks: Vec::new(),
            nonce: None,
            secret_version: None,
            retired: true,
            retirement: Some(RetirementProof {
                signer_keys,
                signature,
                role,
            }),
            live_signature: None,
        })
    }

    /// Build the retired state, signed by `signer_sk` for identity `signer_keys`.
    /// Fails when `signer_keys` is not allowed to retire this blob.
    pub fn retire(
        &self,
        parameters: &BlobParametersV1,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        if self.uploader != parameters.uploader {
            return Err("Blob uploader does not match the contract parameters".to_string());
        }
        let role = parameters
            .role_of(&signer_keys)
            .ok_or("This key is not allowed to retire the blob")?;
        Self::retired_by(parameters, signer_keys, signer_sk, role)
    }
}

/// Merge an update into the current state. Retirement wins and is final: a
/// retired blob can never come back with content. Ties (both retired or both
/// live with differing metadata) are broken deterministically so merging is
/// commutative across peers.
pub fn merge_states(
    current: &BlobStateV1,
    incoming: &BlobStateV1,
    parameters: &BlobParametersV1,
) -> Result<BlobStateV1, String> {
    current.validate(parameters)?;
    incoming.validate(parameters)?;
    match (current.retired, incoming.retired) {
        (true, false) => Ok(current.clone()),
        (false, true) => Ok(incoming.clone()),
        _ => {
            if current == incoming {
                return Ok(current.clone());
            }
            if !current.retired && current.is_manifest() != incoming.is_manifest() {
                return if incoming.is_manifest() {
                    Ok(incoming.clone())
                } else {
                    Ok(current.clone())
                };
            }
            let current_hash = canonical_blob_hash(current)?;
            let incoming_hash = canonical_blob_hash(incoming)?;
            if incoming_hash < current_hash {
                Ok(incoming.clone())
            } else {
                Ok(current.clone())
            }
        }
    }
}

/// Compute SHA-256 of the canonical CBOR encoding of `state` by streaming
/// directly into the hasher without allocating a full serialized buffer.
pub fn canonical_blob_hash(state: &BlobStateV1) -> Result<[u8; 32], String> {
    let mut writer = Sha256Writer(Sha256::new());
    ciborium::ser::into_writer(state, &mut writer)
        .map_err(|e| format!("failed to serialize blob state for hashing: {e}"))?;
    Ok(writer.0.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER_ALGS: &[AlgId] = &[
        AlgId::ED25519,
        AlgId::ML_DSA_65,
        AlgId::SLH_DSA_SHA2_128S,
    ];

    struct TestIdentity {
        vks: VerifyingKeySet,
        hybrid_sk: SigningKeySet,
        seed: [u8; 32],
    }

    fn member_id(byte: u8) -> TestIdentity {
        let seed = [byte; 32];
        let hybrid_sk = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT).expect("member sk");
        let vks = hybrid_sk.verifying_keys();
        TestIdentity {
            vks,
            hybrid_sk,
            seed,
        }
    }

    fn owner_id(byte: u8) -> TestIdentity {
        let seed = [byte; 32];
        let vks = SigningKeySet::from_seed(&seed, OWNER_ALGS)
            .expect("owner full sk")
            .verifying_keys();
        let hybrid_sk = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT).expect("owner hybrid sk");
        TestIdentity {
            vks,
            hybrid_sk,
            seed,
        }
    }

    fn keys() -> (TestIdentity, TestIdentity, TestIdentity, TestIdentity) {
        (member_id(1), owner_id(2), owner_id(3), member_id(4))
    }

    fn setup() -> (BlobParametersV1, BlobStateV1, [TestIdentity; 3]) {
        let (uploader, founding, current, _stranger) = keys();
        let data = b"fake image bytes".to_vec();
        let parameters = BlobParametersV1::new(
            sha256(&data),
            uploader_key_set_id(&uploader.vks),
            board_owner_key_set_id(&founding.vks),
            board_owner_key_set_id(&current.vks),
        );
        let state = BlobStateV1::live(
            &parameters,
            "image/webp".to_string(),
            800,
            600,
            data,
        )
        .sign_live(&parameters, &uploader.hybrid_sk)
        .expect("sign_live");
        (parameters, state, [uploader, founding, current])
    }

    #[test]
    fn a_live_blob_validates_and_a_wrong_hash_does_not() {
        let (parameters, state, _) = setup();
        state.validate(&parameters).expect("valid blob");

        let mut tampered = state.clone();
        tampered.data = b"other bytes".to_vec();
        assert!(tampered.validate(&parameters).is_err());

        let mut empty = state.clone();
        empty.data.clear();
        assert!(empty.validate(&parameters).is_err());
    }

    #[test]
    fn live_metadata_tampering_and_alg_downgrade_are_rejected() {
        let (parameters, state, signers) = setup();
        let mut forged_nonce = state.clone().sealed([9u8; 12], 42);
        assert!(forged_nonce.validate(&parameters).is_err());
        assert!(merge_states(&state, &forged_nonce, &parameters).is_err());

        // Unsigned live state is rejected.
        forged_nonce.live_signature = None;
        assert!(forged_nonce.validate(&parameters).is_err());

        // Missing uploader_keys is rejected.
        let mut no_keys = state.clone();
        no_keys.uploader_keys = None;
        assert!(no_keys.validate(&parameters).is_err());

        // Metadata signed by a non-uploader key is rejected.
        let wrong_signer = state
            .clone()
            .sign_live(&parameters, &signers[1].hybrid_sk)
            .expect("sign_live");
        assert!(wrong_signer.validate(&parameters).is_err());

        // Ed25519-only signature is rejected by verify_exact(HYBRID_DEFAULT).
        let ed_only_sk =
            SigningKeySet::from_seed(&signers[0].seed, &[AlgId::ED25519]).expect("ed sk");
        let ed_only_sig = blob_live_sign(&state.live_metadata(&parameters), &ed_only_sk).unwrap();
        let mut ed_only_state = state.clone();
        ed_only_state.live_signature = Some(ed_only_sig);
        assert!(ed_only_state.validate(&parameters).is_err());
    }

    #[test]
    fn the_uploader_and_both_three_alg_owners_can_retire_the_blob() {
        let (parameters, state, signers) = setup();
        for signer in &signers {
            let retired = state
                .retire(&parameters, signer.vks.clone(), &signer.hybrid_sk)
                .expect("retire");
            retired.validate(&parameters).expect("retired state verifies");
            assert!(retired.retired);
            assert!(retired.data.is_empty());
            assert!(retired.uploader_keys.is_none());
        }

        let (_, _, _, stranger) = keys();
        assert!(state
            .retire(&parameters, stranger.vks.clone(), &stranger.hybrid_sk)
            .is_err());
    }

    #[test]
    fn manifest_live_signature_cannot_be_replayed_as_raw_data_blob() {
        let (uploader, founding, current, _stranger) = keys();
        let chunks = vec![ChunkRef {
            instance: [7u8; 32],
            sha256: [8u8; 32],
            bytes: 1024,
        }];
        let mhash = manifest_sha256(&chunks);
        let parameters = BlobParametersV1::new(
            mhash,
            uploader_key_set_id(&uploader.vks),
            board_owner_key_set_id(&founding.vks),
            board_owner_key_set_id(&current.vks),
        );
        let manifest = BlobStateV1::manifest(
            &parameters,
            "image/webp".to_string(),
            1200,
            800,
            chunks.clone(),
        )
        .sign_live(&parameters, &uploader.hybrid_sk)
        .expect("sign manifest");
        manifest.validate(&parameters).expect("manifest verifies");

        // An attacker serializes BlobManifestV1 into raw `data` whose SHA-256
        // collides with `manifest_sha256(&chunks)` and replays `live_signature`.
        let mut raw_cbor = Vec::new();
        ciborium::ser::into_writer(&BlobManifestV1 { chunks }, &mut raw_cbor).expect("cbor");
        assert_eq!(sha256(&raw_cbor), mhash);

        let mut confused = BlobStateV1::live(
            &parameters,
            manifest.mime.clone(),
            manifest.width,
            manifest.height,
            raw_cbor,
        );
        confused.uploader_keys = manifest.uploader_keys.clone();
        confused.live_signature = manifest.live_signature.clone();

        // Must be rejected because `LiveMetadataV1::is_manifest` is signed!
        assert!(confused.validate(&parameters).is_err());
        assert!(merge_states(&manifest, &confused, &parameters).is_err());
    }

    #[test]
    fn a_retirement_cannot_be_forged_or_carry_extra_signature_algs() {
        let (parameters, state, signers) = setup();
        let mut retired = state
            .retire(&parameters, signers[0].vks.clone(), &signers[0].hybrid_sk)
            .expect("retire");
        let proof = retired.retirement.as_mut().expect("proof");
        // Claim another role with the uploader's signature.
        proof.role = RetirementRole::OwnerFounding;
        assert!(retired.validate(&parameters).is_err());

        let mut restored = state
            .retire(&parameters, signers[0].vks.clone(), &signers[0].hybrid_sk)
            .expect("retire");
        restored.retirement = None;
        assert!(restored.validate(&parameters).is_err());
        restored.retirement = Some(RetirementProof {
            signer_keys: signers[0].vks.clone(),
            signature: blob_retirement_sign(
                &RetirementV1 {
                    sha256: [9u8; 32],
                    uploader: parameters.uploader,
                    owner_founding: parameters.owner_founding,
                    owner_current: parameters.owner_current,
                    role: RetirementRole::Uploader,
                },
                &signers[0].hybrid_sk,
            )
            .unwrap(),
            role: RetirementRole::Uploader,
        });
        assert!(restored.validate(&parameters).is_err());

        // Extra SLH-DSA signature beyond HYBRID_DEFAULT is rejected by verify_exact.
        let full_owner_sk =
            SigningKeySet::from_seed(&signers[1].seed, OWNER_ALGS).expect("full owner sk");
        let extra_sig_retired = state
            .retire(&parameters, signers[1].vks.clone(), &full_owner_sk)
            .expect("signed with 3 algs");
        assert!(extra_sig_retired.validate(&parameters).is_err());
    }

    #[test]
    fn retirement_wins_and_cannot_be_undone() {
        let (parameters, state, signers) = setup();
        let retired = state
            .retire(&parameters, signers[0].vks.clone(), &signers[0].hybrid_sk)
            .expect("retire");

        let merged = merge_states(&retired, &state, &parameters).expect("merge");
        assert!(merged.retired);
        assert!(merged.data.is_empty());

        let merged = merge_states(&state, &retired, &parameters).expect("merge");
        assert!(merged.retired);

        // A peer cannot bring a retired blob back to life.
        let mut revived = retired.clone();
        revived.retired = false;
        revived.data = state.data.clone();
        assert!(revived.validate(&parameters).is_err());
    }

    fn manifest_params(chunks: &[ChunkRef]) -> BlobParametersV1 {
        let (uploader, founding, current, _) = keys();
        BlobParametersV1::new(
            manifest_sha256(chunks),
            uploader_key_set_id(&uploader.vks),
            board_owner_key_set_id(&founding.vks),
            board_owner_key_set_id(&current.vks),
        )
    }

    #[test]
    fn a_manifest_validates_and_checks_its_chunk_list() {
        let (uploader, _, _, _) = keys();
        let chunks = vec![
            ChunkRef {
                instance: [11u8; 32],
                sha256: [12u8; 32],
                bytes: CHUNK_BYTES as u32,
            },
            ChunkRef {
                instance: [21u8; 32],
                sha256: [22u8; 32],
                bytes: 500,
            },
        ];
        let parameters = manifest_params(&chunks);
        let state = BlobStateV1::manifest(
            &parameters,
            "image/webp".to_string(),
            800,
            600,
            chunks.clone(),
        )
        .sign_live(&parameters, &uploader.hybrid_sk)
        .expect("sign_live");
        state.validate(&parameters).expect("a manifest passes");
        assert!(state.is_manifest());
        assert_eq!(state.stored_len(), CHUNK_BYTES + 500);

        // The parameter hash covers the chunk list.
        let mut other = parameters.clone();
        other.sha256 = [9u8; 32];
        assert!(state.validate(&other).is_err());

        let mut with_data = state.clone();
        with_data.data = b"extra".to_vec();
        assert!(with_data.validate(&parameters).is_err());

        let mut duplicated = chunks.clone();
        duplicated[1].instance = duplicated[0].instance;
        let duplicated_parameters = manifest_params(&duplicated);
        let duplicated_state = BlobStateV1::manifest(
            &duplicated_parameters,
            "image/webp".to_string(),
            800,
            600,
            duplicated,
        )
        .sign_live(&duplicated_parameters, &uploader.hybrid_sk)
        .expect("sign_live");
        assert!(duplicated_state.validate(&duplicated_parameters).is_err());

        let mut oversized = chunks.clone();
        oversized[0].bytes = (CHUNK_BYTES + 1) as u32;
        let oversized_parameters = manifest_params(&oversized);
        let oversized_state = BlobStateV1::manifest(
            &oversized_parameters,
            "image/webp".to_string(),
            800,
            600,
            oversized,
        )
        .sign_live(&oversized_parameters, &uploader.hybrid_sk)
        .expect("sign_live");
        assert!(oversized_state.validate(&oversized_parameters).is_err());

        let mut empty_chunk = chunks.clone();
        empty_chunk[0].bytes = 0;
        let empty_parameters = manifest_params(&empty_chunk);
        let empty_state = BlobStateV1::manifest(
            &empty_parameters,
            "image/webp".to_string(),
            800,
            600,
            empty_chunk,
        )
        .sign_live(&empty_parameters, &uploader.hybrid_sk)
        .expect("sign_live");
        assert!(empty_state.validate(&empty_parameters).is_err());
    }

    #[test]
    fn a_sealed_blob_carries_a_nonce_and_a_version() {
        let (parameters, state, signers) = setup();
        let sealed = state
            .clone()
            .sealed([7u8; 12], 3)
            .sign_live(&parameters, &signers[0].hybrid_sk)
            .expect("sign_live");
        sealed.validate(&parameters).expect("a sealed blob passes");

        let mut half = sealed.clone();
        half.secret_version = None;
        let half = half
            .sign_live(&parameters, &signers[0].hybrid_sk)
            .expect("sign_live");
        assert!(half.validate(&parameters).is_err());
    }

    #[test]
    fn retiring_a_manifest_drops_the_chunks() {
        let chunks = vec![ChunkRef {
            instance: [31u8; 32],
            sha256: [32u8; 32],
            bytes: CHUNK_BYTES as u32,
        }];
        let parameters = manifest_params(&chunks);
        let (uploader, _, _, _) = keys();
        let state = BlobStateV1::manifest(
            &parameters,
            "image/webp".to_string(),
            800,
            600,
            chunks,
        )
        .sign_live(&parameters, &uploader.hybrid_sk)
        .expect("sign_live");
        let retired = state
            .retire(&parameters, uploader.vks.clone(), &uploader.hybrid_sk)
            .expect("retire");
        retired.validate(&parameters).expect("retired manifest verifies");
        assert!(retired.chunks.is_empty());
        assert!(retired.nonce.is_none());
    }

    #[test]
    fn a_client_built_retirement_matches_the_contract_rules() {
        let (parameters, _state, signers) = setup();
        let retired = BlobStateV1::retired_by(
            &parameters,
            signers[0].vks.clone(),
            &signers[0].hybrid_sk,
            RetirementRole::Uploader,
        )
        .expect("retired_by");
        retired.validate(&parameters).expect("a valid retirement");
        assert!(retired.retired);
        assert!(retired.data.is_empty());

        let wrong_role = BlobStateV1::retired_by(
            &parameters,
            signers[0].vks.clone(),
            &signers[0].hybrid_sk,
            RetirementRole::OwnerCurrent,
        )
        .expect("retired_by");
        assert!(wrong_role.validate(&parameters).is_err());
    }

    #[test]
    fn a_manifest_chunk_can_be_retired_by_an_owner() {
        let (uploader, founding, current, _) = keys();
        let chunk_data = vec![7u8; 1024];
        let parameters = BlobParametersV1::new(
            sha256(&chunk_data),
            uploader_key_set_id(&uploader.vks),
            board_owner_key_set_id(&founding.vks),
            board_owner_key_set_id(&current.vks),
        );
        let state = BlobStateV1::live(
            &parameters,
            "image/webp".to_string(),
            10,
            10,
            chunk_data,
        )
        .sign_live(&parameters, &uploader.hybrid_sk)
        .expect("sign_live");
        let retired = state
            .retire(&parameters, current.vks.clone(), &current.hybrid_sk)
            .expect("retire the chunk");
        retired
            .validate(&parameters)
            .expect("a retired chunk verifies");
        assert!(retired.retired);
        assert!(retired.data.is_empty());
        assert!(retired.mime.is_empty());
        assert_eq!(retired.width, 0);
        assert_eq!(retired.height, 0);
    }

    #[test]
    fn retired_blob_rejects_tampered_metadata() {
        let (parameters, state, signers) = setup();
        let retired = state
            .retire(&parameters, signers[0].vks.clone(), &signers[0].hybrid_sk)
            .expect("retire");
        assert!(retired.mime.is_empty());
        assert_eq!(retired.width, 0);
        assert_eq!(retired.height, 0);
        retired.validate(&parameters).expect("canonical retired passes");

        // Any peer attempting to vary mime/width/height/uploader_keys to grind a lower
        // canonical_blob_hash must be rejected.
        let mut bad_mime = retired.clone();
        bad_mime.mime = "image/png".to_string();
        assert!(bad_mime.validate(&parameters).is_err());
        assert!(merge_states(&retired, &bad_mime, &parameters).is_err());

        let mut bad_width = retired.clone();
        bad_width.width = 1;
        assert!(bad_width.validate(&parameters).is_err());

        let mut bad_height = retired.clone();
        bad_height.height = 1;
        assert!(bad_height.validate(&parameters).is_err());

        let mut with_live_sig = retired.clone();
        with_live_sig.live_signature = state.live_signature.clone();
        assert!(with_live_sig.validate(&parameters).is_err());

        let mut with_uploader_keys = retired.clone();
        with_uploader_keys.uploader_keys = state.uploader_keys.clone();
        assert!(with_uploader_keys.validate(&parameters).is_err());

        // retired_by also normalizes mime/width/height.
        let client_retired = BlobStateV1::retired_by(
            &parameters,
            signers[1].vks.clone(),
            &signers[1].hybrid_sk,
            RetirementRole::OwnerFounding,
        )
        .expect("retired_by");
        assert!(client_retired.mime.is_empty());
        assert_eq!(client_retired.width, 0);
        assert_eq!(client_retired.height, 0);
        client_retired
            .validate(&parameters)
            .expect("client retired passes");

        // Merging two distinct valid retirements is commutative and deterministic.
        let ab = merge_states(&retired, &client_retired, &parameters).expect("ab");
        let ba = merge_states(&client_retired, &retired, &parameters).expect("ba");
        assert_eq!(ab, ba);
        // Fixpoint: merging a valid state with itself is unchanged.
        assert_eq!(
            merge_states(&ab, &ab, &parameters).expect("fixpoint"),
            ab
        );
    }

    #[test]
    fn single_blob_caps_at_one_mib_while_manifest_allows_larger_images() {
        let (uploader, founding, current, _) = keys();
        let oversized = vec![0xABu8; MAX_BLOB_BYTES + 1];
        let params = BlobParametersV1::new(
            sha256(&oversized),
            uploader_key_set_id(&uploader.vks),
            board_owner_key_set_id(&founding.vks),
            board_owner_key_set_id(&current.vks),
        );
        let state = BlobStateV1::live(&params, "image/png".to_string(), 100, 100, oversized)
            .sign_live(&params, &uploader.hybrid_sk)
            .expect("sign_live");
        assert!(state.validate(&params).is_err());

        // The exact same total size split across two 1 MiB-bounded chunks passes.
        let chunks = vec![
            ChunkRef {
                instance: [1u8; 32],
                sha256: [2u8; 32],
                bytes: CHUNK_BYTES as u32,
            },
            ChunkRef {
                instance: [3u8; 32],
                sha256: [4u8; 32],
                bytes: 1,
            },
        ];
        let m_params = manifest_params(&chunks);
        let m_state = BlobStateV1::manifest(
            &m_params,
            "image/png".to_string(),
            100,
            100,
            chunks,
        )
        .sign_live(&m_params, &uploader.hybrid_sk)
        .expect("sign_live");
        m_state.validate(&m_params).expect("chunked manifest passes");
        assert_eq!(m_state.stored_len(), MAX_BLOB_BYTES + 1);
    }

    #[test]
    fn retirement_proof_is_bound_to_parameters_and_role() {
        let (params_a, state_a, signers) = setup();
        let other_board_owner = owner_id(9);
        let params_b = BlobParametersV1::new(
            params_a.sha256,
            params_a.uploader,
            board_owner_key_set_id(&other_board_owner.vks),
            board_owner_key_set_id(&other_board_owner.vks),
        );

        let retired_a = state_a
            .retire(&params_a, signers[0].vks.clone(), &signers[0].hybrid_sk)
            .expect("retire on board A");
        retired_a.validate(&params_a).expect("valid on board A");
        assert!(
            retired_a.validate(&params_b).is_err(),
            "retirement signed for board A must not replay onto board B with same sha256 & uploader"
        );

        // Even when the same key is both uploader and founding owner, a retirement signed
        // for Uploader cannot be replayed with proof.role mutated to OwnerFounding.
        let dual_params = BlobParametersV1::new(
            params_a.sha256,
            uploader_key_set_id(&signers[1].vks),
            board_owner_key_set_id(&signers[1].vks),
            params_a.owner_current,
        );
        let _dual_live = BlobStateV1::live(
            &dual_params,
            "image/webp".to_string(),
            10,
            10,
            b"fake image bytes".to_vec(),
        )
        .sign_live_with_keys(&dual_params, signers[1].vks.clone(), &signers[1].hybrid_sk)
        .expect("sign_live_with_keys");
        let mut dual_retired = BlobStateV1::retired_by(
            &dual_params,
            signers[1].vks.clone(),
            &signers[1].hybrid_sk,
            RetirementRole::Uploader,
        )
        .expect("retired_by");
        dual_retired
            .validate(&dual_params)
            .expect("valid uploader retirement");
        dual_retired.retirement.as_mut().unwrap().role = RetirementRole::OwnerFounding;
        assert!(
            dual_retired.validate(&dual_params).is_err(),
            "role field must be cryptographically bound by RetirementV1"
        );
    }

    #[test]
    fn full_one_mib_incompressible_blob_serializes_under_state_cap() {
        let (uploader, founding, current, _) = keys();
        // Deterministic pseudo-random incompressible 1 MiB payload with values across 0..=255
        // (including bytes >= 24 that previously expanded to 2 bytes each in CBOR integer arrays).
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let payload: Vec<u8> = (0..MAX_BLOB_BYTES)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xff) as u8
            })
            .collect();
        let params = BlobParametersV1::new(
            sha256(&payload),
            uploader_key_set_id(&uploader.vks),
            board_owner_key_set_id(&founding.vks),
            board_owner_key_set_id(&current.vks),
        );
        let state = BlobStateV1::live(&params, "image/webp".to_string(), 1920, 1080, payload)
            .sealed([0x5Au8; 12], 1)
            .sign_live(&params, &uploader.hybrid_sk)
            .expect("sign_live");
        state.validate(&params).expect("1 MiB blob validates");

        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&state, &mut encoded).expect("cbor encode");
        assert!(
            encoded.len() <= MAX_BLOB_STATE_BYTES,
            "1 MiB blob CBOR ({} bytes) must fit within MAX_BLOB_STATE_BYTES ({MAX_BLOB_STATE_BYTES})",
            encoded.len()
        );
        // Streaming canonical_blob_hash must match SHA-256 of buffered CBOR encoding exactly.
        assert_eq!(canonical_blob_hash(&state).unwrap(), sha256(&encoded));
        let decoded: BlobStateV1 =
            ciborium::de::from_reader(encoded.as_slice()).expect("cbor decode");
        assert_eq!(decoded, state);
    }

    #[test]
    fn o1_validation_rejects_bad_mime_dims_and_size_before_pq_signature_check() {
        let (params, mut state, _) = setup();
        // Strip signature/keys so PQ check would return "missing uploader..." if reached first.
        state.uploader_keys = None;
        state.live_signature = None;

        let mut bad_mime = state.clone();
        bad_mime.mime = "text/html".to_string();
        assert!(bad_mime.validate(&params).unwrap_err().contains("mime"));

        let mut bad_dims = state.clone();
        bad_dims.width = 0;
        assert!(bad_dims.validate(&params).unwrap_err().contains("dimensions"));

        let mut bad_size = state.clone();
        bad_size.data = vec![0u8; MAX_BLOB_BYTES + 1];
        assert!(bad_size.validate(&params).unwrap_err().contains("exceeds"));
    }
}
