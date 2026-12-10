//! Shared types and deterministic CRDT validation for the isolated unified
//! Media v2 contract (`fora-media-v2-contract`).
//!
//! Designed for BOTH Imageboards and Forums without modifying legacy
//! `fora-blob` or `fora-file-contract` WASM hashes:
//! - Unified images (`image/png`, `image/jpeg`, `image/webp`, `image/gif`,
//!   `image/avif`) + HTML5 videos (`video/webm`, `video/mp4`, `video/ogg`,
//!   `video/quicktime`), up to 20 MiB split in 1 MiB chunks.
//! - Optional E2E symmetric encryption for private forums/boards.
//! - Hybrid post-quantum (`Ed25519 + ML-DSA-65`) live metadata & retirement
//!   signatures.
//! - **Owner-delegated Safety Mod physical retirement (`1-of-N` or `2-of-N`)**:
//!   an Owner can issue signed `SafetyModDelegationV1` certificates allowing
//!   delegated Safety Mods / Forum Staff to physically retire illegal media
//!   bytes from Freenet immediately without waiting for the Owner — even if
//!   the Safety Mod was appointed *after* the media was uploaded.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u16 = 1;
pub const IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-identity";
pub const MEDIA_V2_LIVE_SIG_DOMAIN: &[u8] = b"fora-v2-media-live-sig";
pub const MEDIA_V2_RETIRE_SIG_DOMAIN: &[u8] = b"fora-v2-media-retire-sig";
pub const MEDIA_V2_DELEGATION_DOMAIN: &[u8] = b"fora-v2-safety-mod-delegation";

/// 1 MiB chunk ceiling (keeps every Freenet contract transfer fast on slow links).
pub const CHUNK_BYTES: usize = 1024 * 1024;
pub const MAX_CHUNKS: usize = 20;
pub const MAX_TOTAL_MEDIA_BYTES: u64 = (CHUNK_BYTES * MAX_CHUNKS) as u64;
pub const MAX_MEDIA_STATE_BYTES: usize = CHUNK_BYTES + 96 * 1024;
pub const MAX_FILENAME_BYTES: usize = 180;
pub const MAX_DIMENSION: u32 = 20_000;
pub const MAX_DELEGATED_QUORUM: u8 = 5;
/// Inline WebP preview thumbnail ceiling (16 KiB) embedded in `MediaRefV2`.
pub const MAX_THUMB_WEBP_BYTES: usize = 16 * 1024;

pub fn is_valid_webp_thumb(bytes: &[u8]) -> bool {
    bytes.len() >= 12
        && bytes.len() <= MAX_THUMB_WEBP_BYTES
        && &bytes[0..4] == b"RIFF"
        && &bytes[8..12] == b"WEBP"
}

mod opt_serde_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(bytes) => serde_bytes::serialize(bytes, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt: Option<serde_bytes::ByteBuf> = serde::Deserialize::deserialize(d)?;
        Ok(opt.map(|b| b.into_vec()))
    }
}

/// Safe non-executable image & video MIME types allowed natively in Media v2.
/// SVG, HTML, JS, and active document formats are intentionally excluded.
pub const ALLOWED_MEDIA_V2_MIME_TYPES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/avif",
    "video/webm",
    "video/mp4",
    "video/ogg",
    "video/quicktime",
    "application/octet-stream",
];

pub fn is_allowed_media_v2_mime(mime: &str) -> bool {
    ALLOWED_MEDIA_V2_MIME_TYPES.contains(&mime)
}

pub fn is_video_mime(mime: &str) -> bool {
    matches!(
        mime,
        "video/webm" | "video/mp4" | "video/ogg" | "video/quicktime"
    )
}

pub fn is_image_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/png" | "image/jpeg" | "image/webp" | "image/gif" | "image/avif"
    )
}

pub fn identity_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(IDENTITY_KEY_DOMAIN, keys).expect("static domain")
}

pub fn media_sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("media")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | '"' | '\'' | '|' | '?' | '*'))
        .collect();
    let mut out = String::new();
    for ch in cleaned.chars() {
        if out.len() + ch.len_utf8() > MAX_FILENAME_BYTES {
            break;
        }
        out.push(ch);
    }
    let trimmed = out.trim().trim_start_matches('.');
    if trimmed.is_empty() {
        "media.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaParametersV2 {
    pub protocol_version: u16,
    /// SHA-256 of the stored single payload (or `manifest_sha256(&chunks)` for manifests).
    pub sha256: [u8; 32],
    /// 32-byte KeySetId of the uploader (ephemeral or persistent).
    pub uploader: [u8; 32],
    /// Founding owner of the board/forum (`IDENTITY_KEY_DOMAIN`).
    pub owner_founding: [u8; 32],
    /// Current owner of the board/forum at upload time.
    pub owner_current: [u8; 32],
}

impl MediaParametersV2 {
    pub fn new(
        sha256: [u8; 32],
        uploader: [u8; 32],
        owner_founding: [u8; 32],
        owner_current: [u8; 32],
    ) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            sha256,
            uploader,
            owner_founding,
            owner_current,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported media-v2 protocol version {}",
                self.protocol_version
            ));
        }
        Ok(())
    }

    pub fn key_for_role(&self, role: DirectRetirementRole) -> &[u8; 32] {
        match role {
            DirectRetirementRole::Uploader => &self.uploader,
            DirectRetirementRole::OwnerFounding => &self.owner_founding,
            DirectRetirementRole::OwnerCurrent => &self.owner_current,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaChunkRefV2 {
    pub instance: [u8; 32],
    pub sha256: [u8; 32],
    pub bytes: u32,
}

pub fn manifest_sha256(chunks: &[MediaChunkRefV2]) -> [u8; 32] {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(chunks, &mut buf).expect("chunks serialize");
    media_sha256(&buf)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectRetirementRole {
    Uploader,
    OwnerFounding,
    OwnerCurrent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerDelegatorRole {
    OwnerFounding,
    OwnerCurrent,
}

/// Owner-signed certificate delegating physical media retirement power to a
/// Safety Mod / Forum Admin for a specific board (`owner_founding`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyModDelegationPayloadV1 {
    pub board_owner_founding: [u8; 32],
    pub mod_id: [u8; 32],
    /// Minimum distinct delegated Safety Mods required to retire a media blob (`1` or `2`..=`5`).
    pub quorum_required: u8,
    /// Presidio epoch at which this delegation was issued (informational / audit trail).
    pub issued_epoch: u64,
    /// Optional human-readable label (e.g. "Safety Mod EU").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyModDelegationV1 {
    pub payload: SafetyModDelegationPayloadV1,
    pub owner_role: OwnerDelegatorRole,
    pub owner_keys: VerifyingKeySet,
    pub owner_signature: SignatureSet,
}

impl SafetyModDelegationV1 {
    pub fn sign(
        payload: SafetyModDelegationPayloadV1,
        owner_role: OwnerDelegatorRole,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        if payload.quorum_required == 0 || payload.quorum_required > MAX_DELEGATED_QUORUM {
            return Err("quorum_required must be in 1..=5".to_string());
        }
        if payload.label.len() > 64 {
            return Err("delegation label too long".to_string());
        }
        let msg = encode_cbor(&payload)?;
        let owner_signature = owner_sk
            .sign(MEDIA_V2_DELEGATION_DOMAIN, &msg)
            .map_err(|e| format!("delegation sign failed: {e:?}"))?;
        Ok(Self {
            payload,
            owner_role,
            owner_keys,
            owner_signature,
        })
    }

    pub fn verify_for_owner(&self, expected_owner_id: &[u8; 32], board_owner_founding: &[u8; 32]) -> Result<(), String> {
        if &self.payload.board_owner_founding != board_owner_founding {
            return Err("delegation board_owner_founding mismatch".to_string());
        }
        if self.payload.quorum_required == 0 || self.payload.quorum_required > MAX_DELEGATED_QUORUM {
            return Err("invalid delegation quorum_required".to_string());
        }
        if self.payload.label.len() > 64 {
            return Err("delegation label too long".to_string());
        }
        if &identity_key_set_id(&self.owner_keys) != expected_owner_id {
            return Err("delegation owner_keys do not match board owner".to_string());
        }
        let msg = encode_cbor(&self.payload)?;
        self.owner_keys
            .verify_exact(
                HYBRID_DEFAULT,
                MEDIA_V2_DELEGATION_DOMAIN,
                &msg,
                &self.owner_signature,
            )
            .map_err(|e| format!("invalid safety mod delegation signature: {e}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyModRetirementAttestationV1 {
    pub delegation: SafetyModDelegationV1,
    pub mod_keys: VerifyingKeySet,
    pub mod_signature: SignatureSet,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MediaRetirementProofV2 {
    Direct {
        role: DirectRetirementRole,
        signer_keys: VerifyingKeySet,
        signature: SignatureSet,
    },
    DelegatedSafetyMods {
        quorum_required: u8,
        attestations: Vec<SafetyModRetirementAttestationV1>,
    },
}

#[derive(Serialize)]
struct DirectRetirePayload<'a> {
    params: &'a MediaParametersV2,
    role: DirectRetirementRole,
}

#[derive(Serialize)]
struct DelegatedRetirePayload<'a> {
    params: &'a MediaParametersV2,
    mod_id: [u8; 32],
    quorum_required: u8,
}

#[derive(Serialize)]
struct MediaLiveMetaToSign<'a> {
    sha256: [u8; 32],
    filename: &'a str,
    mime: &'a str,
    width: u32,
    height: u32,
    total_bytes: u64,
    nonce: Option<[u8; 12]>,
    secret_version: Option<u32>,
    is_manifest: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaStateV2 {
    pub uploader: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uploader_keys: Option<VerifyingKeySet>,
    pub filename: String,
    pub mime: String,
    #[serde(default)]
    pub width: u32,
    #[serde(default)]
    pub height: u32,
    pub total_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<MediaChunkRefV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<[u8; 12]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_version: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<MediaRetirementProofV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_signature: Option<SignatureSet>,
}

/// Compact reference embedded in posts/threads (board or imageboard).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRefV2 {
    pub instance: [u8; 32],
    pub sha256: [u8; 32],
    pub filename: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub nsfw: bool,
    /// Optional lightweight WebP preview thumbnail (<= 16 KiB) for instant
    /// click-to-load video/image previews without an extra network roundtrip.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_serde_bytes")]
    pub thumb_webp: Option<Vec<u8>>,
}

impl MediaRefV2 {
    pub fn validate(&self) -> Result<(), String> {
        if self.filename.is_empty() || self.filename.len() > MAX_FILENAME_BYTES {
            return Err("invalid media-v2 reference filename".to_string());
        }
        if !is_allowed_media_v2_mime(&self.mime) {
            return Err(format!("disallowed media-v2 reference MIME: {}", self.mime));
        }
        if self.total_bytes == 0 || self.total_bytes > MAX_TOTAL_MEDIA_BYTES {
            return Err("media-v2 reference total_bytes out of bounds".to_string());
        }
        if self.width > MAX_DIMENSION || self.height > MAX_DIMENSION {
            return Err("media-v2 reference dimensions out of bounds".to_string());
        }
        if let Some(ref thumb) = self.thumb_webp {
            if !is_valid_webp_thumb(thumb) {
                return Err("media-v2 thumb_webp must be a valid WebP <= 16 KiB".to_string());
            }
        }
        Ok(())
    }
}

impl MediaStateV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_single(
        params: &MediaParametersV2,
        filename: String,
        mime: String,
        width: u32,
        height: u32,
        total_bytes: u64,
        data: Vec<u8>,
        nonce: Option<[u8; 12]>,
        secret_version: Option<u32>,
        uploader_keys: VerifyingKeySet,
        uploader_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let safe_name = sanitize_filename(&filename);
        let meta = MediaLiveMetaToSign {
            sha256: params.sha256,
            filename: &safe_name,
            mime: &mime,
            width,
            height,
            total_bytes,
            nonce,
            secret_version,
            is_manifest: false,
        };
        let msg = encode_cbor(&meta)?;
        let sig = uploader_sk
            .sign(MEDIA_V2_LIVE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("media-v2 sign failed: {e:?}"))?;
        let st = Self {
            uploader: params.uploader,
            uploader_keys: Some(uploader_keys),
            filename: safe_name,
            mime,
            width,
            height,
            total_bytes,
            data,
            chunks: Vec::new(),
            nonce,
            secret_version,
            retired: false,
            retirement: None,
            live_signature: Some(sig),
        };
        st.validate(params)?;
        Ok(st)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_manifest(
        params: &MediaParametersV2,
        filename: String,
        mime: String,
        width: u32,
        height: u32,
        total_bytes: u64,
        chunks: Vec<MediaChunkRefV2>,
        nonce: Option<[u8; 12]>,
        secret_version: Option<u32>,
        uploader_keys: VerifyingKeySet,
        uploader_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let safe_name = sanitize_filename(&filename);
        let meta = MediaLiveMetaToSign {
            sha256: params.sha256,
            filename: &safe_name,
            mime: &mime,
            width,
            height,
            total_bytes,
            nonce,
            secret_version,
            is_manifest: true,
        };
        let msg = encode_cbor(&meta)?;
        let sig = uploader_sk
            .sign(MEDIA_V2_LIVE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("media-v2 manifest sign failed: {e:?}"))?;
        let st = Self {
            uploader: params.uploader,
            uploader_keys: Some(uploader_keys),
            filename: safe_name,
            mime,
            width,
            height,
            total_bytes,
            data: Vec::new(),
            chunks,
            nonce,
            secret_version,
            retired: false,
            retirement: None,
            live_signature: Some(sig),
        };
        st.validate(params)?;
        Ok(st)
    }

    pub fn sign_direct_retired(
        params: &MediaParametersV2,
        role: DirectRetirementRole,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let payload = DirectRetirePayload { params, role };
        let msg = encode_cbor(&payload)?;
        let signature = signer_sk
            .sign(MEDIA_V2_RETIRE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("media-v2 direct retire sign failed: {e:?}"))?;
        let st = Self::retired_shell(
            params,
            MediaRetirementProofV2::Direct {
                role,
                signer_keys,
                signature,
            },
        );
        st.validate(params)?;
        Ok(st)
    }

    pub fn sign_safety_mod_attestation(
        params: &MediaParametersV2,
        delegation: SafetyModDelegationV1,
        mod_keys: VerifyingKeySet,
        mod_sk: &SigningKeySet,
    ) -> Result<SafetyModRetirementAttestationV1, String> {
        let mod_id = identity_key_set_id(&mod_keys);
        if mod_id != delegation.payload.mod_id {
            return Err("mod_keys do not match delegation mod_id".to_string());
        }
        let payload = DelegatedRetirePayload {
            params,
            mod_id,
            quorum_required: delegation.payload.quorum_required,
        };
        let msg = encode_cbor(&payload)?;
        let mod_signature = mod_sk
            .sign(MEDIA_V2_RETIRE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("safety mod retire sign failed: {e:?}"))?;
        Ok(SafetyModRetirementAttestationV1 {
            delegation,
            mod_keys,
            mod_signature,
        })
    }

    pub fn from_delegated_retirements(
        params: &MediaParametersV2,
        quorum_required: u8,
        attestations: Vec<SafetyModRetirementAttestationV1>,
    ) -> Result<Self, String> {
        let st = Self::retired_shell(
            params,
            MediaRetirementProofV2::DelegatedSafetyMods {
                quorum_required,
                attestations,
            },
        );
        st.validate(params)?;
        Ok(st)
    }

    fn retired_shell(params: &MediaParametersV2, proof: MediaRetirementProofV2) -> Self {
        Self {
            uploader: params.uploader,
            uploader_keys: None,
            filename: String::new(),
            mime: String::new(),
            width: 0,
            height: 0,
            total_bytes: 0,
            data: Vec::new(),
            chunks: Vec::new(),
            nonce: None,
            secret_version: None,
            retired: true,
            retirement: Some(proof),
            live_signature: None,
        }
    }

    pub fn validate(&self, params: &MediaParametersV2) -> Result<(), String> {
        params.verify()?;
        if self.uploader != params.uploader {
            return Err("uploader id mismatch".to_string());
        }
        if self.retired {
            if !self.data.is_empty()
                || !self.chunks.is_empty()
                || self.uploader_keys.is_some()
                || self.live_signature.is_some()
            {
                return Err("retired media-v2 state must strip payload and live metadata".to_string());
            }
            let proof = self
                .retirement
                .as_ref()
                .ok_or_else(|| "retired media-v2 state missing retirement proof".to_string())?;
            verify_retirement_proof(params, proof)?;
            return Ok(());
        }

        if self.retirement.is_some() {
            return Err("live media-v2 state must not carry retirement proof".to_string());
        }
        if !is_allowed_media_v2_mime(&self.mime) {
            return Err(format!("disallowed media-v2 mime type: {}", self.mime));
        }
        if self.filename.is_empty() || self.filename.len() > MAX_FILENAME_BYTES {
            return Err("invalid media-v2 filename length".to_string());
        }
        if self.width > MAX_DIMENSION || self.height > MAX_DIMENSION {
            return Err("media dimensions exceed cap".to_string());
        }
        if self.total_bytes == 0 || self.total_bytes > MAX_TOTAL_MEDIA_BYTES {
            return Err("media total_bytes out of bounds".to_string());
        }
        if self.nonce.is_some() != self.secret_version.is_some() {
            return Err("nonce and secret_version must both be present or absent".to_string());
        }

        let is_manifest = !self.chunks.is_empty();
        if is_manifest {
            if !self.data.is_empty() {
                return Err("manifest media-v2 cannot carry inline data".to_string());
            }
            if self.chunks.len() > MAX_CHUNKS {
                return Err("too many media-v2 chunks".to_string());
            }
            let mut sum = 0u64;
            for c in &self.chunks {
                if c.bytes == 0 || (c.bytes as usize) > CHUNK_BYTES {
                    return Err("invalid chunk byte length".to_string());
                }
                sum = sum.saturating_add(c.bytes as u64);
            }
            if sum > MAX_TOTAL_MEDIA_BYTES + 1024 {
                return Err("chunk total exceeds cap".to_string());
            }
            if manifest_sha256(&self.chunks) != params.sha256 {
                return Err("manifest sha256 mismatch".to_string());
            }
        } else {
            if self.data.is_empty() || self.data.len() > CHUNK_BYTES {
                return Err("single media-v2 payload size out of bounds".to_string());
            }
            if media_sha256(&self.data) != params.sha256 {
                return Err("single media-v2 sha256 mismatch".to_string());
            }
        }

        let uploader_keys = self
            .uploader_keys
            .as_ref()
            .ok_or_else(|| "live media-v2 missing uploader_keys".to_string())?;
        if identity_key_set_id(uploader_keys) != params.uploader {
            return Err("uploader_keys do not match uploader id".to_string());
        }
        let live_sig = self
            .live_signature
            .as_ref()
            .ok_or_else(|| "live media-v2 missing live_signature".to_string())?;
        let meta = MediaLiveMetaToSign {
            sha256: params.sha256,
            filename: &self.filename,
            mime: &self.mime,
            width: self.width,
            height: self.height,
            total_bytes: self.total_bytes,
            nonce: self.nonce,
            secret_version: self.secret_version,
            is_manifest,
        };
        let msg = encode_cbor(&meta)?;
        uploader_keys
            .verify_exact(HYBRID_DEFAULT, MEDIA_V2_LIVE_SIG_DOMAIN, &msg, live_sig)
            .map_err(|e| format!("invalid live media-v2 signature: {e}"))?;
        Ok(())
    }

    /// Commutative, idempotent merge: retirement always dominates live bytes;
    /// two retired states pick the canonically lower CBOR hash.
    pub fn merge(&mut self, params: &MediaParametersV2, other: &Self) -> Result<(), String> {
        other.validate(params)?;
        if self.retired && !other.retired {
            return Ok(());
        }
        if !self.retired && other.retired {
            *self = other.clone();
            return Ok(());
        }
        let a = encode_cbor(self)?;
        let b = encode_cbor(other)?;
        if media_sha256(&b) < media_sha256(&a) {
            *self = other.clone();
        }
        Ok(())
    }
}

pub fn verify_retirement_proof(
    params: &MediaParametersV2,
    proof: &MediaRetirementProofV2,
) -> Result<(), String> {
    match proof {
        MediaRetirementProofV2::Direct {
            role,
            signer_keys,
            signature,
        } => {
            if &identity_key_set_id(signer_keys) != params.key_for_role(*role) {
                return Err("direct retirement signer does not match claimed role".to_string());
            }
            let payload = DirectRetirePayload {
                params,
                role: *role,
            };
            let msg = encode_cbor(&payload)?;
            signer_keys
                .verify_exact(HYBRID_DEFAULT, MEDIA_V2_RETIRE_SIG_DOMAIN, &msg, signature)
                .map_err(|e| format!("invalid direct retirement signature: {e}"))
        }
        MediaRetirementProofV2::DelegatedSafetyMods {
            quorum_required,
            attestations,
        } => {
            if *quorum_required == 0 || *quorum_required > MAX_DELEGATED_QUORUM {
                return Err("invalid delegated quorum_required".to_string());
            }
            if attestations.len() < *quorum_required as usize
                || attestations.len() > MAX_DELEGATED_QUORUM as usize
            {
                return Err("insufficient or excessive safety mod attestations".to_string());
            }
            let mut seen_mods = std::collections::BTreeSet::new();
            for att in attestations {
                if att.delegation.payload.quorum_required != *quorum_required {
                    return Err("delegation quorum mismatch".to_string());
                }
                let expected_owner = match att.delegation.owner_role {
                    OwnerDelegatorRole::OwnerFounding => &params.owner_founding,
                    OwnerDelegatorRole::OwnerCurrent => &params.owner_current,
                };
                att.delegation
                    .verify_for_owner(expected_owner, &params.owner_founding)?;
                let mod_id = identity_key_set_id(&att.mod_keys);
                if mod_id != att.delegation.payload.mod_id {
                    return Err("safety mod verifying keys mismatch delegation".to_string());
                }
                if !seen_mods.insert(mod_id) {
                    return Err("duplicate safety mod attestation".to_string());
                }
                let payload = DelegatedRetirePayload {
                    params,
                    mod_id,
                    quorum_required: *quorum_required,
                };
                let msg = encode_cbor(&payload)?;
                att.mod_keys
                    .verify_exact(
                        HYBRID_DEFAULT,
                        MEDIA_V2_RETIRE_SIG_DOMAIN,
                        &msg,
                        &att.mod_signature,
                    )
                    .map_err(|e| format!("invalid safety mod retirement signature: {e}"))?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_keys(seed: u8) -> (SigningKeySet, VerifyingKeySet, [u8; 32]) {
        let sk = SigningKeySet::from_seed(&[seed; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let id = identity_key_set_id(&vk);
        (sk, vk, id)
    }

    #[test]
    fn live_video_and_delegated_safety_mod_1_of_n_and_2_of_n_retirement() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0x11);
        let (up_sk, up_vk, up_id) = mk_keys(0x22);
        let (mod1_sk, mod1_vk, mod1_id) = mk_keys(0x33);
        let (mod2_sk, mod2_vk, mod2_id) = mk_keys(0x44);

        let payload = b"\x1a\x45\xdf\xa3fake-webm-bytes".to_vec();
        let params = MediaParametersV2::new(media_sha256(&payload), up_id, owner_id, owner_id);

        let live = MediaStateV2::sign_single(
            &params,
            "clip.webm".into(),
            "video/webm".into(),
            1280,
            720,
            payload.len() as u64,
            payload,
            None,
            None,
            up_vk,
            &up_sk,
        )
        .unwrap();

        // 1-of-N delegated retirement
        let del1 = SafetyModDelegationV1::sign(
            SafetyModDelegationPayloadV1 {
                board_owner_founding: owner_id,
                mod_id: mod1_id,
                quorum_required: 1,
                issued_epoch: 5,
                label: "Mod EU".into(),
            },
            OwnerDelegatorRole::OwnerFounding,
            owner_vk.clone(),
            &owner_sk,
        )
        .unwrap();
        let att1 = MediaStateV2::sign_safety_mod_attestation(&params, del1, mod1_vk.clone(), &mod1_sk).unwrap();
        let retired_1 = MediaStateV2::from_delegated_retirements(&params, 1, vec![att1]).unwrap();
        assert!(retired_1.retired);
        assert!(retired_1.data.is_empty());

        // Commutative & idempotent merge: retirement always wins over live
        let mut a = live.clone();
        a.merge(&params, &retired_1).unwrap();
        let mut b = retired_1.clone();
        b.merge(&params, &live).unwrap();
        assert_eq!(a, b);
        let before = a.clone();
        a.merge(&params, &retired_1).unwrap();
        assert_eq!(a, before);

        // 2-of-N requires 2 distinct delegated safety mods
        let del2a = SafetyModDelegationV1::sign(
            SafetyModDelegationPayloadV1 {
                board_owner_founding: owner_id,
                mod_id: mod1_id,
                quorum_required: 2,
                issued_epoch: 5,
                label: "Mod 1".into(),
            },
            OwnerDelegatorRole::OwnerFounding,
            owner_vk.clone(),
            &owner_sk,
        )
        .unwrap();
        let del2b = SafetyModDelegationV1::sign(
            SafetyModDelegationPayloadV1 {
                board_owner_founding: owner_id,
                mod_id: mod2_id,
                quorum_required: 2,
                issued_epoch: 5,
                label: "Mod 2".into(),
            },
            OwnerDelegatorRole::OwnerFounding,
            owner_vk,
            &owner_sk,
        )
        .unwrap();
        let att2a = MediaStateV2::sign_safety_mod_attestation(&params, del2a, mod1_vk, &mod1_sk).unwrap();
        let att2b = MediaStateV2::sign_safety_mod_attestation(&params, del2b, mod2_vk, &mod2_sk).unwrap();

        // Under-quorum (1 of 2) MUST fail
        assert!(MediaStateV2::from_delegated_retirements(&params, 2, vec![att2a.clone()]).is_err());
        // Duplicate mod (same mod twice) MUST fail
        assert!(
            MediaStateV2::from_delegated_retirements(&params, 2, vec![att2a.clone(), att2a.clone()]).is_err()
        );
        // Distinct 2-of-N MUST pass
        let retired_2 = MediaStateV2::from_delegated_retirements(&params, 2, vec![att2a, att2b]).unwrap();
        assert!(retired_2.retired);
    }

    #[test]
    fn rejects_svg_and_forged_delegation() {
        let (owner_sk, _owner_vk, owner_id) = mk_keys(0x11);
        let (evil_sk, evil_vk, _evil_id) = mk_keys(0x99);
        let (up_sk, up_vk, up_id) = mk_keys(0x22);
        let payload = b"<svg onload=alert(1)>".to_vec();
        let params = MediaParametersV2::new(media_sha256(&payload), up_id, owner_id, owner_id);

        assert!(MediaStateV2::sign_single(
            &params,
            "x.svg".into(),
            "image/svg+xml".into(),
            100,
            100,
            payload.len() as u64,
            payload,
            None,
            None,
            up_vk,
            &up_sk,
        )
        .is_err());

        // Forged delegation signed by non-owner must fail
        let forged_del = SafetyModDelegationV1::sign(
            SafetyModDelegationPayloadV1 {
                board_owner_founding: owner_id,
                mod_id: up_id,
                quorum_required: 1,
                issued_epoch: 1,
                label: "Fake".into(),
            },
            OwnerDelegatorRole::OwnerFounding,
            evil_vk,
            &evil_sk,
        )
        .unwrap();
        let _ = owner_sk;
        let att = MediaStateV2::sign_safety_mod_attestation(&params, forged_del, up_sk.verifying_keys(), &up_sk).unwrap();
        assert!(MediaStateV2::from_delegated_retirements(&params, 1, vec![att]).is_err());
    }
}
