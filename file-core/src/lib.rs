//! Shared types and validation for the isolated universal file attachment
//! contract (`fora-file-contract`).
//!
//! Supports single-contract files (<= 1 MiB) and chunked manifests (1 MiB
//! chunks, up to 20 MiB total), optional E2E symmetric encryption for private
//! boards, hybrid post-quantum (`Ed25519 + ML-DSA-65`) metadata signatures,
//! and signed irreversible retirement proofs.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: u16 = 1;
pub const IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-identity";
pub const FILE_LIVE_SIG_DOMAIN: &[u8] = b"fora-v1-file-live-sig";
pub const FILE_RETIRE_SIG_DOMAIN: &[u8] = b"fora-v1-file-retire-sig";

/// 1 MiB chunk ceiling (well below Freenet's slow-link ~3 MiB threshold).
pub const CHUNK_BYTES: usize = 1024 * 1024;
pub const MAX_CHUNKS: usize = 20;
pub const MAX_TOTAL_FILE_BYTES: u64 = (CHUNK_BYTES * MAX_CHUNKS) as u64;
pub const MAX_FILE_STATE_BYTES: usize = CHUNK_BYTES + 64 * 1024;
pub const MAX_FILENAME_BYTES: usize = 180;

/// Safe non-executable MIME types allowed in universal file attachments.
/// HTML, SVG, JS, and executable formats are intentionally excluded from inline preview.
pub const ALLOWED_FILE_MIME_TYPES: &[&str] = &[
    "application/pdf",
    "text/plain",
    "text/markdown",
    "text/csv",
    "application/json",
    "text/x-diff",
    "text/x-patch",
    "audio/mpeg",
    "audio/ogg",
    "audio/webm",
    "audio/wav",
    "audio/mp4",
    "audio/flac",
    "application/zip",
    "application/gzip",
    "application/x-tar",
    "application/x-xz",
    "application/octet-stream",
];

pub fn is_allowed_file_mime(mime: &str) -> bool {
    ALLOWED_FILE_MIME_TYPES.contains(&mime)
}

pub fn is_safe_inline_audio_mime(mime: &str) -> bool {
    matches!(
        mime,
        "audio/mpeg" | "audio/ogg" | "audio/webm" | "audio/wav" | "audio/mp4" | "audio/flac"
    )
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment")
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
        "attachment.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn identity_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(IDENTITY_KEY_DOMAIN, keys).expect("static domain")
}

pub fn file_sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileParametersV1 {
    pub protocol_version: u16,
    pub sha256: [u8; 32],
    pub uploader: [u8; 32],
    pub owner_founding: [u8; 32],
    pub owner_current: [u8; 32],
}

impl FileParametersV1 {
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
                "unsupported file protocol version {}",
                self.protocol_version
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChunkRefV1 {
    pub instance: [u8; 32],
    pub sha256: [u8; 32],
    pub bytes: u32,
}

pub fn manifest_sha256(chunks: &[FileChunkRefV1]) -> [u8; 32] {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(chunks, &mut buf).expect("chunks serialize");
    file_sha256(&buf)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileRetirementRole {
    Uploader,
    OwnerFounding,
    OwnerCurrent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRetirementProofV1 {
    pub signer_keys: VerifyingKeySet,
    pub signature: SignatureSet,
    pub role: FileRetirementRole,
}

#[derive(Serialize)]
struct FileLiveMetadataToSign<'a> {
    sha256: [u8; 32],
    filename: &'a str,
    mime: &'a str,
    total_bytes: u64,
    nonce: Option<[u8; 12]>,
    secret_version: Option<u32>,
    is_manifest: bool,
}

#[derive(Serialize)]
struct FileRetireToSign<'a> {
    params: &'a FileParametersV1,
    role: FileRetirementRole,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStateV1 {
    pub uploader: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uploader_keys: Option<VerifyingKeySet>,
    pub filename: String,
    pub mime: String,
    pub total_bytes: u64,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunks: Vec<FileChunkRefV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<[u8; 12]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_version: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<FileRetirementProofV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_signature: Option<SignatureSet>,
}

impl FileStateV1 {
    pub fn sign_single(
        params: &FileParametersV1,
        filename: String,
        mime: String,
        total_bytes: u64,
        data: Vec<u8>,
        nonce: Option<[u8; 12]>,
        secret_version: Option<u32>,
        uploader_keys: VerifyingKeySet,
        uploader_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let safe_name = sanitize_filename(&filename);
        let meta = FileLiveMetadataToSign {
            sha256: params.sha256,
            filename: &safe_name,
            mime: &mime,
            total_bytes,
            nonce,
            secret_version,
            is_manifest: false,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&meta, &mut msg).map_err(|e| e.to_string())?;
        let sig = uploader_sk
            .sign(FILE_LIVE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("file sign failed: {e:?}"))?;
        let st = Self {
            uploader: params.uploader,
            uploader_keys: Some(uploader_keys),
            filename: safe_name,
            mime,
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

    pub fn sign_manifest(
        params: &FileParametersV1,
        filename: String,
        mime: String,
        total_bytes: u64,
        chunks: Vec<FileChunkRefV1>,
        nonce: Option<[u8; 12]>,
        secret_version: Option<u32>,
        uploader_keys: VerifyingKeySet,
        uploader_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let safe_name = sanitize_filename(&filename);
        let meta = FileLiveMetadataToSign {
            sha256: params.sha256,
            filename: &safe_name,
            mime: &mime,
            total_bytes,
            nonce,
            secret_version,
            is_manifest: true,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&meta, &mut msg).map_err(|e| e.to_string())?;
        let sig = uploader_sk
            .sign(FILE_LIVE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("file manifest sign failed: {e:?}"))?;
        let st = Self {
            uploader: params.uploader,
            uploader_keys: Some(uploader_keys),
            filename: safe_name,
            mime,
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

    pub fn sign_retired(
        params: &FileParametersV1,
        role: FileRetirementRole,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let to_sign = FileRetireToSign { params, role };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
        let sig = signer_sk
            .sign(FILE_RETIRE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("file retire sign failed: {e:?}"))?;
        let st = Self {
            uploader: params.uploader,
            uploader_keys: None,
            filename: String::new(),
            mime: String::new(),
            total_bytes: 0,
            data: Vec::new(),
            chunks: Vec::new(),
            nonce: None,
            secret_version: None,
            retired: true,
            retirement: Some(FileRetirementProofV1 {
                signer_keys,
                signature: sig,
                role,
            }),
            live_signature: None,
        };
        st.validate(params)?;
        Ok(st)
    }

    pub fn validate(&self, params: &FileParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.uploader != params.uploader {
            return Err("uploader mismatch".to_string());
        }
        if self.retired {
            if !self.data.is_empty() || !self.chunks.is_empty() || self.uploader_keys.is_some() {
                return Err("retired file must carry no live data".to_string());
            }
            let proof = self
                .retirement
                .as_ref()
                .ok_or("retired file missing proof")?;
            let expected_id = match proof.role {
                FileRetirementRole::Uploader => params.uploader,
                FileRetirementRole::OwnerFounding => params.owner_founding,
                FileRetirementRole::OwnerCurrent => params.owner_current,
            };
            if identity_key_set_id(&proof.signer_keys) != expected_id {
                return Err("retirement signer does not match role".to_string());
            }
            let to_sign = FileRetireToSign {
                params,
                role: proof.role,
            };
            let mut msg = Vec::new();
            ciborium::ser::into_writer(&to_sign, &mut msg).map_err(|e| e.to_string())?;
            proof
                .signer_keys
                .verify_exact(HYBRID_DEFAULT, FILE_RETIRE_SIG_DOMAIN, &msg, &proof.signature)
                .map_err(|e| format!("invalid retirement signature: {e:?}"))?;
            return Ok(());
        }

        if self.retirement.is_some() {
            return Err("live file must not carry retirement proof".to_string());
        }
        if self.filename.is_empty() || self.filename.len() > MAX_FILENAME_BYTES {
            return Err("invalid filename length".to_string());
        }
        if !is_allowed_file_mime(&self.mime) {
            return Err(format!("disallowed file MIME type: {}", self.mime));
        }
        if self.total_bytes == 0 || self.total_bytes > MAX_TOTAL_FILE_BYTES {
            return Err("file total_bytes out of bounds".to_string());
        }

        let is_manifest = !self.chunks.is_empty();
        if is_manifest {
            if !self.data.is_empty() {
                return Err("manifest must not carry inline data".to_string());
            }
            if self.chunks.len() > MAX_CHUNKS {
                return Err("too many chunks in manifest".to_string());
            }
            if manifest_sha256(&self.chunks) != params.sha256 {
                return Err("manifest sha256 mismatch".to_string());
            }
        } else {
            if self.data.is_empty() || self.data.len() > CHUNK_BYTES {
                return Err("single file data size out of bounds".to_string());
            }
            if file_sha256(&self.data) != params.sha256 {
                return Err("file payload sha256 mismatch".to_string());
            }
        }

        let uploader_keys = self
            .uploader_keys
            .as_ref()
            .ok_or("live file missing uploader keys")?;
        if identity_key_set_id(uploader_keys) != params.uploader {
            return Err("uploader keys do not match params.uploader".to_string());
        }
        let sig = self
            .live_signature
            .as_ref()
            .ok_or("live file missing signature")?;
        let meta = FileLiveMetadataToSign {
            sha256: params.sha256,
            filename: &self.filename,
            mime: &self.mime,
            total_bytes: self.total_bytes,
            nonce: self.nonce,
            secret_version: self.secret_version,
            is_manifest,
        };
        let mut msg = Vec::new();
        ciborium::ser::into_writer(&meta, &mut msg).map_err(|e| e.to_string())?;
        uploader_keys
            .verify_exact(HYBRID_DEFAULT, FILE_LIVE_SIG_DOMAIN, &msg, sig)
            .map_err(|e| format!("invalid live file signature: {e:?}"))?;
        Ok(())
    }

    /// Commutative, idempotent merge: retirement always dominates live bytes;
    /// two retired states converge deterministically via role + signature bytes.
    pub fn merge(&mut self, params: &FileParametersV1, other: &Self) -> Result<(), String> {
        self.validate(params)?;
        other.validate(params)?;
        match (self.retired, other.retired) {
            (false, true) => {
                *self = other.clone();
            }
            (true, true) => {
                let mut a = Vec::new();
                let mut b = Vec::new();
                let _ = ciborium::ser::into_writer(self, &mut a);
                let _ = ciborium::ser::into_writer(other, &mut b);
                if b < a {
                    *self = other.clone();
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Compact metadata token embedded in post text (`[fora-file:<base64-cbor>]`)
/// so universal attachments work across all existing topics without changing `topic-contract`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttachmentRefV1 {
    pub instance: [u8; 32],
    pub sha256: [u8; 32],
    pub filename: String,
    pub mime: String,
    pub total_bytes: u64,
    #[serde(default)]
    pub sealed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_file_and_retirement_merge_commutatively() {
        let sk = SigningKeySet::from_seed(&[0x11; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let id = identity_key_set_id(&vk);
        let data = b"%PDF-1.7 sample document".to_vec();
        let params = FileParametersV1::new(file_sha256(&data), id, id, id);
        let live = FileStateV1::sign_single(
            &params,
            "guide.pdf".to_string(),
            "application/pdf".to_string(),
            data.len() as u64,
            data,
            None,
            None,
            vk.clone(),
            &sk,
        )
        .unwrap();
        let retired =
            FileStateV1::sign_retired(&params, FileRetirementRole::Uploader, vk, &sk).unwrap();

        let mut ab = live.clone();
        ab.merge(&params, &retired).unwrap();
        let mut ba = retired.clone();
        ba.merge(&params, &live).unwrap();
        assert_eq!(ab, ba);
        assert!(ab.retired);
        assert!(ab.data.is_empty());
    }
}
