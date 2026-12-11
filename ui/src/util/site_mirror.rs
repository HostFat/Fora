//! Browser-side 1-click Independent Site / Mirror builder & publisher.
//!
//! Allows any forum owner or user to publish a completely independent Freenet
//! web-container running the verified Fora UI under their own Ed25519 key
//! (updatable, derived deterministically from their 24-word Master Seed) or
//! under a throwaway burn-key (immutable forever).
//!
//! Zero external compression dependencies: assembles a spec-compliant
//! single-stream, 2-block `.tar.xz` archive in ~2ms by combining the
//! pre-compressed immutable XZ Block 1 (`block1.bin`, verified via SHA-256)
//! with a fresh uncompressed-LZMA2 Block 2 carrying the customized
//! `index.html`, `site-config.json`, `version.txt`, and `mirror-manifest.json`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(target_arch = "wasm32")]
use freenet_stdlib::prelude::serde_json;
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey};
use futures::channel::oneshot;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use zeroize::Zeroize;

pub const SITE_CONFIG_SCHEMA: &str = "fora-site-config-v1";
pub const MIRROR_MANIFEST_SCHEMA: &str = "fora-mirror-manifest-v1";

/// Metadata published at `./mirror-manifest.json` inside every Fora UI container
/// so any user (or mirror of a mirror) can clone it in 1 click from the browser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorManifest {
    pub schema: String,
    pub source_ui_version: String,
    pub contracts_container_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contracts_ext_container_id: Option<String>,
    pub web_contract_path: String,
    pub web_contract_sha256: String,
    pub mirror_base_id: String,
    pub mirror_base_path: String,
    pub mirror_base_sha256: String,
    pub block1_unpadded_size: u64,
    pub block1_uncompressed_size: u64,
    pub index_html_template: String,
}

/// Optional per-site startup configuration served at `./site-config.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteConfig {
    #[serde(default)]
    pub schema: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_forum_id: Option<String>,
    #[serde(default)]
    pub container_version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_ui_version: String,
    #[serde(default)]
    pub immutable: bool,
}

/// Persisted record of a user-published independent site / mirror (stored in `ui_prefs_v1`).
/// Private keys are NEVER stored here: updatable keys are derived deterministically
/// from the user's 24-word Master Seed (or downloaded as `web-container-keys.toml`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedSiteRecord {
    pub contract_id: String,
    pub container_version: u32,
    #[serde(default)]
    pub source_ui_version: String,
    #[serde(default)]
    pub immutable: bool,
    #[serde(default)]
    pub derived_from_seed: bool,
    #[serde(default)]
    pub site_title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_forum_id: Option<String>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MirrorScope {
    /// Generic personal / community Fora mirror (no default forum).
    Generic,
    /// Dedicated site for a specific forum (`owner_vk` base58).
    Forum { owner_vk_b58: String },
}

impl MirrorScope {
    pub fn prefs_key(&self) -> String {
        match self {
            Self::Generic => "generic".to_string(),
            Self::Forum { owner_vk_b58 } => format!("board:{owner_vk_b58}"),
        }
    }

    pub fn prefs_key_for_mode(&self, mode: PublishMode) -> String {
        let base = self.prefs_key();
        match mode {
            PublishMode::Updatable => base,
            PublishMode::Immutable => format!("{base}:immutable"),
        }
    }

    pub fn derivation_tag(&self) -> String {
        match self {
            Self::Generic => "generic:0".to_string(),
            Self::Forum { owner_vk_b58 } => format!("board:{owner_vk_b58}"),
        }
    }

    pub fn default_forum_id(&self) -> Option<&str> {
        match self {
            Self::Generic => None,
            Self::Forum { owner_vk_b58 } => Some(owner_vk_b58.as_str()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishMode {
    /// Controlled only by the publisher's Ed25519 key (can ship future updates).
    Updatable,
    /// Ephemeral throwaway key is wiped immediately after signing `version = 1`.
    Immutable,
}

#[derive(Clone, Debug)]
pub struct PublishRequest {
    pub scope: MirrorScope,
    pub mode: PublishMode,
    pub site_title: String,
    /// Optional explicit container version (used when updating an existing updatable site).
    pub previous_version: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct PublishResult {
    pub record: PublishedSiteRecord,
    pub open_url: String,
    pub local_url: String,
    /// Present for `Updatable` sites so the user can download `web-container-keys.toml`
    /// compatible with `web-container-tool`. Always `None` for `Immutable` sites.
    pub keys_toml: Option<String>,
}

/// Exact CBOR metadata struct expected by `freenet-shared/web-container-contract`.
#[derive(Serialize, Deserialize)]
struct WebContainerMetadata {
    version: u32,
    signature: Signature,
}

// ---------------------------------------------------------------------------
// Pending PutResponse / UpdateResponse registry for published mirror contracts
// ---------------------------------------------------------------------------

static PENDING_MIRROR_PUTS: LazyLock<
    Mutex<HashMap<ContractInstanceId, oneshot::Sender<Result<(), String>>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Intercept `PutResponse` / `UpdateResponse` for an in-flight mirror publish
/// so it never falls through to board/DM contract handlers.
pub fn handle_mirror_contract_response(response: &ContractResponse) -> bool {
    let instance_id = match response {
        ContractResponse::PutResponse { key } => *key.id(),
        ContractResponse::UpdateResponse { key, .. } => *key.id(),
        _ => return false,
    };
    let sender = PENDING_MIRROR_PUTS
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&instance_id));
    if let Some(tx) = sender {
        let _ = tx.send(Ok(()));
        return true;
    }
    false
}

pub(crate) fn register_mirror_put_waiter(
    id: ContractInstanceId,
) -> oneshot::Receiver<Result<(), String>> {
    let (tx, rx) = oneshot::channel();
    if let Ok(mut map) = PENDING_MIRROR_PUTS.lock() {
        map.insert(id, tx);
    }
    rx
}

pub(crate) fn clear_mirror_put_waiter(id: &ContractInstanceId) {
    if let Ok(mut map) = PENDING_MIRROR_PUTS.lock() {
        map.remove(id);
    }
}

#[cfg(target_arch = "wasm32")]
static CACHED_WEB_CONTRACT_WASM: LazyLock<Mutex<Option<Vec<u8>>>> =
    LazyLock::new(|| Mutex::new(None));

/// Fetch and SHA-256 verify `web.contract.wasm` using the active Fora container's
/// `mirror-manifest.json`, caching the verified bytes in memory for instant reuse.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn fetch_verified_web_contract_wasm() -> Result<Vec<u8>, String> {
    if let Ok(guard) = CACHED_WEB_CONTRACT_WASM.lock() {
        if let Some(bytes) = guard.as_ref() {
            return Ok(bytes.clone());
        }
    }
    let manifest = fetch_mirror_manifest().await?;
    let web_contract_wasm = fetch_from_container_with_warmup(
        &manifest.contracts_container_id,
        &manifest.web_contract_path,
    )
    .await?;
    let actual_wc_sha = sha256_hex(&web_contract_wasm);
    if actual_wc_sha != manifest.web_contract_sha256.to_lowercase() {
        return Err(format!(
            "web.contract.wasm integrity check failed (expected {}, got {actual_wc_sha})",
            manifest.web_contract_sha256
        ));
    }
    if let Ok(mut guard) = CACHED_WEB_CONTRACT_WASM.lock() {
        *guard = Some(web_contract_wasm.clone());
    }
    Ok(web_contract_wasm)
}

// ---------------------------------------------------------------------------
// Key derivation, web-container signing & contract ID calculation
// ---------------------------------------------------------------------------

/// Deterministically derive an Ed25519 web-container signing key from the user's
/// 32-byte 24-word Master Seed and a domain-separated scope tag.
pub fn derive_site_signing_key(master_seed: &[u8; 32], scope: &MirrorScope) -> SigningKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fora-site-mirror-ed25519-v1\0");
    hasher.update(master_seed);
    hasher.update(b"\0");
    hasher.update(scope.derivation_tag().as_bytes());
    let mut key_bytes = *hasher.finalize().as_bytes();
    let sk = SigningKey::from_bytes(&key_bytes);
    key_bytes.zeroize();
    sk
}

/// Format an Ed25519 signing key in the exact `web-container-keys.toml` format
/// accepted by `web-container-tool` and `deploy-tool`.
pub fn format_web_container_keys_toml(signing_key: &SigningKey) -> String {
    let sk_b58 = bs58::encode(signing_key.to_bytes()).into_string();
    let vk_b58 = bs58::encode(signing_key.verifying_key().to_bytes()).into_string();
    format!("[keys]\nsigning_key = \"{sk_b58}\"\nverifying_key = \"{vk_b58}\"\n")
}

/// Compute the Freenet `ContractKey` and base58 contract ID for a web-container
/// given `web.contract.wasm` bytes and the Ed25519 verifying key.
pub fn compute_web_container_contract_id(
    web_contract_wasm: &[u8],
    verifying_key: &VerifyingKey,
) -> (ContractKey, String) {
    let code_hash = *blake3::hash(web_contract_wasm).as_bytes();
    let params = verifying_key.to_bytes();
    let key = crate::constants::contract_key_from_code_hash(code_hash, &params);
    let id = key.id().to_string();
    (key, id)
}

/// Sign `archive_tar_xz` with `signing_key` at `version` and frame it into the
/// exact binary `webapp.state` layout required by `web-container-contract`:
/// `u64be(meta.len()) || cbor(WebContainerMetadata) || u64be(archive.len()) || archive`.
pub fn build_web_container_state(
    signing_key: &SigningKey,
    version: u32,
    archive_tar_xz: &[u8],
) -> Result<Vec<u8>, String> {
    if version == 0 {
        return Err("Web container version must be >= 1".to_string());
    }
    let mut msg = Vec::with_capacity(4 + archive_tar_xz.len());
    msg.extend_from_slice(&version.to_be_bytes());
    msg.extend_from_slice(archive_tar_xz);
    let signature = signing_key.sign(&msg);

    let metadata = WebContainerMetadata { version, signature };
    let mut meta_bytes = Vec::new();
    ciborium::ser::into_writer(&metadata, &mut meta_bytes)
        .map_err(|e| format!("Failed to serialize web-container metadata: {e}"))?;

    let mut state = Vec::with_capacity(8 + meta_bytes.len() + 8 + archive_tar_xz.len());
    state.extend_from_slice(&(meta_bytes.len() as u64).to_be_bytes());
    state.extend_from_slice(&meta_bytes);
    state.extend_from_slice(&(archive_tar_xz.len() as u64).to_be_bytes());
    state.extend_from_slice(archive_tar_xz);
    Ok(state)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn render_mirror_index_html(template: &str, contract_id: &str, site_title: &str) -> String {
    let clean_title = site_title.trim();
    let title = if clean_title.is_empty() {
        "Fora".to_string()
    } else {
        escape_html_text(clean_title)
    };
    template
        .replace("{{CONTRACT_ID}}", contract_id)
        .replace("{{SITE_TITLE}}", &title)
}

// ---------------------------------------------------------------------------
// Pure-Rust POSIX ustar TAR + Single-Stream 2-Block XZ (.tar.xz) assembler
// ---------------------------------------------------------------------------

/// Standard IEEE 802.3 CRC-32 (reflected polynomial 0xEDB88320).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Standard XZ / ECMA-182 CRC-64 (reflected polynomial 0xC96C5795D7870F42).
pub fn crc64_xz(data: &[u8]) -> u64 {
    let mut crc: u64 = 0xFFFF_FFFF_FFFF_FFFF;
    for &byte in data {
        crc ^= byte as u64;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xC96C_5795_D787_0F42 & mask);
        }
    }
    !crc
}

/// Encode an unsigned integer using XZ's multibyte VLQ encoding (little-endian base-128).
pub fn encode_xz_vlq(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

/// Append a single regular file entry in POSIX ustar TAR format (512-byte header
/// + 512-byte-aligned payload).
pub fn append_ustar_entry(name: &str, data: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > 100 {
        return Err(format!("TAR entry name invalid length: {name}"));
    }
    let mut header = [0u8; 512];
    // name (0..100)
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    // mode (100..108): "0000644\0"
    header[100..108].copy_from_slice(b"0000644\0");
    // uid (108..116): "0000000\0"
    header[108..116].copy_from_slice(b"0000000\0");
    // gid (116..124): "0000000\0"
    header[116..124].copy_from_slice(b"0000000\0");
    // size (124..136): 11 octal digits + NUL
    let size_octal = format!("{:011o}\0", data.len());
    if size_octal.len() != 12 {
        return Err(format!("TAR entry too large: {} bytes", data.len()));
    }
    header[124..136].copy_from_slice(size_octal.as_bytes());
    // mtime (136..148): "00000000000\0"
    header[136..148].copy_from_slice(b"00000000000\0");
    // chksum (148..156): 8 spaces while computing checksum
    header[148..156].copy_from_slice(b"        ");
    // typeflag (156): '0' (regular file)
    header[156] = b'0';
    // magic (257..263): "ustar\0"
    header[257..263].copy_from_slice(b"ustar\0");
    // version (263..265): "00"
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk_octal = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_octal.as_bytes());

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
    Ok(())
}

/// Build an XZ Block 2 using uncompressed LZMA2 chunks + CRC64-XZ check.
/// Returns `(raw_block_bytes, unpadded_size, uncompressed_size)`.
fn encode_uncompressed_xz_block(uncompressed: &[u8]) -> (Vec<u8>, u64, u64) {
    // Block Header (12 bytes):
    //   [0x02] encoded header size ((12/4) - 1 = 2)
    //   [0x00] block flags: 1 filter, no optional size fields
    //   [0x21, 0x01, 0x00] LZMA2 filter ID=0x21, props_len=1, dict_prop=0x00 (4 KiB)
    //   [0x00, 0x00, 0x00] header padding
    //   [CRC32_LE] over the preceding 8 bytes
    let header_body: [u8; 8] = [0x02, 0x00, 0x21, 0x01, 0x00, 0x00, 0x00, 0x00];
    let header_crc = crc32_ieee(&header_body);

    let mut block = Vec::with_capacity(12 + uncompressed.len() + (uncompressed.len() / 65536 + 1) * 3 + 16);
    block.extend_from_slice(&header_body);
    block.extend_from_slice(&header_crc.to_le_bytes());

    // LZMA2 uncompressed chunks (max 65536 bytes each)
    let mut lzma2_len: usize = 0;
    let mut first = true;
    for chunk in uncompressed.chunks(65536) {
        let ctrl: u8 = if first { 0x01 } else { 0x02 };
        first = false;
        let len_minus_one = (chunk.len() - 1) as u16;
        block.push(ctrl);
        block.extend_from_slice(&len_minus_one.to_be_bytes());
        block.extend_from_slice(chunk);
        lzma2_len += 3 + chunk.len();
    }
    // End of LZMA2 stream marker
    block.push(0x00);
    lzma2_len += 1;

    // Block Padding (0..=3 zero bytes so header + compressed + padding is a multiple of 4)
    let pad = (4 - ((12 + lzma2_len) % 4)) % 4;
    block.resize(block.len() + pad, 0);

    // CRC64-XZ Check (8 bytes little-endian)
    let check = crc64_xz(uncompressed);
    block.extend_from_slice(&check.to_le_bytes());

    // Per XZ spec §4.2: Unpadded Size = Block Header + Compressed Data + Check (excluding Block Padding)
    let unpadded_size = (12 + lzma2_len + 8) as u64;
    (block, unpadded_size, uncompressed.len() as u64)
}

/// Assemble a complete, spec-compliant single-stream 2-block `.tar.xz` archive:
/// - Block 1: pre-compressed XZ-CRC64 block containing the static shell TAR prefix
/// - Block 2: uncompressed LZMA2 XZ-CRC64 block containing `extra_files` + 1024-byte TAR EOF
pub fn assemble_two_block_tar_xz(
    block1: &[u8],
    block1_unpadded_size: u64,
    block1_uncompressed_size: u64,
    extra_files: &[(&str, &[u8])],
) -> Result<Vec<u8>, String> {
    let expected_padded_b1 = ((block1_unpadded_size + 3) & !3) as usize;
    if block1.len() != expected_padded_b1 {
        return Err(format!(
            "Invalid mirror base block length: got {}, expected {} (unpadded {})",
            block1.len(),
            expected_padded_b1,
            block1_unpadded_size
        ));
    }

    // Build Block 2 TAR suffix (custom files + 1024-byte TAR EOF trailer)
    let mut tar_suffix = Vec::new();
    for &(name, bytes) in extra_files {
        append_ustar_entry(name, bytes, &mut tar_suffix)?;
    }
    // Standard 2 x 512-byte zero blocks marking end of TAR archive
    tar_suffix.resize(tar_suffix.len() + 1024, 0);

    let (block2, b2_unpadded, b2_uncompressed) = encode_uncompressed_xz_block(&tar_suffix);

    let mut out = Vec::with_capacity(12 + block1.len() + block2.len() + 64);

    // 1. XZ Stream Header (12 bytes): magic + CRC64 flags (0x00, 0x04) + CRC32
    let stream_flags: [u8; 2] = [0x00, 0x04];
    out.extend_from_slice(b"\xfd7zXZ\x00");
    out.extend_from_slice(&stream_flags);
    out.extend_from_slice(&crc32_ieee(&stream_flags).to_le_bytes());

    // 2. Block 1 (raw pre-compressed XZ block)
    out.extend_from_slice(block1);

    // 3. Block 2 (fresh uncompressed-LZMA2 XZ block)
    out.extend_from_slice(&block2);

    // 4. XZ Index (2 records)
    let mut index = Vec::with_capacity(32);
    index.push(0x00); // Index Indicator
    encode_xz_vlq(2, &mut index); // Number of Records = 2
    encode_xz_vlq(block1_unpadded_size, &mut index);
    encode_xz_vlq(block1_uncompressed_size, &mut index);
    encode_xz_vlq(b2_unpadded, &mut index);
    encode_xz_vlq(b2_uncompressed, &mut index);
    // Index Padding (0..=3 zero bytes so index + 4-byte CRC32 is a multiple of 4)
    let idx_pad = (4 - (index.len() % 4)) % 4;
    index.resize(index.len() + idx_pad, 0);
    let idx_crc = crc32_ieee(&index);
    index.extend_from_slice(&idx_crc.to_le_bytes());
    out.extend_from_slice(&index);

    // 5. XZ Stream Footer (12 bytes): CRC32 + Backward Size + Stream Flags + "YZ"
    let backward_size: u32 = ((index.len() / 4) - 1) as u32;
    let mut footer_body = [0u8; 6];
    footer_body[0..4].copy_from_slice(&backward_size.to_le_bytes());
    footer_body[4..6].copy_from_slice(&stream_flags);
    let footer_crc = crc32_ieee(&footer_body);
    out.extend_from_slice(&footer_crc.to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");

    Ok(out)
}

/// Assemble a complete, spec-compliant single-stream, 1-block `.tar.xz` archive
/// using uncompressed LZMA2 chunks + CRC64-XZ check. Ideal for standalone media
/// web-containers where the media asset is already compressed (WebP/PNG/JPG/GIF/MP4/WebM).
pub fn assemble_single_block_tar_xz(files: &[(&str, &[u8])]) -> Result<Vec<u8>, String> {
    if files.is_empty() {
        return Err("Cannot assemble an empty TAR archive".to_string());
    }

    let total_payload: usize = files.iter().map(|(_, b)| b.len() + 1024).sum();
    let mut tar_bytes = Vec::with_capacity(total_payload + 1024);
    for &(name, bytes) in files {
        append_ustar_entry(name, bytes, &mut tar_bytes)?;
    }
    // Standard 2 x 512-byte zero blocks marking end of TAR archive
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    let (block1, b1_unpadded, b1_uncompressed) = encode_uncompressed_xz_block(&tar_bytes);

    let mut out = Vec::with_capacity(12 + block1.len() + 48);

    // 1. XZ Stream Header (12 bytes): magic + CRC64 flags (0x00, 0x04) + CRC32
    let stream_flags: [u8; 2] = [0x00, 0x04];
    out.extend_from_slice(b"\xfd7zXZ\x00");
    out.extend_from_slice(&stream_flags);
    out.extend_from_slice(&crc32_ieee(&stream_flags).to_le_bytes());

    // 2. Block 1 (uncompressed-LZMA2 XZ block)
    out.extend_from_slice(&block1);

    // 3. XZ Index (1 record)
    let mut index = Vec::with_capacity(24);
    index.push(0x00); // Index Indicator
    encode_xz_vlq(1, &mut index); // Number of Records = 1
    encode_xz_vlq(b1_unpadded, &mut index);
    encode_xz_vlq(b1_uncompressed, &mut index);
    let idx_pad = (4 - (index.len() % 4)) % 4;
    index.resize(index.len() + idx_pad, 0);
    let idx_crc = crc32_ieee(&index);
    index.extend_from_slice(&idx_crc.to_le_bytes());
    out.extend_from_slice(&index);

    // 4. XZ Stream Footer (12 bytes): CRC32 + Backward Size + Stream Flags + "YZ"
    let backward_size: u32 = ((index.len() / 4) - 1) as u32;
    let mut footer_body = [0u8; 6];
    footer_body[0..4].copy_from_slice(&backward_size.to_le_bytes());
    footer_body[4..6].copy_from_slice(&stream_flags);
    let footer_crc = crc32_ieee(&footer_body);
    out.extend_from_slice(&footer_crc.to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");

    Ok(out)
}

// ---------------------------------------------------------------------------
// Browser-side fetch, verify, assemble, sign & Freenet publish flow
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
async fn fetch_bytes(url: &str) -> Result<Vec<u8>, String> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;

    let window = web_sys::window().ok_or_else(|| "window is unavailable".to_string())?;
    let resp_val = JsFuture::from(window.fetch_with_str(url))
        .await
        .map_err(|err| format!("fetch {url} failed: {err:?}"))?;
    let resp: web_sys::Response = resp_val
        .dyn_into()
        .map_err(|_| format!("fetch {url} returned non-Response object"))?;
    if !resp.ok() {
        return Err(format!("HTTP {} fetching {url}", resp.status()));
    }
    let ab_promise = resp
        .array_buffer()
        .map_err(|err| format!("read body of {url} failed: {err:?}"))?;
    let ab_val = JsFuture::from(ab_promise)
        .await
        .map_err(|err| format!("await array_buffer of {url} failed: {err:?}"))?;
    Ok(js_sys::Uint8Array::new(&ab_val).to_vec())
}

#[cfg(target_arch = "wasm32")]
async fn fetch_from_container_with_warmup(
    container_id: &str,
    rel_path: &str,
) -> Result<Vec<u8>, String> {
    let prefix = web_container_url_prefix();
    let clean_rel = rel_path.trim_start_matches('/');
    let primary = format!("{prefix}{container_id}/{clean_rel}");
    match fetch_bytes(&primary).await {
        Ok(bytes) => Ok(bytes),
        Err(first_err) => {
            // Cold Freenet node: warm up the container root so the gateway unpacks it.
            let warmup = format!("{prefix}{container_id}/");
            let _ = fetch_bytes(&warmup).await;
            fetch_bytes(&primary).await.map_err(|_| first_err)
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn web_container_url_prefix() -> String {
    if let Some(pathname) = web_sys::window().and_then(|w| w.location().pathname().ok()) {
        for prefix in ["/v1/contract/web/", "/v2/contract/web/"] {
            if let Some(pos) = pathname.find(prefix) {
                return pathname[..pos + prefix.len()].to_string();
            }
        }
    }
    "/v1/contract/web/".to_string()
}

/// Fetch `./mirror-manifest.json` from the currently running Fora web-container.
#[cfg(target_arch = "wasm32")]
pub async fn fetch_mirror_manifest() -> Result<MirrorManifest, String> {
    let base = crate::util::current_site_base_path();
    let ts = crate::util::get_current_time() as u64;
    let url = format!("{base}mirror-manifest.json?t={ts}");
    let bytes = fetch_bytes(&url).await?;
    let manifest: MirrorManifest = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid mirror-manifest.json: {e}"))?;
    if manifest.schema != MIRROR_MANIFEST_SCHEMA {
        return Err(format!(
            "Unsupported mirror manifest schema: {}",
            manifest.schema
        ));
    }
    Ok(manifest)
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_mirror_manifest() -> Result<MirrorManifest, String> {
    Err("Site mirroring requires running inside a browser".to_string())
}

/// Fetch `./site-config.json` from the currently running container (returns `None`
/// if not present, e.g. on the official root Fora deployment).
#[cfg(target_arch = "wasm32")]
pub async fn fetch_current_site_config() -> Option<SiteConfig> {
    let base = crate::util::current_site_base_path();
    let url = format!("{base}site-config.json");
    let bytes = fetch_bytes(&url).await.ok()?;
    serde_json::from_slice::<SiteConfig>(&bytes).ok()
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_current_site_config() -> Option<SiteConfig> {
    None
}

/// Probe a previously published site's live `site-config.json` to discover its
/// latest `container_version` (helpful when updating from a second device after
/// restoring the 24-word Master Seed, including on a cold node that has not
/// unpacked the container yet).
#[cfg(target_arch = "wasm32")]
async fn probe_remote_container_version(contract_id: &str) -> Option<u32> {
    let ts = crate::util::get_current_time() as u64;
    let rel = format!("site-config.json?t={ts}");
    let bytes = fetch_from_container_with_warmup(contract_id, &rel)
        .await
        .ok()?;
    let cfg: SiteConfig = serde_json::from_slice(&bytes).ok()?;
    if cfg.container_version > 0 {
        Some(cfg.container_version)
    } else {
        None
    }
}

/// Publish (or update) an independent Freenet web-container directly from the browser.
#[cfg(target_arch = "wasm32")]
pub async fn publish_independent_site<F>(
    req: PublishRequest,
    mut on_progress: F,
) -> Result<PublishResult, String>
where
    F: FnMut(&'static str),
{
    use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
    use freenet_stdlib::prelude::{
        ContractCode, ContractContainer, ContractWasmAPIVersion, Parameters, RelatedContracts,
        WrappedContract, WrappedState,
    };
    use std::sync::Arc;
    use std::time::Duration;

    on_progress("Fetching release manifest…");
    let manifest = fetch_mirror_manifest().await?;

    on_progress("Fetching & verifying web-container contract…");
    let web_contract_wasm =
        fetch_from_container_with_warmup(&manifest.contracts_container_id, &manifest.web_contract_path)
            .await?;
    let actual_wc_sha = sha256_hex(&web_contract_wasm);
    if actual_wc_sha != manifest.web_contract_sha256.to_lowercase() {
        return Err(format!(
            "web.contract.wasm integrity check failed (expected {}, got {actual_wc_sha})",
            manifest.web_contract_sha256
        ));
    }

    on_progress("Fetching & verifying Fora base shell (~600 KB)…");
    let block1 =
        fetch_from_container_with_warmup(&manifest.mirror_base_id, &manifest.mirror_base_path)
            .await?;
    let actual_b1_sha = sha256_hex(&block1);
    if actual_b1_sha != manifest.mirror_base_sha256.to_lowercase() {
        return Err(format!(
            "mirror base shell integrity check failed (expected {}, got {actual_b1_sha})",
            manifest.mirror_base_sha256
        ));
    }

    // Select Ed25519 signing key:
    // - Immutable: fresh ephemeral OsRng key, dropped/zeroized immediately after signing.
    // - Updatable: deterministic from Master Seed if available, else OsRng (user downloads TOML).
    let (signing_key, derived_from_seed) = match req.mode {
        PublishMode::Immutable => {
            let mut rng = rand::rngs::OsRng;
            (SigningKey::generate(&mut rng), false)
        }
        PublishMode::Updatable => {
            if let Some(mut seed) = crate::util::hd_wallet::cached_active_master_seed() {
                let sk = derive_site_signing_key(&seed, &req.scope);
                seed.zeroize();
                (sk, true)
            } else {
                let mut rng = rand::rngs::OsRng;
                (SigningKey::generate(&mut rng), false)
            }
        }
    };

    let verifying_key = signing_key.verifying_key();
    let (contract_key, contract_id) =
        compute_web_container_contract_id(&web_contract_wasm, &verifying_key);

    // Determine monotonic web-container-contract version (>= 1).
    let container_version = match req.mode {
        PublishMode::Immutable => 1u32,
        PublishMode::Updatable => {
            let local_prev = req.previous_version.unwrap_or(0);
            let remote_prev = probe_remote_container_version(&contract_id)
                .await
                .unwrap_or(0);
            local_prev.max(remote_prev).saturating_add(1).max(1)
        }
    };

    on_progress("Assembling & signing .tar.xz bundle…");
    let clean_title = req.site_title.trim();
    let effective_title = if clean_title.is_empty() {
        "Fora".to_string()
    } else {
        clean_title.to_string()
    };

    let index_html =
        render_mirror_index_html(&manifest.index_html_template, &contract_id, &effective_title);
    let site_config = SiteConfig {
        schema: SITE_CONFIG_SCHEMA.to_string(),
        site_title: Some(effective_title.clone()),
        default_forum_id: req.scope.default_forum_id().map(|s| s.to_string()),
        container_version,
        source_ui_version: manifest.source_ui_version.clone(),
        immutable: req.mode == PublishMode::Immutable,
    };
    let site_config_json = serde_json::to_vec(&site_config)
        .map_err(|e| format!("Failed to serialize site-config.json: {e}"))?;
    let manifest_json = serde_json::to_vec(&manifest)
        .map_err(|e| format!("Failed to serialize mirror-manifest.json: {e}"))?;

    let extra_files: [(&str, &[u8]); 4] = [
        ("index.html", index_html.as_bytes()),
        ("site-config.json", &site_config_json),
        ("version.txt", manifest.source_ui_version.as_bytes()),
        ("mirror-manifest.json", &manifest_json),
    ];

    let archive_tar_xz = assemble_two_block_tar_xz(
        &block1,
        manifest.block1_unpadded_size,
        manifest.block1_uncompressed_size,
        &extra_files,
    )?;

    let state_bytes = build_web_container_state(&signing_key, container_version, &archive_tar_xz)?;

    let keys_toml = match req.mode {
        PublishMode::Updatable => Some(format_web_container_keys_toml(&signing_key)),
        PublishMode::Immutable => None,
    };
    // Explicitly drop the signing key immediately (especially critical for Immutable burn-key mode).
    drop(signing_key);

    on_progress("Publishing to Freenet network…");
    let instance_id = *contract_key.id();
    let rx = register_mirror_put_waiter(instance_id);

    let contract_container = ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(
            Arc::new(ContractCode::from(web_contract_wasm)),
            Parameters::from(verifying_key.to_bytes().to_vec()),
        ),
    ));

    let put_request = ClientRequest::ContractOp(ContractRequest::Put {
        contract: contract_container,
        state: WrappedState::new(state_bytes),
        related_contracts: RelatedContracts::new(),
        subscribe: false,
        blocking_subscribe: false,
    });

    if let Err(err) = crate::components::app::send_client_request(put_request).await {
        clear_mirror_put_waiter(&instance_id);
        return Err(format!("Failed to send publish request to Freenet node: {err}"));
    }

    // Await PutResponse with a 60-second safety timeout.
    use futures::future::{select, Either};
    let timeout = futures_timer::Delay::new(Duration::from_secs(60));
    futures::pin_mut!(rx);
    futures::pin_mut!(timeout);
    match select(rx, timeout).await {
        Either::Left((Ok(Ok(())), _)) => {}
        Either::Left((Ok(Err(e)), _)) => return Err(e),
        Either::Left((Err(_), _)) => {
            return Err("Publish response channel closed unexpectedly.".to_string());
        }
        Either::Right((_, _)) => {
            clear_mirror_put_waiter(&instance_id);
            return Err(
                "Timed out waiting for Freenet node confirmation (60s). Check node connection and try again."
                    .to_string(),
            );
        }
    }

    let now_ms = crate::util::get_current_time() as i64;
    let record = PublishedSiteRecord {
        contract_id: contract_id.clone(),
        container_version,
        source_ui_version: manifest.source_ui_version,
        immutable: req.mode == PublishMode::Immutable,
        derived_from_seed,
        site_title: effective_title,
        default_forum_id: req.scope.default_forum_id().map(|s| s.to_string()),
        updated_at_ms: now_ms,
    };

    let open_url = format!("https://freenet.org/open/#{contract_id}/");
    let local_url = format!("{}{contract_id}/", web_container_url_prefix());

    Ok(PublishResult {
        record,
        open_url,
        local_url,
        keys_toml,
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn publish_independent_site<F>(
    _req: PublishRequest,
    _on_progress: F,
) -> Result<PublishResult, String>
where
    F: FnMut(&'static str),
{
    Err("Site publishing requires running inside a browser".to_string())
}

/// Trigger a browser file download for a plain-text file (such as `web-container-keys.toml`).
#[cfg(target_arch = "wasm32")]
pub fn trigger_text_download(filename: &str, content: &str) -> Result<(), String> {
    use wasm_bindgen::JsCast;

    let window = web_sys::window().ok_or_else(|| "window unavailable".to_string())?;
    let document = window.document().ok_or_else(|| "document unavailable".to_string())?;
    let parts = js_sys::Array::new();
    parts.push(&wasm_bindgen::JsValue::from_str(content));
    let bag = web_sys::BlobPropertyBag::new();
    bag.set_type("text/plain;charset=utf-8");
    let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &bag)
        .map_err(|e| format!("Blob creation failed: {e:?}"))?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|e| format!("createObjectURL failed: {e:?}"))?;

    let a: web_sys::HtmlAnchorElement = document
        .create_element("a")
        .map_err(|e| format!("createElement failed: {e:?}"))?
        .dyn_into()
        .map_err(|_| "cast to HtmlAnchorElement failed".to_string())?;
    a.set_href(&url);
    a.set_download(filename);
    a.style().set_property("display", "none").ok();
    if let Some(body) = document.body() {
        let _ = body.append_child(&a);
        a.click();
        let _ = body.remove_child(&a);
    } else {
        a.click();
    }
    let _ = web_sys::Url::revoke_object_url(&url);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn trigger_text_download(_filename: &str, _content: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    #[test]
    fn crc32_and_crc64_match_standard_vectors() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc64_xz(b"123456789"), 0x995D_C9BB_DF19_39FA);
    }

    #[test]
    fn xz_vlq_encoding_matches_spec() {
        let mut out = Vec::new();
        encode_xz_vlq(0, &mut out);
        assert_eq!(out, vec![0x00]);
        out.clear();
        encode_xz_vlq(127, &mut out);
        assert_eq!(out, vec![0x7F]);
        out.clear();
        encode_xz_vlq(128, &mut out);
        assert_eq!(out, vec![0x80, 0x01]);
        out.clear();
        encode_xz_vlq(0x12345, &mut out);
        assert_eq!(out, vec![0xC5, 0xC6, 0x04]);
    }

    #[test]
    fn ustar_entry_header_checksum_and_alignment() {
        let mut tar = Vec::new();
        append_ustar_entry("hello.txt", b"hello world", &mut tar).unwrap();
        assert_eq!(tar.len(), 1024);
        assert_eq!(&tar[0..9], b"hello.txt");
        assert_eq!(&tar[257..263], b"ustar\0");
        assert_eq!(&tar[512..523], b"hello world");
        // Verify checksum independently
        let mut header_copy = [0u8; 512];
        header_copy.copy_from_slice(&tar[..512]);
        let stored = std::str::from_utf8(&header_copy[148..154]).unwrap();
        let stored_val = u32::from_str_radix(stored.trim(), 8).unwrap();
        header_copy[148..156].copy_from_slice(b"        ");
        let computed: u32 = header_copy.iter().map(|&b| b as u32).sum();
        assert_eq!(stored_val, computed);
    }

    #[test]
    fn two_block_tar_xz_has_valid_header_index_and_footer() {
        // Synthesize a valid Block 1 using our uncompressed block encoder
        let mut tar1 = Vec::new();
        append_ustar_entry("base.txt", b"base payload", &mut tar1).unwrap();
        let (b1, b1_unpadded, b1_uncompressed) = encode_uncompressed_xz_block(&tar1);

        let xz = assemble_two_block_tar_xz(
            &b1,
            b1_unpadded,
            b1_uncompressed,
            &[
                ("index.html", b"<!doctype html><title>My Forum</title>"),
                ("version.txt", b"883"),
            ],
        )
        .unwrap();

        assert_eq!(&xz[0..6], b"\xfd7zXZ\x00");
        assert_eq!(&xz[6..8], &[0x00, 0x04]);
        assert_eq!(&xz[xz.len() - 2..], b"YZ");
        assert_eq!(xz.len() % 4, 0);

        // Verify footer CRC32
        let footer = &xz[xz.len() - 12..];
        let footer_crc = u32::from_le_bytes(footer[0..4].try_into().unwrap());
        assert_eq!(footer_crc, crc32_ieee(&footer[4..10]));

        // Cross-verify with Python's stdlib lzma + tarfile when python is available
        let py_script = r#"
import io, lzma, sys, tarfile
raw = sys.stdin.buffer.read()
tar_bytes = lzma.decompress(raw)
with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode='r:') as tf:
    names = tf.getnames()
    assert names == ['base.txt', 'index.html', 'version.txt'], f'unexpected names: {names}'
    assert tf.extractfile('base.txt').read() == b'base payload'
    assert tf.extractfile('index.html').read() == b'<!doctype html><title>My Forum</title>'
    assert tf.extractfile('version.txt').read() == b'883'
"#;
        if let Ok(mut child) = std::process::Command::new("python")
            .args(["-c", py_script])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(&xz).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "Python lzma/tarfile verification failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn signing_and_state_framing_matches_web_container_contract() {
        let seed = [42u8; 32];
        let scope_a = MirrorScope::Forum {
            owner_vk_b58: "BoardKeyA".to_string(),
        };
        let scope_b = MirrorScope::Generic;
        let sk_a1 = derive_site_signing_key(&seed, &scope_a);
        let sk_a2 = derive_site_signing_key(&seed, &scope_a);
        let sk_b = derive_site_signing_key(&seed, &scope_b);
        assert_eq!(sk_a1.to_bytes(), sk_a2.to_bytes());
        assert_ne!(sk_a1.to_bytes(), sk_b.to_bytes());

        let archive = b"dummy-tar-xz-payload";
        let state = build_web_container_state(&sk_a1, 3, archive).unwrap();
        let meta_len = u64::from_be_bytes(state[0..8].try_into().unwrap()) as usize;
        let meta_bytes = &state[8..8 + meta_len];
        let arch_len =
            u64::from_be_bytes(state[8 + meta_len..16 + meta_len].try_into().unwrap()) as usize;
        let arch_bytes = &state[16 + meta_len..16 + meta_len + arch_len];
        assert_eq!(arch_bytes, archive);

        let meta: WebContainerMetadata = ciborium::de::from_reader(meta_bytes).unwrap();
        assert_eq!(meta.version, 3);
        let mut signed_msg = Vec::new();
        signed_msg.extend_from_slice(&3u32.to_be_bytes());
        signed_msg.extend_from_slice(archive);
        assert!(sk_a1.verifying_key().verify(&signed_msg, &meta.signature).is_ok());

        let toml = format_web_container_keys_toml(&sk_a1);
        assert!(toml.contains("[keys]\n"));
        assert!(toml.contains("signing_key = \""));
        assert!(toml.contains("verifying_key = \""));
    }

    #[test]
    fn render_index_html_escapes_title_and_replaces_contract_id() {
        let tpl = r#"<title>{{SITE_TITLE}}</title><script src="/v1/contract/web/{{CONTRACT_ID}}/assets/app.js"></script>"#;
        let out = render_mirror_index_html(tpl, "NewSite123", "Cats & <Dogs>");
        assert_eq!(
            out,
            r#"<title>Cats &amp; &lt;Dogs&gt;</title><script src="/v1/contract/web/NewSite123/assets/app.js"></script>"#
        );
    }
}
