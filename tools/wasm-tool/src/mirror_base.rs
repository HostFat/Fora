//! Pure-Rust (with statically linked liblzma via `xz2`) builder for the
//! pre-compressed XZ Block 1 (`block1.bin`) used by Fora's browser-side
//! 1-click Independent Site / Mirror publisher.
//!
//! Eliminates any dependency on Python 3 during `deploy-fast.ps1`.

use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use xz2::stream::{Check, Stream};
use xz2::write::XzEncoder;

const EXCLUDED_ROOT_FILES: &[&str] = &[
    "index.html",
    "version.txt",
    "site-config.json",
    "mirror-manifest.json",
];

const XZ_HEADER_MAGIC: &[u8; 6] = b"\xfd7zXZ\x00";
const XZ_FOOTER_MAGIC: &[u8; 2] = b"YZ";
const XZ_CHECK_CRC64_FLAGS: &[u8; 2] = &[0x00, 0x04];

pub struct MirrorBaseMeta {
    pub block1_sha256: String,
    pub block1_size: usize,
    pub block1_unpadded_size: u64,
    pub block1_uncompressed_size: u64,
    pub file_count: usize,
}

fn crc32_ieee(data: &[u8]) -> u32 {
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

fn decode_vlq(data: &[u8], offset: &mut usize) -> Result<u64, String> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *offset >= data.len() {
            return Err("Truncated XZ VLQ integer".to_string());
        }
        let b = data[*offset];
        *offset += 1;
        val |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift > 63 {
            return Err("XZ VLQ integer overflow".to_string());
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn append_ustar_entry(name: &str, data: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > 100 {
        return Err(format!("TAR entry name invalid length (1..=100): {name}"));
    }
    let mut header = [0u8; 512];
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_octal = format!("{:011o}\0", data.len());
    if size_octal.len() != 12 {
        return Err(format!("TAR entry too large: {} bytes", data.len()));
    }
    header[124..136].copy_from_slice(size_octal.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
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

fn collect_files_recursive(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read dir entry: {e}"))?;
        let path = entry.path();
        let meta = fs::metadata(&path)
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if meta.is_dir() {
            collect_files_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix failed: {e}"))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel_posix, path));
        }
    }
    Ok(())
}

fn build_tar_prefix(source_dir: &Path) -> Result<(Vec<u8>, usize), String> {
    let mut files = Vec::new();
    collect_files_recursive(source_dir, source_dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut tar_prefix = Vec::new();
    let mut file_count = 0usize;
    for (rel, path) in files {
        if EXCLUDED_ROOT_FILES.contains(&rel.as_str()) {
            continue;
        }
        let raw = fs::read(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        append_ustar_entry(&rel, &raw, &mut tar_prefix)?;
        file_count += 1;
    }
    if file_count == 0 || tar_prefix.is_empty() {
        return Err(format!("No static shell files found in {}", source_dir.display()));
    }
    Ok((tar_prefix, file_count))
}

fn extract_single_xz_block(
    xz_bytes: &[u8],
    expected_uncompressed: usize,
) -> Result<(Vec<u8>, u64, u64), String> {
    if xz_bytes.len() < 32 {
        return Err("XZ output unexpectedly short".to_string());
    }
    // 1. Stream Header (12 bytes)
    if &xz_bytes[0..6] != XZ_HEADER_MAGIC {
        return Err("Invalid XZ stream header magic".to_string());
    }
    let stream_flags = &xz_bytes[6..8];
    if stream_flags != XZ_CHECK_CRC64_FLAGS {
        return Err(format!("Expected CRC64 stream flags 00 04, got {stream_flags:02x?}"));
    }
    let header_crc = u32::from_le_bytes(xz_bytes[8..12].try_into().unwrap());
    if crc32_ieee(stream_flags) != header_crc {
        return Err("Invalid XZ stream header CRC32".to_string());
    }

    // 2. Stream Footer (last 12 bytes)
    let footer = &xz_bytes[xz_bytes.len() - 12..];
    if &footer[10..12] != XZ_FOOTER_MAGIC {
        return Err("Invalid XZ stream footer magic".to_string());
    }
    if &footer[8..10] != stream_flags {
        return Err("XZ stream footer flags mismatch".to_string());
    }
    let footer_crc = u32::from_le_bytes(footer[0..4].try_into().unwrap());
    if crc32_ieee(&footer[4..10]) != footer_crc {
        return Err("Invalid XZ stream footer CRC32".to_string());
    }

    let backward_size = u32::from_le_bytes(footer[4..8].try_into().unwrap()) as usize;
    let index_size = (backward_size + 1) * 4;
    if xz_bytes.len() < 12 + index_size + 12 {
        return Err("Invalid XZ index size".to_string());
    }
    let index_start = xz_bytes.len() - 12 - index_size;
    if index_start <= 12 {
        return Err("Invalid XZ index offset".to_string());
    }

    // 3. Index
    let index_bytes = &xz_bytes[index_start..xz_bytes.len() - 12];
    let index_crc = u32::from_le_bytes(index_bytes[index_bytes.len() - 4..].try_into().unwrap());
    if crc32_ieee(&index_bytes[..index_bytes.len() - 4]) != index_crc {
        return Err("Invalid XZ index CRC32".to_string());
    }
    if index_bytes[0] != 0x00 {
        return Err("XZ index indicator must be 0x00".to_string());
    }
    let mut pos = 1usize;
    let num_records = decode_vlq(index_bytes, &mut pos)?;
    if num_records != 1 {
        return Err(format!("Expected 1 XZ block record, got {num_records}"));
    }
    let unpadded_size = decode_vlq(index_bytes, &mut pos)?;
    let uncompressed_size = decode_vlq(index_bytes, &mut pos)?;
    if uncompressed_size != expected_uncompressed as u64 {
        return Err(format!(
            "Uncompressed size mismatch: index={uncompressed_size}, expected={expected_uncompressed}"
        ));
    }

    let block_bytes = &xz_bytes[12..index_start];
    let padded_expected = ((unpadded_size + 3) & !3) as usize;
    if block_bytes.len() != padded_expected {
        return Err(format!(
            "Block byte length mismatch: actual={}, padded_expected={padded_expected}",
            block_bytes.len()
        ));
    }

    Ok((block_bytes.to_vec(), unpadded_size, uncompressed_size))
}

pub fn build_mirror_base(
    source_dir: &Path,
    out_block: &Path,
    out_meta: &Path,
    level: u32,
) -> Result<MirrorBaseMeta, String> {
    if !source_dir.is_dir() {
        return Err(format!("Source directory not found: {}", source_dir.display()));
    }
    let (tar_prefix, file_count) = build_tar_prefix(source_dir)?;
    let clamped_level = level.clamp(1, 9);
    let stream = Stream::new_easy_encoder(clamped_level, Check::Crc64)
        .map_err(|e| format!("Failed to initialize XZ-CRC64 encoder: {e}"))?;
    let mut encoder = XzEncoder::new_stream(Vec::new(), stream);
    encoder
        .write_all(&tar_prefix)
        .map_err(|e| format!("XZ compression write failed: {e}"))?;
    let xz_bytes = encoder
        .finish()
        .map_err(|e| format!("XZ compression finish failed: {e}"))?;

    let (block1_bytes, unpadded_size, uncompressed_size) =
        extract_single_xz_block(&xz_bytes, tar_prefix.len())?;

    if let Some(parent) = out_block.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    fs::write(out_block, &block1_bytes)
        .map_err(|e| format!("failed to write {}: {e}", out_block.display()))?;

    let block1_sha256 = sha256_hex(&block1_bytes);
    let meta = MirrorBaseMeta {
        block1_sha256: block1_sha256.clone(),
        block1_size: block1_bytes.len(),
        block1_unpadded_size: unpadded_size,
        block1_uncompressed_size: uncompressed_size,
        file_count,
    };

    let json = format!(
        "{{\n  \"block1_sha256\": \"{}\",\n  \"block1_size\": {},\n  \"block1_unpadded_size\": {},\n  \"block1_uncompressed_size\": {},\n  \"file_count\": {}\n}}\n",
        meta.block1_sha256,
        meta.block1_size,
        meta.block1_unpadded_size,
        meta.block1_uncompressed_size,
        meta.file_count
    );
    if let Some(parent) = out_meta.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    fs::write(out_meta, json)
        .map_err(|e| format!("failed to write {}: {e}", out_meta.display()))?;

    println!(
        "Built mirror-base Block 1 (wasm-tool): {} files, {} raw -> {} xz bytes (sha256={}...)",
        meta.file_count,
        meta.block1_uncompressed_size,
        meta.block1_size,
        &meta.block1_sha256[..12]
    );
    Ok(meta)
}

pub fn cmd_build_mirror_base(args: &[String]) -> Result<(), String> {
    let mut source_dir: Option<PathBuf> = None;
    let mut out_block: Option<PathBuf> = None;
    let mut out_meta: Option<PathBuf> = None;
    let mut level: u32 = 9;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source-dir" => {
                i += 1;
                source_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--source-dir requires a value")?,
                ));
            }
            "--out-block" => {
                i += 1;
                out_block = Some(PathBuf::from(
                    args.get(i).ok_or("--out-block requires a value")?,
                ));
            }
            "--out-meta" => {
                i += 1;
                out_meta = Some(PathBuf::from(
                    args.get(i).ok_or("--out-meta requires a value")?,
                ));
            }
            "--level" => {
                i += 1;
                level = args
                    .get(i)
                    .ok_or("--level requires a value")?
                    .parse::<u32>()
                    .map_err(|_| "--level must be an integer 1..=9".to_string())?;
            }
            other => return Err(format!("Unknown build-mirror-base flag: {other}")),
        }
        i += 1;
    }

    let source_dir = source_dir.ok_or("Missing required --source-dir")?;
    let out_block = out_block.ok_or("Missing required --out-block")?;
    let out_meta = out_meta.ok_or("Missing required --out-meta")?;
    build_mirror_base(&source_dir, &out_block, &out_meta, level)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use xz2::read::XzDecoder;

    fn encode_vlq(mut value: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (value & 0x7F) as u8;
            value >>= 7;
            if value != 0 {
                b |= 0x80;
                out.push(b);
            } else {
                out.push(b);
                break;
            }
        }
    }

    #[test]
    fn build_mirror_base_excludes_root_dynamic_files_and_decompresses_cleanly() {
        let tmp = std::env::temp_dir().join(format!(
            "wasm-tool-mirror-test-{}",
            std::process::id()
        ));
        let src = tmp.join("public");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(src.join("i18n")).unwrap();
        fs::write(src.join("index.html"), b"<html>ignored</html>").unwrap();
        fs::write(src.join("version.txt"), b"999").unwrap();
        fs::write(src.join("site-config.json"), b"{}").unwrap();
        fs::write(src.join("mirror-manifest.json"), b"{}").unwrap();
        fs::write(src.join("styles.css"), b"body{color:red}").unwrap();
        // Include trailing 1024 zero bytes to prove binary tails are preserved intact
        let mut bin_with_zeros = b"WASM".to_vec();
        bin_with_zeros.resize(4 + 1024, 0);
        fs::write(src.join("i18n/it.json"), &bin_with_zeros).unwrap();

        let out_block = tmp.join("block1.bin");
        let out_meta = tmp.join("meta.json");
        let meta = build_mirror_base(&src, &out_block, &out_meta, 1).unwrap();
        assert_eq!(meta.file_count, 2);

        let block1 = fs::read(&out_block).unwrap();
        assert_eq!(block1.len(), meta.block1_size);
        assert_eq!(sha256_hex(&block1), meta.block1_sha256);

        // Wrap single Block 1 with standard XZ header + 1-record index + footer
        // and verify `xz2::read::XzDecoder` recovers the exact TAR prefix bytes.
        let mut xz = Vec::new();
        xz.extend_from_slice(XZ_HEADER_MAGIC);
        xz.extend_from_slice(XZ_CHECK_CRC64_FLAGS);
        xz.extend_from_slice(&crc32_ieee(XZ_CHECK_CRC64_FLAGS).to_le_bytes());
        xz.extend_from_slice(&block1);
        let mut idx = vec![0x00];
        encode_vlq(1, &mut idx);
        encode_vlq(meta.block1_unpadded_size, &mut idx);
        encode_vlq(meta.block1_uncompressed_size, &mut idx);
        while idx.len() % 4 != 0 {
            idx.push(0);
        }
        let idx_crc = crc32_ieee(&idx);
        idx.extend_from_slice(&idx_crc.to_le_bytes());
        xz.extend_from_slice(&idx);
        let back = ((idx.len() / 4) - 1) as u32;
        let mut fbody = [0u8; 6];
        fbody[0..4].copy_from_slice(&back.to_le_bytes());
        fbody[4..6].copy_from_slice(XZ_CHECK_CRC64_FLAGS);
        xz.extend_from_slice(&crc32_ieee(&fbody).to_le_bytes());
        xz.extend_from_slice(&fbody);
        xz.extend_from_slice(XZ_FOOTER_MAGIC);

        let mut decompressed = Vec::new();
        XzDecoder::new(&xz[..]).read_to_end(&mut decompressed).unwrap();
        assert_eq!(decompressed.len() as u64, meta.block1_uncompressed_size);
        // Header 0 = i18n/it.json (512 header + 1536 data), Header 1 = styles.css (512 header + 512 data)
        assert_eq!(decompressed.len(), 512 + 1536 + 512 + 512);
        assert_eq!(&decompressed[0..12], b"i18n/it.json");
        assert_eq!(&decompressed[512..516], b"WASM");
        assert_eq!(&decompressed[2048..2058], b"styles.css");
        assert_eq!(&decompressed[2560..2575], b"body{color:red}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
