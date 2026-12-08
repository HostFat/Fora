#!/usr/bin/env python3
"""Build a pre-compressed XZ Block 1 (`block1.bin`) containing the static
uncompressed POSIX ustar TAR prefix of a Fora UI web-container shell.

Why:
  The browser-side 1-click Independent Site / Mirror publisher needs to produce
  a compact (~600 KiB), spec-compliant `.tar.xz` archive containing the full
  Fora UI shell + a customized `index.html`, `site-config.json`, `version.txt`,
  and `mirror-manifest.json` — without shipping a heavy C/WASM LZMA encoder.

  Because the XZ file format supports multiple independent Blocks inside a
  single Stream (decoded natively by every XZ implementation: `xz2`, `liblzma`,
  `tar -J`, Python `lzma`, and Freenet's web-container extractor), this script:
    1. Builds a deterministic POSIX ustar TAR stream of all static shell files
       (excluding `index.html`, `version.txt`, `site-config.json`, and
       `mirror-manifest.json`), WITHOUT the trailing 1024-byte TAR EOF trailer.
    2. Compresses it as a single XZ-CRC64 block (`preset=9`).
    3. Extracts the exact raw Block 1 bytes (header + LZMA2 + padding + CRC64)
       along with `unpadded_size` and `uncompressed_size` from the XZ Index.
    4. Writes `block1.bin` and a JSON metadata file with SHA-256 and sizes.

Zero external dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
import pathlib
import struct
import tarfile
import zlib

EXCLUDED_ROOT_FILES = {
    "index.html",
    "version.txt",
    "site-config.json",
    "mirror-manifest.json",
}

XZ_HEADER_MAGIC = b"\xfd7zXZ\x00"
XZ_FOOTER_MAGIC = b"YZ"
XZ_CHECK_CRC64_FLAGS = b"\x00\x04"


def decode_vlq(data: bytes, offset: int) -> tuple[int, int]:
    """Decode an XZ multibyte integer (little-endian base-128 VLQ)."""
    val = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("Truncated XZ VLQ integer")
        b = data[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, offset
        shift += 7
        if shift > 63:
            raise ValueError("XZ VLQ integer overflow")


def build_tar_prefix(source_dir: pathlib.Path) -> tuple[bytes, int]:
    """Build a deterministic POSIX ustar TAR byte stream WITHOUT the 1024-byte
    all-zero EOF trailer so a browser can append Block 2 entries seamlessly."""
    buf = io.BytesIO()
    file_count = 0
    expected_prefix_len = 0

    all_files = sorted(
        (p for p in source_dir.rglob("*") if p.is_file()),
        key=lambda p: p.relative_to(source_dir).as_posix(),
    )

    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for path in all_files:
            rel = path.relative_to(source_dir).as_posix()
            if rel in EXCLUDED_ROOT_FILES:
                continue
            raw = path.read_bytes()
            info = tarfile.TarInfo(name=rel)
            info.size = len(raw)
            info.mode = 0o644
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            tf.addfile(info, io.BytesIO(raw))
            padded_data = ((len(raw) + 511) // 512) * 512
            expected_prefix_len += 512 + padded_data
            file_count += 1

    tar_bytes = buf.getvalue()
    if len(tar_bytes) < expected_prefix_len + 1024:
        raise ValueError(
            f"Unexpected TAR length {len(tar_bytes)} < expected {expected_prefix_len} + 1024"
        )
    trailer = tar_bytes[expected_prefix_len:]
    if any(b != 0 for b in trailer):
        raise ValueError("Non-zero bytes found in TAR EOF trailer")

    tar_prefix = tar_bytes[:expected_prefix_len]
    if file_count == 0 or len(tar_prefix) == 0:
        raise ValueError(f"No static shell files found in {source_dir}")
    return tar_prefix, file_count


def extract_single_xz_block(xz_bytes: bytes, expected_uncompressed: int) -> tuple[bytes, int, int]:
    """Verify a single-stream, single-block XZ-CRC64 file and return
    (raw_block_bytes, unpadded_size, uncompressed_size)."""
    if len(xz_bytes) < 32:
        raise ValueError("XZ output unexpectedly short")

    # 1. Stream Header (12 bytes)
    if xz_bytes[:6] != XZ_HEADER_MAGIC:
        raise ValueError("Invalid XZ stream header magic")
    stream_flags = xz_bytes[6:8]
    if stream_flags != XZ_CHECK_CRC64_FLAGS:
        raise ValueError(f"Expected CRC64 stream flags 00 04, got {stream_flags.hex()}")
    header_crc = struct.unpack("<I", xz_bytes[8:12])[0]
    if (zlib.crc32(stream_flags) & 0xFFFFFFFF) != header_crc:
        raise ValueError("Invalid XZ stream header CRC32")

    # 2. Stream Footer (last 12 bytes)
    footer = xz_bytes[-12:]
    if footer[10:12] != XZ_FOOTER_MAGIC:
        raise ValueError("Invalid XZ stream footer magic")
    if footer[8:10] != stream_flags:
        raise ValueError("XZ stream footer flags mismatch")
    footer_crc = struct.unpack("<I", footer[0:4])[0]
    if (zlib.crc32(footer[4:10]) & 0xFFFFFFFF) != footer_crc:
        raise ValueError("Invalid XZ stream footer CRC32")

    backward_size_field = struct.unpack("<I", footer[4:8])[0]
    index_size = (backward_size_field + 1) * 4
    index_start = len(xz_bytes) - 12 - index_size
    if index_start <= 12:
        raise ValueError("Invalid XZ index offset")

    # 3. Index
    index_bytes = xz_bytes[index_start : len(xz_bytes) - 12]
    index_crc = struct.unpack("<I", index_bytes[-4:])[0]
    if (zlib.crc32(index_bytes[:-4]) & 0xFFFFFFFF) != index_crc:
        raise ValueError("Invalid XZ index CRC32")
    if index_bytes[0] != 0x00:
        raise ValueError("XZ index indicator must be 0x00")

    pos = 1
    num_records, pos = decode_vlq(index_bytes, pos)
    if num_records != 1:
        raise ValueError(f"Expected 1 XZ block record, got {num_records}")
    unpadded_size, pos = decode_vlq(index_bytes, pos)
    uncompressed_size, pos = decode_vlq(index_bytes, pos)

    if uncompressed_size != expected_uncompressed:
        raise ValueError(
            f"Uncompressed size mismatch: index={uncompressed_size}, expected={expected_uncompressed}"
        )

    block_bytes = xz_bytes[12:index_start]
    padded_expected = (unpadded_size + 3) & ~3
    if len(block_bytes) != padded_expected:
        raise ValueError(
            f"Block byte length mismatch: actual={len(block_bytes)}, padded_expected={padded_expected}"
        )

    return block_bytes, unpadded_size, uncompressed_size


def main() -> int:
    parser = argparse.ArgumentParser(description="Build pre-compressed XZ Block 1 for Fora site mirroring")
    parser.add_argument("--source-dir", required=True, help="Staged UI public directory")
    parser.add_argument("--out-block", required=True, help="Output path for raw XZ Block 1 (e.g. block1.bin)")
    parser.add_argument("--out-meta", required=True, help="Output path for JSON metadata")
    parser.add_argument("--level", type=int, default=9, help="XZ compression level 1..9 (default: 9)")
    args = parser.parse_args()

    source_dir = pathlib.Path(args.source_dir)
    if not source_dir.is_dir():
        raise SystemExit(f"ERROR: source directory not found: {source_dir}")

    tar_prefix, file_count = build_tar_prefix(source_dir)
    preset = max(1, min(9, args.level))
    xz_bytes = lzma.compress(
        tar_prefix,
        format=lzma.FORMAT_XZ,
        check=lzma.CHECK_CRC64,
        preset=preset,
    )
    block1_bytes, unpadded_size, uncompressed_size = extract_single_xz_block(
        xz_bytes, len(tar_prefix)
    )

    out_block = pathlib.Path(args.out_block)
    out_block.parent.mkdir(parents=True, exist_ok=True)
    out_block.write_bytes(block1_bytes)

    meta = {
        "block1_sha256": hashlib.sha256(block1_bytes).hexdigest(),
        "block1_size": len(block1_bytes),
        "block1_unpadded_size": unpadded_size,
        "block1_uncompressed_size": uncompressed_size,
        "file_count": file_count,
    }
    out_meta = pathlib.Path(args.out_meta)
    out_meta.parent.mkdir(parents=True, exist_ok=True)
    out_meta.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(
        f"Built mirror-base Block 1: {file_count} files, "
        f"{uncompressed_size} raw -> {len(block1_bytes)} xz bytes "
        f"(sha256={meta['block1_sha256'][:12]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
