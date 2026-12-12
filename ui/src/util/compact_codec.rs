//! Zero-dependency compact binary codec (CBOR + pure-Rust LZ4 block compression)
//! for local delegate-persisted payloads such as Time Machine snapshots, with
//! transparent backward-compatible fallback to legacy JSON payloads on read.
//!
//! Wire format (`FTM1`):
//! - Bytes `0..4`: magic `b"FTM1"`
//! - Byte `4`: codec (`0` = raw CBOR, `1` = LZ4-block compressed CBOR)
//! - Bytes `5..9`: uncompressed CBOR byte length as little-endian `u32`
//! - Bytes `9..`: payload bytes

use freenet_stdlib::prelude::serde_json;
use serde::de::DeserializeOwned;
use serde::Serialize;

const MAGIC: &[u8; 4] = b"FTM1";
const CODEC_RAW_CBOR: u8 = 0;
const CODEC_LZ4_CBOR: u8 = 1;
const HEADER_LEN: usize = 9;

/// Hard upper bound on decompressed payload size (16 MiB) to guard against
/// corrupted headers or decompression bombs.
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MF_LIMIT: usize = 12;
const HASH_BITS: usize = 12;
const HASH_TABLE_SIZE: usize = 1 << HASH_BITS;
const MAX_DISTANCE: usize = 65_535;

#[inline]
fn hash4(src: &[u8], pos: usize) -> usize {
    let v = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
    ((v.wrapping_mul(2_654_435_761)) >> (32 - HASH_BITS)) as usize
}

/// Compress `src` using the standard LZ4 raw block format.
pub fn lz4_compress_block(src: &[u8]) -> Vec<u8> {
    let len = src.len();
    if len == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(len.min(64 * 1024));
    if len < MF_LIMIT {
        emit_literals(&mut out, src);
        return out;
    }

    let mut table = [0u32; HASH_TABLE_SIZE];
    let mut anchor: usize = 0;
    let mut pos: usize = 1;
    let mflimit = len - MF_LIMIT;
    let match_limit = len - LAST_LITERALS;

    table[hash4(src, 0)] = 0;

    while pos <= mflimit {
        let h = hash4(src, pos);
        let candidate = table[h] as usize;
        table[h] = pos as u32;

        let dist = pos.saturating_sub(candidate);
        if dist > 0
            && dist <= MAX_DISTANCE
            && src[candidate..candidate + MIN_MATCH] == src[pos..pos + MIN_MATCH]
        {
            // Extend match forward up to `match_limit`.
            let mut match_len = MIN_MATCH;
            while pos + match_len < match_limit
                && src[candidate + match_len] == src[pos + match_len]
            {
                match_len += 1;
            }

            let lit_len = pos - anchor;
            let token_lit = lit_len.min(15) as u8;
            let token_match = (match_len - MIN_MATCH).min(15) as u8;
            out.push((token_lit << 4) | token_match);

            if lit_len >= 15 {
                write_ext_len(&mut out, lit_len - 15);
            }
            out.extend_from_slice(&src[anchor..pos]);

            out.extend_from_slice(&(dist as u16).to_le_bytes());

            if match_len - MIN_MATCH >= 15 {
                write_ext_len(&mut out, match_len - MIN_MATCH - 15);
            }

            pos += match_len;
            anchor = pos;

            // Populate hash table near the end of the match for better ratio.
            if pos >= 2 && pos <= mflimit {
                table[hash4(src, pos - 2)] = (pos - 2) as u32;
            }
        } else {
            pos += 1;
        }
    }

    // Emit remaining trailing literals (always at least `LAST_LITERALS` bytes).
    emit_literals(&mut out, &src[anchor..]);
    out
}

#[inline]
fn write_ext_len(out: &mut Vec<u8>, mut rem: usize) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

fn emit_literals(out: &mut Vec<u8>, lits: &[u8]) {
    let lit_len = lits.len();
    let token_lit = lit_len.min(15) as u8;
    out.push(token_lit << 4);
    if lit_len >= 15 {
        write_ext_len(out, lit_len - 15);
    }
    out.extend_from_slice(lits);
}

/// Decompress a standard LZ4 raw block into a `Vec<u8>` of exact `expected_len`.
pub fn lz4_decompress_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    if expected_len > MAX_DECOMPRESSED_BYTES {
        return Err("Decompressed payload exceeds safety limit".to_string());
    }
    if expected_len == 0 {
        if src.is_empty() {
            return Ok(Vec::new());
        }
        return Err("Unexpected data for zero-length block".to_string());
    }

    let mut out = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut ip: usize = 0;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let extra = *src.get(ip).ok_or("Truncated LZ4 literal length")? as usize;
                ip += 1;
                lit_len = lit_len
                    .checked_add(extra)
                    .ok_or("LZ4 literal length overflow")?;
                if lit_len > expected_len {
                    return Err("LZ4 literal length exceeds expected output".to_string());
                }
                if extra != 255 {
                    break;
                }
            }
        }

        if ip.checked_add(lit_len).is_none_or(|end| end > src.len()) {
            return Err("Truncated LZ4 literals".to_string());
        }
        if out.len().saturating_add(lit_len) > expected_len {
            return Err("LZ4 literals overflow expected output".to_string());
        }
        out.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;

        // End of block: trailing literals have no following offset/match.
        if ip >= src.len() {
            break;
        }

        if ip + 2 > src.len() {
            return Err("Truncated LZ4 match offset".to_string());
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err("Invalid LZ4 match offset".to_string());
        }

        let mut match_len = ((token & 0x0F) as usize) + MIN_MATCH;
        if (token & 0x0F) == 15 {
            loop {
                let extra = *src.get(ip).ok_or("Truncated LZ4 match length")? as usize;
                ip += 1;
                match_len = match_len
                    .checked_add(extra)
                    .ok_or("LZ4 match length overflow")?;
                if match_len > expected_len {
                    return Err("LZ4 match length exceeds expected output".to_string());
                }
                if extra != 255 {
                    break;
                }
            }
        }

        if out.len().saturating_add(match_len) > expected_len {
            return Err("LZ4 match overflows expected output".to_string());
        }

        let match_start = out.len() - offset;
        if offset >= match_len {
            out.extend_from_within(match_start..match_start + match_len);
        } else {
            // Overlapping RLE-style copy (e.g. offset == 1 repeating a single byte).
            for i in 0..match_len {
                let b = out[match_start + i];
                out.push(b);
            }
        }
    }

    if out.len() != expected_len {
        return Err(format!(
            "LZ4 output length mismatch: got {}, expected {expected_len}",
            out.len()
        ));
    }
    Ok(out)
}

/// Encode a serializable value as compact CBOR (+ LZ4 block compression when smaller).
pub fn encode_compact<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut cbor = Vec::new();
    ciborium::into_writer(value, &mut cbor).map_err(|e| format!("CBOR encode error: {e}"))?;
    let uncompressed_len = u32::try_from(cbor.len())
        .map_err(|_| "Payload exceeds 4 GiB compact header limit".to_string())?;
    let compressed = lz4_compress_block(&cbor);
    let (codec, body) = if compressed.len() < cbor.len() {
        (CODEC_LZ4_CBOR, compressed)
    } else {
        (CODEC_RAW_CBOR, cbor)
    };
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(MAGIC);
    out.push(codec);
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decode a compact `FTM1` CBOR(+LZ4) blob, transparently falling back to legacy JSON
/// when the `FTM1` magic header is absent.
pub fn decode_compact_or_json<T: DeserializeOwned>(raw: &[u8]) -> Result<T, String> {
    if raw.len() >= HEADER_LEN && &raw[..4] == MAGIC {
        let codec = raw[4];
        let expected_len = u32::from_le_bytes([raw[5], raw[6], raw[7], raw[8]]) as usize;
        if expected_len > MAX_DECOMPRESSED_BYTES {
            return Err("Compact payload exceeds maximum allowed size".to_string());
        }
        let body = &raw[HEADER_LEN..];
        let cbor_bytes: std::borrow::Cow<'_, [u8]> = match codec {
            CODEC_RAW_CBOR => {
                if body.len() != expected_len {
                    return Err("Raw CBOR payload length mismatch".to_string());
                }
                std::borrow::Cow::Borrowed(body)
            }
            CODEC_LZ4_CBOR => std::borrow::Cow::Owned(lz4_decompress_block(body, expected_len)?),
            other => return Err(format!("Unsupported compact codec id: {other}")),
        };
        ciborium::from_reader(cbor_bytes.as_ref()).map_err(|e| format!("CBOR decode error: {e}"))
    } else {
        serde_json::from_slice(raw).map_err(|e| format!("Legacy JSON decode error: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        id: [u8; 32],
        name: String,
        items: Vec<String>,
    }

    #[test]
    fn lz4_block_roundtrip_edge_cases() {
        // Empty
        let empty = lz4_compress_block(b"");
        assert_eq!(lz4_decompress_block(&empty, 0).unwrap(), b"");

        // Short (< MF_LIMIT)
        let short = b"hello";
        let c = lz4_compress_block(short);
        assert_eq!(lz4_decompress_block(&c, short.len()).unwrap(), short);

        // Highly repetitive RLE overlapping match (offset = 1)
        let repeated = vec![b'A'; 4096];
        let c_rep = lz4_compress_block(&repeated);
        assert!(
            c_rep.len() < 100,
            "expected strong RLE compression, got {} bytes",
            c_rep.len()
        );
        assert_eq!(lz4_decompress_block(&c_rep, repeated.len()).unwrap(), repeated);

        // Repeating multi-byte pattern (offset = 5, overlapping)
        let mut pat = Vec::new();
        for _ in 0..500 {
            pat.extend_from_slice(b"Fora!");
        }
        let c_pat = lz4_compress_block(&pat);
        assert!(c_pat.len() < 64);
        assert_eq!(lz4_decompress_block(&c_pat, pat.len()).unwrap(), pat);

        // Pseudo-random incompressible bytes
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let pseudo: Vec<u8> = (0..2048)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 56) as u8
            })
            .collect();
        let c_rnd = lz4_compress_block(&pseudo);
        assert_eq!(lz4_decompress_block(&c_rnd, pseudo.len()).unwrap(), pseudo);
    }

    #[test]
    fn compact_codec_shrinks_payload_and_reads_legacy_json() {
        let payload = SamplePayload {
            id: [0xAB; 32],
            name: "Community Forum".to_string(),
            items: (0..120)
                .map(|i| format!("Topic #{i}: decentralized discussion on Freenet Time Machine"))
                .collect(),
        };
        let legacy_json = serde_json::to_vec(&payload).unwrap();
        let compact = encode_compact(&payload).unwrap();
        assert!(
            compact.starts_with(MAGIC),
            "compact payload must start with FTM1 magic"
        );
        assert!(
            compact.len() * 3 < legacy_json.len(),
            "expected >3x shrinkage: compact={} vs json={}",
            compact.len(),
            legacy_json.len()
        );

        let from_compact: SamplePayload = decode_compact_or_json(&compact).unwrap();
        assert_eq!(from_compact, payload);

        let from_legacy: SamplePayload = decode_compact_or_json(&legacy_json).unwrap();
        assert_eq!(from_legacy, payload);
    }

    #[test]
    fn bomb_and_corruption_guards_fail_closed() {
        // Huge declared uncompressed length (> MAX_DECOMPRESSED_BYTES)
        let mut bomb = Vec::new();
        bomb.extend_from_slice(MAGIC);
        bomb.push(CODEC_LZ4_CBOR);
        bomb.extend_from_slice(&((MAX_DECOMPRESSED_BYTES as u32) + 1).to_le_bytes());
        bomb.extend_from_slice(&[0x10, 0x41]);
        assert!(decode_compact_or_json::<SamplePayload>(&bomb).is_err());

        // Zero match offset
        let bad_offset = [0x10u8, b'a', 0x00, 0x00];
        assert!(lz4_decompress_block(&bad_offset, 10).is_err());

        // Truncated literals
        let trunc = [0x50u8, b'a', b'b'];
        assert!(lz4_decompress_block(&trunc, 5).is_err());
    }
}
