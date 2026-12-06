//! Standard BIP-39 24-word (256-bit) mnemonic encoding and decoding.
//!
//! Uses 256 bits of entropy (128-bit post-quantum security margin against Grover)
//! with the standard 8-bit SHA-256 checksum (264 bits total = 24 x 11-bit words).
//!
//! All core encode/decode helpers accept an arbitrary 2048-word slice so future
//! lazy-loaded BIP-39 language wordlists plug in without changing keys or vault state.

use sha2::{Digest, Sha256};
use std::sync::OnceLock;

pub const WORD_COUNT_24: usize = 24;
pub const WORDLIST_LEN: usize = 2048;

const ENGLISH_RAW: &str = include_str!("bip39_english.txt");

static ENGLISH_WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// Canonical 2048-word BIP-39 English wordlist.
pub fn english_wordlist() -> &'static [&'static str] {
    ENGLISH_WORDS
        .get_or_init(|| {
            let words: Vec<&'static str> = ENGLISH_RAW
                .lines()
                .map(str::trim)
                .filter(|w| !w.is_empty())
                .collect();
            debug_assert_eq!(words.len(), WORDLIST_LEN);
            words
        })
        .as_slice()
}

/// Encode a 32-byte (256-bit) seed into 24 BIP-39 words using `wordlist`.
pub fn encode_24_words_with_wordlist(
    entropy: &[u8; 32],
    wordlist: &[&str],
) -> Result<[String; WORD_COUNT_24], String> {
    if wordlist.len() != WORDLIST_LEN {
        return Err(format!(
            "BIP-39 wordlist must contain {WORDLIST_LEN} words, got {}",
            wordlist.len()
        ));
    }
    let checksum = Sha256::digest(entropy)[0];
    let mut bits = crate::ZeroizeArray([0u8; 33]);
    bits.0[..32].copy_from_slice(entropy);
    bits.0[32] = checksum;

    let mut out: [String; WORD_COUNT_24] = std::array::from_fn(|_| String::new());
    for (word_idx, slot) in out.iter_mut().enumerate() {
        let bit_offset = word_idx * 11;
        let mut val: u16 = 0;
        for b in 0..11 {
            let pos = bit_offset + b;
            let byte = bits.0[pos / 8];
            let bit = (byte >> (7 - (pos % 8))) & 1;
            val = (val << 1) | u16::from(bit);
        }
        *slot = wordlist[usize::from(val)].to_string();
    }
    Ok(out)
}

/// Encode a 32-byte seed into 24 space-separated English BIP-39 words.
pub fn encode_24_words(entropy: &[u8; 32]) -> String {
    encode_24_words_with_wordlist(entropy, english_wordlist())
        .expect("built-in English BIP-39 wordlist has 2048 words")
        .join(" ")
}

/// Encode a 32-byte seed into an array of 24 English BIP-39 words.
pub fn encode_24_word_list(entropy: &[u8; 32]) -> [String; WORD_COUNT_24] {
    encode_24_words_with_wordlist(entropy, english_wordlist())
        .expect("built-in English BIP-39 wordlist has 2048 words")
}

/// Parse user-entered mnemonic text into normalized lowercase words, stripping
/// optional numbering prefixes such as `1.` / `1)` / `01:` and arbitrary whitespace.
pub fn normalize_mnemonic_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    for raw_token in input.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }
        // Skip standalone list numbers like "1.", "12)", "24:"
        let trimmed_num = token.trim_end_matches(['.', ')', ':', '-']);
        if !trimmed_num.is_empty() && trimmed_num.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        // Strip inline prefix like "1.abandon", "12)ability", "03:able", or "4-about"
        let cleaned = if let Some(pos) = token.find(['.', ')', ':', '-']) {
            let prefix = &token[..pos];
            if !prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_digit()) {
                &token[pos + 1..]
            } else {
                token
            }
        } else {
            token
        };
        let lower = cleaned.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            words.push(lower);
        }
    }
    words
}

struct ZeroizingWords(Vec<String>);

impl Drop for ZeroizingWords {
    fn drop(&mut self) {
        for word in &mut self.0 {
            // SAFETY: overwriting every byte with 0x00 preserves valid UTF-8.
            crate::wipe_bytes(unsafe { word.as_bytes_mut() });
            word.clear();
        }
    }
}

/// Decode 24 BIP-39 words using `wordlist`, verifying the 8-bit SHA-256 checksum.
pub fn decode_24_words_with_wordlist(
    input: &str,
    wordlist: &[&str],
) -> Result<[u8; 32], String> {
    if wordlist.len() != WORDLIST_LEN {
        return Err(format!(
            "BIP-39 wordlist must contain {WORDLIST_LEN} words, got {}",
            wordlist.len()
        ));
    }
    let words = ZeroizingWords(normalize_mnemonic_words(input));
    if words.0.len() != WORD_COUNT_24 {
        return Err(format!(
            "Expected {WORD_COUNT_24} words, got {}",
            words.0.len()
        ));
    }

    let mut bits = crate::ZeroizeArray([0u8; 33]);
    for (word_idx, word) in words.0.iter().enumerate() {
        let idx = wordlist
            .iter()
            .position(|&candidate| candidate == word.as_str())
            .ok_or_else(|| format!("Unknown BIP-39 word #{} (\"{}\")", word_idx + 1, word))?;
        let val = idx as u16;
        let bit_offset = word_idx * 11;
        for b in 0..11 {
            let bit = ((val >> (10 - b)) & 1) as u8;
            let pos = bit_offset + b;
            if bit != 0 {
                bits.0[pos / 8] |= 1 << (7 - (pos % 8));
            }
        }
    }

    let mut entropy = [0u8; 32];
    entropy.copy_from_slice(&bits.0[..32]);
    let expected_checksum = Sha256::digest(entropy)[0];
    if bits.0[32] != expected_checksum {
        crate::wipe_bytes(&mut entropy);
        return Err(
            "Invalid recovery phrase checksum — check for a typo or swapped words.".to_string(),
        );
    }
    Ok(entropy)
}

/// Decode 24 English BIP-39 words into the exact 32-byte seed.
pub fn decode_24_words(input: &str) -> Result<[u8; 32], String> {
    decode_24_words_with_wordlist(input, english_wordlist())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn official_bip39_256bit_test_vectors() {
        // From https://github.com/trezor/python-mnemonic/blob/master/vectors.json
        let vectors = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            ),
            (
                "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
                "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
            ),
            (
                "8080808080808080808080808080808080808080808080808080808080808080",
                "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless",
            ),
            (
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
            ),
            (
                "68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
                "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
            ),
            (
                "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
                "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
            ),
        ];

        for (hex, expected_phrase) in vectors {
            let entropy = hex_to_32(hex);
            let encoded = encode_24_words(&entropy);
            assert_eq!(encoded, expected_phrase, "encode failed for {hex}");
            let decoded = decode_24_words(&encoded).expect("decode must succeed");
            assert_eq!(decoded, entropy, "decode failed for {hex}");
        }
    }

    #[test]
    fn decode_handles_numbering_newlines_and_case() {
        let entropy = hex_to_32("68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c");
        let words = encode_24_word_list(&entropy);
        let formatted: String = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {}", i + 1, w.to_uppercase()))
            .collect::<Vec<_>>()
            .join("\n");
        let decoded = decode_24_words(&formatted).expect("numbered multiline phrase must decode");
        assert_eq!(decoded, entropy);

        // Inline separators including '-' ("1-hamster", "2:diagram", "3)private", "4.dutch")
        let seps = ['-', ':', ')', '.'];
        let inline: String = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}{}{}", i + 1, seps[i % seps.len()], w))
            .collect::<Vec<_>>()
            .join(" ");
        let decoded_inline =
            decode_24_words(&inline).expect("inline dash/colon/paren/dot prefixes must decode");
        assert_eq!(decoded_inline, entropy);
    }

    #[test]
    fn decode_rejects_bad_checksum_and_unknown_words() {
        // Flip the final checksum word of the all-zero vector ("art" -> "abandon")
        let bad = "abandon ".repeat(24);
        let err = decode_24_words(&bad).unwrap_err();
        assert!(err.contains("checksum"), "unexpected error: {err}");

        let unknown = format!("{} notaword", "abandon ".repeat(23));
        let err = decode_24_words(&unknown).unwrap_err();
        assert!(err.contains("#24"), "unexpected error: {err}");

        let short = "abandon ".repeat(12);
        let err = decode_24_words(&short).unwrap_err();
        assert!(err.contains("Expected 24 words"), "unexpected error: {err}");
    }
}
