//! Deterministic BLAKE3-KDF key derivation from a 32-byte HD Master Seed and
//! fixed-block padding for encrypted Personal Vault payloads.

/// Fixed padding block size for encrypted Personal Vault payloads (4 KiB).
/// Hides exact item counts (number of forums, identities, DMs) on the Freenet network.
pub const VAULT_PAD_BLOCK_BYTES: usize = 4096;

const CTX_PROFILE_SEED: &str = "fora-hd-v1/profile-seed";
const CTX_BOARD_OWNER_SEED: &str = "fora-hd-v1/board-owner-seed";
const CTX_VAULT_SIGN_SEED: &str = "fora-hd-v1/vault-sign-seed-v1";
const CTX_VAULT_ENC_KEY: &str = "fora-hd-v1/vault-enc-key-v1";

fn derive_indexed(context: &str, master_seed: &[u8; 32], index: u32) -> [u8; 32] {
    let mut input = crate::ZeroizeArray([0u8; 36]);
    input.0[..32].copy_from_slice(master_seed);
    input.0[32..].copy_from_slice(&index.to_le_bytes());
    blake3::derive_key(context, &input.0)
}

/// Derive the 32-byte `ForaSigningKey` seed for HD identity profile `#index`.
pub fn derive_profile_seed(master_seed: &[u8; 32], index: u32) -> [u8; 32] {
    derive_indexed(CTX_PROFILE_SEED, master_seed, index)
}

/// Derive the 32-byte `ForaSigningKey` seed for HD owned board `#index`.
pub fn derive_board_owner_seed(master_seed: &[u8; 32], index: u32) -> [u8; 32] {
    derive_indexed(CTX_BOARD_OWNER_SEED, master_seed, index)
}

/// Derive the 32-byte seed for the Personal Vault's PQ signing key set
/// (`HYBRID_DEFAULT`: Ed25519 + ML-DSA-65).
pub fn derive_vault_sign_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(CTX_VAULT_SIGN_SEED, master_seed)
}

/// Derive the 32-byte ChaCha20-Poly1305 encryption key for the Personal Vault.
pub fn derive_vault_enc_key(master_seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(CTX_VAULT_ENC_KEY, master_seed)
}

/// Pad `plaintext` with a 4-byte little-endian length prefix and trailing zero
/// bytes up to the next multiple of `VAULT_PAD_BLOCK_BYTES` (at least 1 block,
/// capped at `MAX_VAULT_PADDED_PLAINTEXT_BYTES`).
pub fn pad_vault_plaintext(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let len_u32 = u32::try_from(plaintext.len())
        .map_err(|_| "vault plaintext exceeds u32 length".to_string())?;
    let total_needed = 4usize
        .checked_add(plaintext.len())
        .ok_or_else(|| "vault plaintext length overflow".to_string())?;
    let blocks = total_needed.div_ceil(VAULT_PAD_BLOCK_BYTES).max(1);
    let padded_len = blocks
        .checked_mul(VAULT_PAD_BLOCK_BYTES)
        .ok_or_else(|| "vault padded length overflow".to_string())?;
    if padded_len > crate::MAX_VAULT_PADDED_PLAINTEXT_BYTES {
        return Err(format!(
            "padded vault plaintext ({padded_len} bytes) exceeds {} bytes limit",
            crate::MAX_VAULT_PADDED_PLAINTEXT_BYTES
        ));
    }
    let mut out = vec![0u8; padded_len];
    out[..4].copy_from_slice(&len_u32.to_le_bytes());
    out[4..total_needed].copy_from_slice(plaintext);
    Ok(out)
}

/// Remove length-prefixed block padding produced by [`pad_vault_plaintext`].
pub fn unpad_vault_plaintext(padded: &[u8]) -> Result<Vec<u8>, String> {
    if padded.len() < 4 {
        return Err("padded vault plaintext is too short".to_string());
    }
    let len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = 4usize
        .checked_add(len)
        .ok_or_else(|| "padded vault plaintext length overflow".to_string())?;
    if end > padded.len() {
        return Err("padded vault plaintext has invalid length prefix".to_string());
    }
    Ok(padded[4..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hd_derivations_are_domain_separated_and_deterministic() {
        let master = [0x42u8; 32];
        let p0 = derive_profile_seed(&master, 0);
        let p1 = derive_profile_seed(&master, 1);
        let b0 = derive_board_owner_seed(&master, 0);
        let vs = derive_vault_sign_seed(&master);
        let ve = derive_vault_enc_key(&master);

        assert_eq!(p0, derive_profile_seed(&master, 0));
        assert_ne!(p0, p1);
        assert_ne!(p0, b0);
        assert_ne!(p0, vs);
        assert_ne!(p0, ve);
        assert_ne!(b0, vs);
        assert_ne!(vs, ve);
    }

    #[test]
    fn padding_roundtrips_and_aligns_to_4kib() {
        for &size in &[
            0usize,
            1,
            17,
            4092,
            4093,
            4096,
            9000,
            crate::MAX_VAULT_PADDED_PLAINTEXT_BYTES - 4,
        ] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let padded = pad_vault_plaintext(&data).unwrap();
            assert_eq!(padded.len() % VAULT_PAD_BLOCK_BYTES, 0);
            assert!(padded.len() >= VAULT_PAD_BLOCK_BYTES);
            assert!(padded.len() <= crate::MAX_VAULT_PADDED_PLAINTEXT_BYTES);
            assert!(
                padded.len() + crate::VAULT_AEAD_TAG_BYTES <= crate::MAX_VAULT_CIPHERTEXT_BYTES
            );
            let unpadded = unpad_vault_plaintext(&padded).unwrap();
            assert_eq!(unpadded, data);
        }
        // Exceeding 64 padded blocks fails cleanly before allocating.
        let too_big = vec![0u8; crate::MAX_VAULT_PADDED_PLAINTEXT_BYTES - 3];
        assert!(pad_vault_plaintext(&too_big).is_err());
    }

    #[test]
    fn unpad_rejects_u32_max_length_prefix_without_overflow() {
        let mut max_len = vec![0u8; 16];
        max_len[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(unpad_vault_plaintext(&max_len).is_err());

        let mut near_max = vec![0u8; 16];
        near_max[..4].copy_from_slice(&(u32::MAX - 3).to_le_bytes());
        assert!(unpad_vault_plaintext(&near_max).is_err());
    }
}
