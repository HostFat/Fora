use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use curve25519_dalek::edwards::CompressedEdwardsY;
use fora_core::board_state::privacy::SealedBytes;
use fora_core::crypto::{AlgId, ForaSigningKey, VerifyingKeySet};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519EphemeralSecret};
use zeroize::Zeroize;

/// Domain separation plus the recipient/key identity and secret version.
/// Ciphertexts are bound to the key that produced them, so a blob cannot be
/// moved to another board, category, member or version.
const ECIES_DOMAIN: &[u8] = b"fora-ecies-v3";
const SYMMETRIC_DOMAIN: &[u8] = b"fora-symmetric-v3";
/// Matches `freenet-crypto 0.1.1` `SigningKeySet::from_seed` Ed25519 derivation.
const FREENET_CRYPTO_SIGNING_SEED_CONTEXT: &str = "freenet-crypto v1 2026-12 signing-key seed";

fn symmetric_aad(key: &[u8; 32], version: u32) -> Vec<u8> {
    let mut aad = SYMMETRIC_DOMAIN.to_vec();
    aad.extend_from_slice(blake3::hash(key).as_bytes());
    aad.extend_from_slice(&version.to_le_bytes());
    aad
}

fn ecies_aad(recipient_ed25519: &ed25519_dalek::VerifyingKey) -> Vec<u8> {
    let mut aad = ECIES_DOMAIN.to_vec();
    aad.extend_from_slice(blake3::hash(recipient_ed25519.as_bytes()).as_bytes());
    aad
}

/// Extract the raw 32-byte Ed25519 verifying key from a hybrid [`VerifyingKeySet`].
/// `TaggedVerifyingKey::to_bytes()` has a 6-byte header (`[alg_be: u16, len_be: u32]`).
pub(crate) fn ed25519_verifying_key_from_set(
    vks: &VerifyingKeySet,
) -> Result<ed25519_dalek::VerifyingKey, String> {
    let tagged = vks
        .get(AlgId::ED25519)
        .ok_or_else(|| "VerifyingKeySet is missing Ed25519 key".to_string())?;
    let raw = tagged.to_bytes();
    let body = raw
        .get(6..)
        .ok_or_else(|| "Invalid tagged Ed25519 verifying key header".to_string())?;
    let arr: [u8; 32] = body
        .try_into()
        .map_err(|_| "Invalid Ed25519 verifying key length".to_string())?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr)
        .map_err(|e| format!("Invalid Ed25519 verifying key: {e}"))
}

/// Derive the Ed25519 signing key corresponding to `ForaSigningKey`'s `AlgId::ED25519`
/// entry in `VerifyingKeySet` (matching `freenet-crypto::SigningKeySet::from_seed`).
pub(crate) fn ed25519_signing_key_from_fora(sk: &ForaSigningKey) -> ed25519_dalek::SigningKey {
    let mut h = blake3::Hasher::new_derive_key(FREENET_CRYPTO_SIGNING_SEED_CONTEXT);
    h.update(&AlgId::ED25519.0.to_be_bytes());
    h.update(sk.as_bytes());
    let mut ed_seed = [0u8; 32];
    h.finalize_xof().fill(&mut ed_seed);
    let key = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    ed_seed.zeroize();
    key
}

/// Encrypts a plaintext message using ECIES against the Ed25519 component of a
/// [`VerifyingKeySet`], rejecting invalid or low-order public keys that would
/// yield a non-contributory shared secret.
pub fn try_encrypt(
    recipient_public_key: &VerifyingKeySet,
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 12], X25519PublicKey), String> {
    let ed_vk = ed25519_verifying_key_from_set(recipient_public_key)?;
    try_encrypt_ed25519(&ed_vk, plaintext)
}

fn try_encrypt_ed25519(
    recipient_ed25519_vk: &ed25519_dalek::VerifyingKey,
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 12], X25519PublicKey), String> {
    // Generate an ephemeral keypair
    let sender_private_key = X25519EphemeralSecret::random_from_rng(OsRng);
    let sender_public_key = X25519PublicKey::from(&sender_private_key);

    // Convert Ed25519 verifying key to X25519 public key
    let recipient_x25519_public_key = try_ed25519_to_x25519_public_key(recipient_ed25519_vk)?;

    // Derive shared secret using sender's private key and recipient's public key
    let shared_secret = sender_private_key.diffie_hellman(&recipient_x25519_public_key);
    if !shared_secret.was_contributory() {
        return Err("Non-contributory X25519 shared secret".to_string());
    }

    // Use the shared secret to derive a symmetric key
    let mut symmetric_key = Sha256::digest(shared_secret.as_bytes());

    // Generate a random nonce
    let nonce = rand::random::<[u8; 12]>();

    // Encrypt the plaintext using AES-GCM
    let cipher = Aes256Gcm::new_from_slice(&symmetric_key)
        .map_err(|_| "Failed to create cipher".to_string());
    symmetric_key.as_mut_slice().zeroize();
    let cipher = cipher?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &ecies_aad(recipient_ed25519_vk),
            },
        )
        .map_err(|_| "encryption failure!".to_string())?;

    Ok((ciphertext, nonce, sender_public_key))
}

/// Encrypts a plaintext message using ECIES.
#[allow(dead_code)]
pub fn encrypt(
    recipient_public_key: &VerifyingKeySet,
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 12], X25519PublicKey) {
    try_encrypt(recipient_public_key, plaintext).expect("ECIES encryption failure")
}

pub(crate) fn try_ed25519_to_x25519_public_key(
    ed25519_pk: &ed25519_dalek::VerifyingKey,
) -> Result<X25519PublicKey, String> {
    let ed_y = CompressedEdwardsY(ed25519_pk.to_bytes())
        .decompress()
        .ok_or_else(|| "Invalid Edwards point in recipient public key".to_string())?;
    if ed_y.is_small_order() {
        return Err("Small-order Edwards point in recipient public key".to_string());
    }
    let mont_u = ed_y.to_montgomery().to_bytes();
    Ok(X25519PublicKey::from(mont_u))
}

#[allow(dead_code)]
pub(crate) fn ed25519_to_x25519_public_key(
    ed25519_pk: &ed25519_dalek::VerifyingKey,
) -> X25519PublicKey {
    try_ed25519_to_x25519_public_key(ed25519_pk).expect("Invalid Edwards point")
}

/// Decrypts a ciphertext message using ECIES for a [`ForaSigningKey`].
#[allow(dead_code)]
pub fn decrypt(
    recipient_private_key: &ForaSigningKey,
    sender_public_key: &X25519PublicKey,
    ciphertext: &[u8],
    nonce: &[u8; 12],
) -> Result<Vec<u8>, String> {
    let ed_sk = ed25519_signing_key_from_fora(recipient_private_key);
    let recipient_x25519_private_key = ed25519_to_x25519_private_key(&ed_sk);

    // Derive shared secret using recipient's private key and sender's public key
    let shared_secret = recipient_x25519_private_key.diffie_hellman(sender_public_key);
    if !shared_secret.was_contributory() {
        return Err("Non-contributory X25519 shared secret".to_string());
    }

    // Use the shared secret to derive the symmetric key
    let mut symmetric_key = Sha256::digest(shared_secret.as_bytes());

    // Decrypt the ciphertext using AES-GCM
    let cipher = Aes256Gcm::new_from_slice(&symmetric_key)
        .map_err(|_| "Failed to create cipher".to_string());
    symmetric_key.as_mut_slice().zeroize();
    let cipher = cipher?;
    cipher
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad: &ecies_aad(&ed_sk.verifying_key()),
            },
        )
        .map_err(|_| "decryption failure".to_string())
}

#[allow(dead_code)]
pub(crate) fn ed25519_to_x25519_private_key(
    ed25519_sk: &ed25519_dalek::SigningKey,
) -> X25519EphemeralSecret {
    let mut h = Sha512::digest(ed25519_sk.to_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(&h[..32]);
    h.as_mut_slice().zeroize();
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    let secret = X25519EphemeralSecret::from(key);
    key.zeroize();
    secret
}

// ============================================================================
// Symmetric encryption utilities for board secrets
// ============================================================================

/// Encrypts data using a symmetric key (for board secrets).
#[allow(dead_code)]
pub fn encrypt_with_symmetric_key(
    key: &[u8; 32],
    plaintext: &[u8],
    version: u32,
) -> (Vec<u8>, [u8; 12]) {
    encrypt_with_aad(key, plaintext, &symmetric_aad(key, version))
}

fn encrypt_with_aad(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> (Vec<u8>, [u8; 12]) {
    let cipher = Aes256Gcm::new_from_slice(key).expect("Failed to create cipher");
    let nonce_bytes = rand::random::<[u8; 12]>();
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("Symmetric encryption failure");

    (ciphertext, nonce_bytes)
}

/// Decrypts data using a symmetric key.
#[allow(dead_code)]
pub fn decrypt_with_symmetric_key(
    key: &[u8; 32],
    ciphertext: &[u8],
    nonce: &[u8; 12],
    version: u32,
) -> Result<Vec<u8>, String> {
    decrypt_with_aad(key, ciphertext, nonce, &symmetric_aad(key, version))
}

fn decrypt_with_aad(
    key: &[u8; 32],
    ciphertext: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| format!("Failed to create cipher: {}", e))?;
    let nonce_obj = Nonce::from(*nonce);

    cipher
        .decrypt(
            &nonce_obj,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| format!("Decryption failed: {}", e))
}

/// Generates a new random 32-byte board secret.
#[allow(dead_code)]
pub fn generate_board_secret() -> [u8; 32] {
    rand::random::<[u8; 32]>()
}

/// Encrypts a board secret for a specific member using ECIES, returning an
/// error if the recipient public key is invalid or low-order.
pub fn try_encrypt_secret_for_member(
    secret: &[u8; 32],
    member_public_key: &VerifyingKeySet,
) -> Result<(Vec<u8>, [u8; 12], X25519PublicKey), String> {
    try_encrypt(member_public_key, secret)
}

#[allow(dead_code)]
pub fn encrypt_secret_for_member(
    secret: &[u8; 32],
    member_public_key: &VerifyingKeySet,
) -> (Vec<u8>, [u8; 12], X25519PublicKey) {
    encrypt(member_public_key, secret)
}

/// Decrypts a board secret from an EncryptedSecretForMember blob.
#[allow(dead_code)]
pub fn decrypt_secret_from_member_blob(
    ciphertext: &[u8],
    nonce: &[u8; 12],
    ephemeral_sender_key: &X25519PublicKey,
    member_private_key: &ForaSigningKey,
) -> Result<[u8; 32], String> {
    let mut decrypted = decrypt(member_private_key, ephemeral_sender_key, ciphertext, nonce)?;

    if decrypted.len() != 32 {
        let len = decrypted.len();
        decrypted.as_mut_slice().zeroize();
        return Err(format!(
            "Decrypted secret has invalid length: {} (expected 32)",
            len
        ));
    }

    let mut secret = [0u8; 32];
    secret.copy_from_slice(&decrypted);
    decrypted.as_mut_slice().zeroize();
    Ok(secret)
}

// ============================================================================
// SealedBytes helpers
// ============================================================================

/// Creates a SealedBytes::Private variant by encrypting plaintext with a board secret.
#[allow(dead_code)]
pub fn seal_bytes(plaintext: &[u8], secret_key: &[u8; 32], secret_version: u32) -> SealedBytes {
    let (ciphertext, nonce) = encrypt_with_symmetric_key(secret_key, plaintext, secret_version);
    let declared_len_bytes = plaintext.len() as u32;

    SealedBytes::Private {
        ciphertext,
        nonce,
        secret_version,
        declared_len_bytes,
    }
}

/// Unseals a SealedBytes value, returning the plaintext.
#[allow(dead_code)]
pub fn unseal_bytes(
    sealed: &SealedBytes,
    secret_key: Option<&[u8; 32]>,
) -> Result<Vec<u8>, String> {
    match sealed {
        SealedBytes::Public { value } => Ok(value.clone()),
        SealedBytes::Private {
            ciphertext,
            nonce,
            secret_version,
            ..
        } => {
            let key = secret_key.ok_or("Secret key required to unseal private data")?;
            decrypt_with_symmetric_key(key, ciphertext, nonce, *secret_version)
        }
    }
}

/// Unseal private data using a map of secrets by version.
pub fn unseal_bytes_with_secrets(
    sealed: &SealedBytes,
    secrets: &std::collections::HashMap<u32, [u8; 32]>,
) -> Result<Vec<u8>, String> {
    match sealed {
        SealedBytes::Public { value } => Ok(value.clone()),
        SealedBytes::Private {
            ciphertext,
            nonce,
            secret_version,
            ..
        } => {
            let key = secrets.get(secret_version).ok_or_else(|| {
                format!(
                    "Secret version {} not available (have versions: {:?})",
                    secret_version,
                    secrets.keys().collect::<Vec<_>>()
                )
            })?;
            decrypt_with_symmetric_key(key, ciphertext, nonce, *secret_version)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::crypto::TaggedVerifyingKey;
    use rand::RngCore;

    fn random_fora_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    #[test]
    fn test_ecies_encryption_decryption() {
        let recipient_private_key = random_fora_sk();
        let recipient_public_key = recipient_private_key.verifying_key();

        let plaintext = b"Secret message";
        let (ciphertext, nonce, sender_public_key) = encrypt(&recipient_public_key, plaintext);

        let decrypted_message = decrypt(
            &recipient_private_key,
            &sender_public_key,
            &ciphertext,
            &nonce,
        )
        .expect("decrypt");

        assert_eq!(decrypted_message, plaintext);
    }

    #[test]
    fn test_symmetric_encryption_decryption() {
        let key = generate_board_secret();
        let plaintext = b"Board secret message";

        let (ciphertext, nonce) = encrypt_with_symmetric_key(&key, plaintext, 0);
        let decrypted = decrypt_with_symmetric_key(&key, &ciphertext, &nonce, 0)
            .expect("Decryption should succeed");

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_symmetric_decryption_wrong_key() {
        let key1 = generate_board_secret();
        let key2 = generate_board_secret();
        let plaintext = b"Board secret message";

        let (ciphertext, nonce) = encrypt_with_symmetric_key(&key1, plaintext, 0);
        let result = decrypt_with_symmetric_key(&key2, &ciphertext, &nonce, 0);

        assert!(result.is_err());
    }

    #[test]
    fn test_encrypt_decrypt_secret_for_member() {
        let member_private_key = random_fora_sk();
        let member_public_key = member_private_key.verifying_key();

        let original_secret = generate_board_secret();

        let (ciphertext, nonce, ephemeral_key) =
            encrypt_secret_for_member(&original_secret, &member_public_key);

        let decrypted_secret = decrypt_secret_from_member_blob(
            &ciphertext,
            &nonce,
            &ephemeral_key,
            &member_private_key,
        )
        .expect("Decryption should succeed");

        assert_eq!(decrypted_secret, original_secret);
    }

    #[test]
    fn test_seal_unseal_bytes_private() {
        let secret_key = generate_board_secret();
        let plaintext = b"Private nickname";
        let secret_version = 5;

        let sealed = seal_bytes(plaintext, &secret_key, secret_version);

        match &sealed {
            SealedBytes::Private {
                secret_version: v,
                declared_len_bytes,
                ..
            } => {
                assert_eq!(*v, secret_version);
                assert_eq!(*declared_len_bytes, plaintext.len() as u32);
            }
            _ => panic!("Expected Private variant"),
        }

        let unsealed = unseal_bytes(&sealed, Some(&secret_key)).expect("Unseal should succeed");
        assert_eq!(unsealed, plaintext);
    }

    #[test]
    fn test_unseal_bytes_public() {
        let plaintext = b"Public nickname";
        let sealed = SealedBytes::Public {
            value: plaintext.to_vec(),
        };

        let unsealed = unseal_bytes(&sealed, None).expect("Unseal should succeed");
        assert_eq!(unsealed, plaintext);
    }

    #[test]
    fn test_unseal_private_without_key() {
        let secret_key = generate_board_secret();
        let plaintext = b"Private nickname";
        let sealed = seal_bytes(plaintext, &secret_key, 1);

        let result = unseal_bytes(&sealed, None);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("Secret key required to unseal private data"));
    }

    #[test]
    fn test_unseal_private_with_wrong_key() {
        let key1 = generate_board_secret();
        let key2 = generate_board_secret();
        let plaintext = b"Private nickname";
        let sealed = seal_bytes(plaintext, &key1, 1);

        let result = unseal_bytes(&sealed, Some(&key2));
        assert!(result.is_err());
    }

    #[test]
    fn test_ecies_rejects_low_order_keys() {
        let recipient_sk = random_fora_sk();
        let low_order_ephemeral = X25519PublicKey::from([0u8; 32]);
        let err = decrypt(&recipient_sk, &low_order_ephemeral, &[0u8; 16], &[0u8; 12])
            .expect_err("zero X25519 ephemeral key must fail");
        assert!(err.contains("Non-contributory"));

        // The Ed25519 identity point (y = 1) has small order 1.
        let mut identity_bytes = [0u8; 32];
        identity_bytes[0] = 1;
        let tagged = TaggedVerifyingKey::new(AlgId::ED25519, identity_bytes.to_vec())
            .expect("canonical identity point");
        let identity_vks = VerifyingKeySet::new(vec![tagged]).expect("key set");
        let err = try_encrypt(&identity_vks, b"secret")
            .expect_err("small-order Ed25519 recipient key must fail");
        assert!(err.contains("Small-order"));
    }
}
