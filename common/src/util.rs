use crate::crypto::{
    verify_cbor_exact, AlgId, ForaSigningKey, SignatureSet, VerifyingKeySet, REQUIRED_DEFAULT,
    SIGNING_DOMAIN_BOARD,
};
use base64::{engine::general_purpose, Engine as _};
use data_encoding::BASE32;
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Serialize a value to canonical CBOR bytes.
pub fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).map_err(|error| error.to_string())?;
    Ok(bytes)
}

/// Deserialize a CBOR byte slice into `T`, rejecting any trailing bytes.
pub fn decode_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    decode_cbor_exact(bytes)
}

/// Deserialize a single canonical CBOR value from `bytes`, rejecting trailing bytes.
pub fn decode_cbor_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let mut cursor = bytes;
    let value = ciborium::de::from_reader(&mut cursor).map_err(|error| error.to_string())?;
    if !cursor.is_empty() {
        return Err(format!(
            "unexpected {} trailing byte(s) after CBOR value",
            cursor.len()
        ));
    }
    Ok(value)
}

/// Sign a CBOR-serializable board payload with `HYBRID_DEFAULT` (`Ed25519 + ML-DSA-65`).
pub fn sign_struct<T: Serialize>(message: T, signing_key: &ForaSigningKey) -> SignatureSet {
    signing_key.sign_cbor(SIGNING_DOMAIN_BOARD, &message)
}

/// Sign a CBOR-serializable payload with an explicit domain and algorithm list.
pub fn sign_struct_with_algs<T: Serialize>(
    domain: &[u8],
    message: T,
    signing_key: &ForaSigningKey,
    algs: &[AlgId],
) -> SignatureSet {
    signing_key.sign_cbor_with_algs(domain, &message, algs)
}

/// Verify a hybrid signature set over a CBOR-serializable board payload with
/// `HYBRID_DEFAULT` (`Ed25519 + ML-DSA-65`) using `verify_exact`.
pub fn verify_struct<T: Serialize>(
    message: &T,
    signature: &SignatureSet,
    verifying_key: &VerifyingKeySet,
) -> Result<(), String> {
    verify_cbor_exact(
        SIGNING_DOMAIN_BOARD,
        message,
        signature,
        verifying_key,
        REQUIRED_DEFAULT,
    )
}

/// Verify a hybrid signature set with an explicit domain and required algorithm list.
pub fn verify_struct_with_algs<T: Serialize>(
    domain: &[u8],
    message: &T,
    signature: &SignatureSet,
    verifying_key: &VerifyingKeySet,
    required: &[AlgId],
) -> Result<(), String> {
    verify_cbor_exact(domain, message, signature, verifying_key, required)
}

pub fn truncated_base64<T: AsRef<[u8]>>(data: T) -> String {
    let encoded = general_purpose::STANDARD_NO_PAD.encode(data);
    encoded.chars().take(10).collect()
}

pub fn truncated_base32(bytes: &[u8]) -> String {
    let encoded = BASE32.encode(bytes);
    encoded.chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_verify_struct() {
        let signing_key = ForaSigningKey::from_bytes(&[11u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let message = "Hello, World!";
        let signature = sign_struct(message, &signing_key);
        assert!(verify_struct(&message, &signature, &verifying_key).is_ok());
    }
}
