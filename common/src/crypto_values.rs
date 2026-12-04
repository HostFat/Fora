use crate::crypto::{ForaSigningKey, KeySetId, SignatureSet, VerifyingKeySet};
use bs58;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoValue {
    KeySetId(KeySetId),
    VerifyingKey(VerifyingKeySet),
    SigningKey(ForaSigningKey),
    Signature(SignatureSet),
}

impl CryptoValue {
    const VERSION_PREFIX: &'static str = "fora:v2";
    const LEGACY_PREFIX: &'static str = "river:v1";

    pub fn to_encoded_string(&self) -> String {
        let (type_str, key_bytes) = match self {
            CryptoValue::KeySetId(id) => ("id", id.to_bytes().to_vec()),
            CryptoValue::VerifyingKey(vk) => ("vk", vk.to_bytes()),
            CryptoValue::SigningKey(sk) => ("sk", sk.to_bytes().to_vec()),
            CryptoValue::Signature(sig) => ("sig", sig.to_bytes()),
        };

        format!(
            "{}:{}:{}",
            Self::VERSION_PREFIX,
            type_str,
            bs58::encode(key_bytes).into_string()
        )
    }

    pub fn from_encoded_string(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 4 {
            return Err("Invalid format".to_string());
        }
        let prefix = format!("{}:{}", parts[0], parts[1]);
        if prefix != Self::VERSION_PREFIX && prefix != Self::LEGACY_PREFIX {
            return Err("Invalid format".to_string());
        }

        let decoded = bs58::decode(parts[3])
            .into_vec()
            .map_err(|e| format!("Base58 decode error: {}", e))?;

        match parts[2] {
            "id" => {
                let bytes: [u8; 32] = decoded
                    .try_into()
                    .map_err(|_| "Invalid key set id length".to_string())?;
                Ok(CryptoValue::KeySetId(KeySetId::from_bytes(bytes)))
            }
            "vk" => VerifyingKeySet::from_bytes(&decoded)
                .map(CryptoValue::VerifyingKey)
                .map_err(|e| format!("Invalid verifying key set: {}", e)),
            "sk" => {
                let bytes: [u8; 32] = decoded
                    .try_into()
                    .map_err(|_| "Invalid signing key length".to_string())?;
                Ok(CryptoValue::SigningKey(ForaSigningKey::from_bytes(&bytes)))
            }
            "sig" => SignatureSet::from_bytes(&decoded)
                .map(CryptoValue::Signature)
                .map_err(|e| format!("Invalid signature set: {}", e)),
            _ => Err("Unknown key type".to_string()),
        }
    }
}

impl FromStr for CryptoValue {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.starts_with(Self::VERSION_PREFIX) || s.starts_with(Self::LEGACY_PREFIX) {
            Self::from_encoded_string(s)
        } else {
            // Treat raw 32-byte base58 data as a signing key seed
            let decoded = bs58::decode(s)
                .into_vec()
                .map_err(|e| format!("Base58 decode error: {}", e))?;

            if decoded.len() == 32 {
                let bytes: [u8; 32] = decoded
                    .try_into()
                    .map_err(|_| "Invalid signing key length".to_string())?;
                Ok(CryptoValue::SigningKey(ForaSigningKey::from_bytes(&bytes)))
            } else {
                Err("Invalid key length".to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{REQUIRED_DEFAULT, SIGNING_DOMAIN_BOARD};

    #[test]
    fn roundtrips_all_hybrid_crypto_values() {
        let sk = ForaSigningKey::from_bytes(&[13u8; 32]);
        let id = sk.key_set_id();
        let vk = sk.verifying_key();
        let sig = sk.sign_raw(SIGNING_DOMAIN_BOARD, b"hello", REQUIRED_DEFAULT);

        for val in [
            CryptoValue::KeySetId(id),
            CryptoValue::SigningKey(sk.clone()),
            CryptoValue::VerifyingKey(vk),
            CryptoValue::Signature(sig),
        ] {
            let encoded = val.to_encoded_string();
            assert!(encoded.starts_with("fora:v2:"));
            assert_eq!(CryptoValue::from_encoded_string(&encoded).unwrap(), val);
            assert_eq!(encoded.parse::<CryptoValue>().unwrap(), val);
        }

        // Raw 32-byte base58 still parses as SigningKey
        let raw_sk = bs58::encode(sk.to_bytes()).into_string();
        assert_eq!(
            raw_sk.parse::<CryptoValue>().unwrap(),
            CryptoValue::SigningKey(sk)
        );
    }
}
