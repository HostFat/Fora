//! Client-side ML-KEM-768 for private board secrets.
//!
//! The contract only stores the opaque ciphertexts (`PqSecretsV1`). The KEM
//! key is derived from the board identity, so exporting or restoring the
//! Ed25519 identity restores the PQ key too. The seeded RNG keeps the wasm
//! build free of a second getrandom backend.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dioxus::prelude::*;
use ed25519_dalek::SigningKey;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::pq_secrets::{PqSealedSecret, PqSuite, PQ_KEM_CT_LEN, PQ_KEM_EK_LEN};
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

const KDF_CONTEXT: &[u8] = b"fora pq board secret v1";
const KDF_CONTEXT_V2: &str = "fora pq board secret v2 hybrid-bound";

/// Derive a 32-byte symmetric key from the hybrid X25519 + ML-KEM-768 shared
/// secrets, binding both ciphertexts and both public keys into the KDF input
/// (per NIST/CIRG hybrid combiner guidance).
fn derive_hybrid_key_v2(
    x25519_shared: &[u8; 32],
    kem_shared: &[u8],
    ephemeral_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    kem_ciphertext: &[u8],
    recipient_kem_ek: &[u8],
) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(
        32 + kem_shared.len() + 32 + 32 + kem_ciphertext.len() + recipient_kem_ek.len(),
    );
    transcript.extend_from_slice(x25519_shared);
    transcript.extend_from_slice(kem_shared);
    transcript.extend_from_slice(ephemeral_x25519_pk);
    transcript.extend_from_slice(recipient_x25519_pk);
    transcript.extend_from_slice(kem_ciphertext);
    transcript.extend_from_slice(recipient_kem_ek);
    let key = blake3::derive_key(KDF_CONTEXT_V2, &transcript);
    transcript.as_mut_slice().zeroize();
    key
}

fn sealed_aad(member_id: &MemberId) -> Vec<u8> {
    let mut aad = b"fora-pq-secret-v2".to_vec();
    aad.extend_from_slice(member_id.as_bytes());
    aad
}

/// Derive the board's ML-KEM seed from its Ed25519 identity.
pub fn kem_seed(self_sk: &SigningKey) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(b"fora pq kem seed v1");
    hasher.update(self_sk.to_bytes());
    let mut digest = hasher.finalize();
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    seed
}

pub fn decapsulation_key(self_sk: &SigningKey) -> DecapsulationKey<MlKem768> {
    let mut seed = kem_seed(self_sk);
    let dk = DecapsulationKey::<MlKem768>::from_seed(ml_kem::Seed::from(seed));
    seed.zeroize();
    dk
}

/// FIPS 203 encoded encapsulation key (1184 bytes).
pub fn encapsulation_key(self_sk: &SigningKey) -> Vec<u8> {
    decapsulation_key(self_sk)
        .encapsulation_key()
        .to_bytes()
        .to_vec()
}

/// Seal a 32-byte secret with hybrid X25519 + ML-KEM-768.
pub fn seal_secret(
    secret: &[u8; 32],
    ek_bytes: &[u8],
    member_id: MemberId,
    recipient_vk: &ed25519_dalek::VerifyingKey,
) -> Result<PqSealedSecret, String> {
    use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
    if ek_bytes.len() != PQ_KEM_EK_LEN {
        return Err("Invalid ML-KEM encapsulation key length".to_string());
    }
    let ek_array = ml_kem::array::Array::try_from(ek_bytes)
        .map_err(|_| "Invalid ML-KEM encapsulation key".to_string())?;
    let ek = EncapsulationKey::<MlKem768>::new(&ek_array)
        .map_err(|_| "Invalid ML-KEM encapsulation key".to_string())?;

    // X25519 half of the hybrid: an ephemeral key against the member's
    // X25519 public key derived from their Ed25519 identity.
    let ephemeral_secret = X25519Secret::random_from_rng(rand::rngs::OsRng);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
    let recipient_x25519 = crate::util::ecies::try_ed25519_to_x25519_public_key(recipient_vk)?;
    let x25519_shared = ephemeral_secret.diffie_hellman(&recipient_x25519);
    if !x25519_shared.was_contributory() {
        return Err("Non-contributory X25519 shared secret".to_string());
    }

    let mut rng = OsRngAdapter(rand::rngs::OsRng);
    let (ciphertext, kem_shared) = ek.encapsulate_with_rng(&mut rng);

    let ephemeral_pk_bytes = ephemeral_public.to_bytes();
    let recipient_x25519_bytes = recipient_x25519.to_bytes();
    let mut key = derive_hybrid_key_v2(
        x25519_shared.as_bytes(),
        kem_shared.as_slice(),
        &ephemeral_pk_bytes,
        &recipient_x25519_bytes,
        ciphertext.as_slice(),
        ek_bytes,
    );
    let mut nonce_bytes = crate::util::ecies::generate_board_secret();
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_bytes[..24]);
    nonce_bytes.zeroize();
    let cipher = XChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let sealed = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: secret.as_slice(),
                aad: &sealed_aad(&member_id),
            },
        )
        .map_err(|_| "Could not seal the PQ board secret".to_string())?;
    Ok(PqSealedSecret {
        member_id,
        kem_ciphertext: ciphertext.as_slice().to_vec(),
        nonce,
        sealed,
        suite: PqSuite::Hybrid,
        x25519_public: Some(ephemeral_pk_bytes),
    })
}

/// Open one sealed secret with this board identity.
pub fn open_secret(self_sk: &SigningKey, sealed: &PqSealedSecret) -> Result<[u8; 32], String> {
    if sealed.kem_ciphertext.len() != PQ_KEM_CT_LEN {
        return Err("Invalid ML-KEM ciphertext length".to_string());
    }
    let dk = decapsulation_key(self_sk);
    let kem_shared = dk
        .decapsulate_slice(&sealed.kem_ciphertext)
        .map_err(|_| "Invalid ML-KEM ciphertext".to_string())?;
    let aad = sealed_aad(&sealed.member_id);

    let mut plaintext = if matches!(sealed.suite, PqSuite::Hybrid) {
        let ephemeral = sealed
            .x25519_public
            .ok_or("Hybrid PQ secret is missing its X25519 key")?;
        let own_secret = crate::util::ecies::ed25519_to_x25519_private_key(self_sk);
        let own_x25519_pk = x25519_dalek::PublicKey::from(&own_secret).to_bytes();
        let x25519_shared = own_secret.diffie_hellman(&x25519_dalek::PublicKey::from(ephemeral));
        if !x25519_shared.was_contributory() {
            return Err("Non-contributory X25519 shared secret".to_string());
        }
        let own_kem_ek = dk.encapsulation_key().to_bytes();

        // Try v2 bound-transcript hybrid KDF first (binds ciphertexts + public keys).
        let mut key_v2 = derive_hybrid_key_v2(
            x25519_shared.as_bytes(),
            kem_shared.as_slice(),
            &ephemeral,
            &own_x25519_pk,
            &sealed.kem_ciphertext,
            own_kem_ek.as_slice(),
        );
        let cipher_v2 = XChaCha20Poly1305::new((&key_v2).into());
        key_v2.zeroize();
        match cipher_v2.decrypt(
            XNonce::from_slice(&sealed.nonce),
            Payload {
                msg: sealed.sealed.as_slice(),
                aad: &aad,
            },
        ) {
            Ok(pt) => pt,
            Err(_) => {
                // Fallback for legacy v1 hybrid records sealed before transcript binding.
                let mut combined = Vec::with_capacity(64);
                combined.extend_from_slice(x25519_shared.as_bytes());
                combined.extend_from_slice(kem_shared.as_slice());
                let mut key_v1 = blake3::derive_key(
                    std::str::from_utf8(KDF_CONTEXT).expect("static context"),
                    &combined,
                );
                combined.as_mut_slice().zeroize();
                let cipher_v1 = XChaCha20Poly1305::new((&key_v1).into());
                key_v1.zeroize();
                cipher_v1
                    .decrypt(
                        XNonce::from_slice(&sealed.nonce),
                        Payload {
                            msg: sealed.sealed.as_slice(),
                            aad: &aad,
                        },
                    )
                    .map_err(|_| "Could not open the PQ board secret".to_string())?
            }
        }
    } else {
        let mut combined = kem_shared.as_slice().to_vec();
        let mut key = blake3::derive_key(
            std::str::from_utf8(KDF_CONTEXT).expect("static context"),
            &combined,
        );
        combined.as_mut_slice().zeroize();
        let cipher = XChaCha20Poly1305::new((&key).into());
        key.zeroize();
        cipher
            .decrypt(
                XNonce::from_slice(&sealed.nonce),
                Payload {
                    msg: sealed.sealed.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| "Could not open the PQ board secret".to_string())?
    };
    if plaintext.len() != 32 {
        plaintext.as_mut_slice().zeroize();
        return Err("Unexpected PQ board secret length".to_string());
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&plaintext);
    plaintext.as_mut_slice().zeroize();
    Ok(secret)
}

/// Adapts `rand`'s OS-backed RNG to the `rand_core` 0.10 traits used by
/// ml-kem, so encapsulation uses the same cryptographic randomness as ECIES.
struct OsRngAdapter(rand::rngs::OsRng);

impl rand_core::TryRng for OsRngAdapter {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(rand::RngCore::next_u32(&mut self.0))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(rand::RngCore::next_u64(&mut self.0))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        rand::RngCore::fill_bytes(&mut self.0, dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRngAdapter {}

/// Periodic client work on private boards: publish our KEM key, open the
/// board secret from a PQ set, and (as owner) seal it for members with keys.
pub fn housekeeping() {
    let Some(board_key) = crate::components::app::CURRENT_BOARD.read().owner_key else {
        return;
    };
    let mut changed = false;
    crate::components::app::BOARDS.with_mut(|boards| {
        let Some(board) = boards.map.get_mut(&board_key) else {
            return;
        };
        let self_id =
            fora_core::board_state::member::MemberId::from(&board.self_sk.verifying_key());
        let trash_manager = board.board_state.roles.can_manage_trash(&self_id);
        let owner_or_admin = board.self_sk.verifying_key() == board.owner_vk
            || board
                .board_state
                .admin
                .admins
                .iter()
                .any(|admin| admin.admin.id() == self_id);
        if !board.is_private()
            && board.restricted_categories().is_empty()
            && !trash_manager
            && !owner_or_admin
        {
            return;
        }
        board.decrypt_pq_board_secrets();
        changed |= board.ensure_pq_key();
        changed |= board.generate_missing_pq_secrets();
        changed |= board.generate_missing_pq_category_secrets();
    });
    if changed {
        crate::components::app::mark_needs_sync(board_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_roundtrips_from_the_identity() {
        let mut seed = [0u8; 32];
        seed[0] = 9;
        let sk = SigningKey::from_bytes(&seed);
        let ek = encapsulation_key(&sk);
        assert_eq!(ek.len(), PQ_KEM_EK_LEN);
        let secret = [42u8; 32];
        let member_id = MemberId::from(&sk.verifying_key());
        let record = seal_secret(&secret, &ek, member_id, &sk.verifying_key()).unwrap();
        assert_eq!(open_secret(&sk, &record).unwrap(), secret);

        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(open_secret(&other, &record).is_err());

        let mut low_order = record.clone();
        low_order.x25519_public = Some([0u8; 32]);
        let err = open_secret(&sk, &low_order).unwrap_err();
        assert!(err.contains("Non-contributory"));
    }

    #[test]
    fn legacy_v1_hybrid_record_still_opens_via_fallback() {
        use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
        let sk = SigningKey::from_bytes(&[17u8; 32]);
        let ek_bytes = encapsulation_key(&sk);
        let ek_array = ml_kem::array::Array::try_from(ek_bytes.as_slice()).unwrap();
        let ek = EncapsulationKey::<MlKem768>::new(&ek_array).unwrap();
        let member_id = MemberId::from(&sk.verifying_key());
        let secret = [99u8; 32];

        let eph = X25519Secret::random_from_rng(rand::rngs::OsRng);
        let eph_pub = X25519PublicKey::from(&eph);
        let recipient_x =
            crate::util::ecies::try_ed25519_to_x25519_public_key(&sk.verifying_key()).unwrap();
        let x_shared = eph.diffie_hellman(&recipient_x);
        let mut rng = OsRngAdapter(rand::rngs::OsRng);
        let (ct, kem_shared) = ek.encapsulate_with_rng(&mut rng);

        // Seal using the old v1 KDF (shared secrets only, no transcript binding).
        let mut combined = Vec::with_capacity(64);
        combined.extend_from_slice(x_shared.as_bytes());
        combined.extend_from_slice(kem_shared.as_slice());
        let key_v1 = blake3::derive_key(std::str::from_utf8(KDF_CONTEXT).unwrap(), &combined);
        let nonce = [7u8; 24];
        let sealed = XChaCha20Poly1305::new((&key_v1).into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: secret.as_slice(),
                    aad: &sealed_aad(&member_id),
                },
            )
            .unwrap();
        let legacy_record = PqSealedSecret {
            member_id,
            kem_ciphertext: ct.as_slice().to_vec(),
            nonce,
            sealed,
            suite: PqSuite::Hybrid,
            x25519_public: Some(eph_pub.to_bytes()),
        };
        assert_eq!(open_secret(&sk, &legacy_record).unwrap(), secret);
    }
}
