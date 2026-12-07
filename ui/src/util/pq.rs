//! Client-side hybrid post-quantum KEM (`X25519 + ML-KEM-1024` via `freenet-crypto`)
//! for private board, restricted category, and trash secrets.
//!
//! The contract stores the algorithm-tagged `KemPublicKey` and `KemCiphertext`
//! (`PqSecretsV1`). Each identity's hybrid KEM keypair is derived deterministically
//! from its 32-byte `ForaSigningKey` master seed, so exporting or restoring the
//! identity restores the PQ KEM key too.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::pq_secrets::{PqScope, PqSealedSecret, PqSuite, PQ_NONCE_LEN};
use fora_core::crypto::{
    encapsulate, ForaSigningKey, KemPublicKey, ENCAPS_COINS_LEN,
};
use rand::RngCore;
use zeroize::Zeroize;

fn sealed_aad(member_id: &MemberId) -> Vec<u8> {
    let mut aad = b"fora-pq-secret-v2".to_vec();
    aad.extend_from_slice(member_id.as_bytes());
    aad
}

/// Derive the hybrid `X25519 + ML-KEM-1024` [`KemPublicKey`] for this identity.
pub fn kem_public_key(self_sk: &ForaSigningKey) -> KemPublicKey {
    self_sk.kem_public_key()
}

/// Seal a 32-byte secret with hybrid `X25519 + ML-KEM-1024` (`freenet-crypto`)
/// and `XChaCha20Poly1305`, domain-separated by `scope.kem_context()`.
pub fn seal_secret(
    secret: &[u8; 32],
    recipient_kem_pk: &KemPublicKey,
    member_id: MemberId,
    scope: &PqScope,
) -> Result<PqSealedSecret, String> {
    let mut coins = [0u8; ENCAPS_COINS_LEN];
    rand::rngs::OsRng.fill_bytes(&mut coins);
    let enc_result = encapsulate(recipient_kem_pk, &coins, scope.kem_context());
    coins.zeroize();
    let (kem_ciphertext, shared_key) =
        enc_result.map_err(|e| format!("Hybrid KEM encapsulation failed: {e}"))?;

    let mut nonce = [0u8; PQ_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let cipher = XChaCha20Poly1305::new_from_slice(&*shared_key)
        .map_err(|_| "Invalid PQ shared key length".to_string())?;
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
        kem_ciphertext,
        nonce,
        sealed,
        suite: PqSuite::Hybrid,
    })
}

/// Open one hybrid `X25519 + ML-KEM-1024` sealed secret with this identity.
pub fn open_secret(
    self_sk: &ForaSigningKey,
    sealed: &PqSealedSecret,
    scope: &PqScope,
) -> Result<[u8; 32], String> {
    let shared_key = self_sk
        .kem_secret_key()
        .decapsulate(&sealed.kem_ciphertext, scope.kem_context())
        .map_err(|e| format!("Hybrid KEM decapsulation failed: {e}"))?;

    let aad = sealed_aad(&sealed.member_id);
    let cipher = XChaCha20Poly1305::new_from_slice(&*shared_key)
        .map_err(|_| "Invalid PQ shared key length".to_string())?;
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&sealed.nonce),
            Payload {
                msg: sealed.sealed.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "Could not open the PQ board secret".to_string())?;

    if plaintext.len() != 32 {
        plaintext.as_mut_slice().zeroize();
        return Err("Unexpected PQ board secret length".to_string());
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&plaintext);
    plaintext.as_mut_slice().zeroize();
    Ok(secret)
}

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
        let self_id = board.self_sk.member_id();
        let trash_manager = board.board_state.roles.can_manage_trash(&self_id);
        let owner_or_admin = board.self_sk.key_set_id() == board.owner_vk
            || board.is_current_owner()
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
        board.decrypt_pq_category_secrets();
        changed |= board.ensure_pq_key();
        changed |= board.generate_missing_pq_secrets();
        changed |= board.generate_missing_pq_category_secrets();
    });
    if changed {
        // PQ KEM keys and sealed PQ secrets live in `secret-contract` shards
        // (stripped from the slim root `fora-contract` projection). Publish them
        // directly to `secret-contract` and persist locally without bumping the
        // root contract's unacked revision counter.
        if let Some(full_state) = crate::components::app::BOARDS
            .peek()
            .map
            .get(&board_key)
            .map(|b| b.board_state.clone())
        {
            crate::util::safe_spawn_local(async move {
                if let Err(e) =
                    crate::components::app::secret_contract::publish_board_secrets_from_state(
                        board_key,
                        &full_state,
                    )
                    .await
                {
                    dioxus::logger::tracing::warn!(
                        "Failed to publish PQ secrets from housekeeping: {e}"
                    );
                }
                if let Err(e) =
                    crate::components::app::chat_delegate::save_boards_to_delegate().await
                {
                    dioxus::logger::tracing::warn!(
                        "Failed to persist boards after PQ housekeeping: {e}"
                    );
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_core::board_state::message::MessageId;
    use fora_core::crypto::KemCiphertext;

    #[test]
    fn a_secret_roundtrips_across_scopes_and_rejects_wrong_key_or_scope() {
        let mut seed = [0u8; 32];
        seed[0] = 9;
        let sk = ForaSigningKey::from_bytes(&seed);
        let pk = kem_public_key(&sk);
        pk.validate().expect("valid hybrid KEM public key");

        let secret = [42u8; 32];
        let member_id = sk.member_id();

        for scope in [
            PqScope::Board,
            PqScope::Category(MessageId::from_bytes([3u8; 32])),
            PqScope::Trash,
        ] {
            let record = seal_secret(&secret, &pk, member_id, &scope).unwrap();
            assert_eq!(open_secret(&sk, &record, &scope).unwrap(), secret);

            let other = ForaSigningKey::from_bytes(&[8u8; 32]);
            assert!(open_secret(&other, &record, &scope).is_err());
        }

        // Cross-scope decapsulation must fail due to KEM context domain separation.
        let board_record = seal_secret(&secret, &pk, member_id, &PqScope::Board).unwrap();
        assert!(open_secret(&sk, &board_record, &PqScope::Trash).is_err());

        // Low-order X25519 ephemeral point in ciphertext must be rejected.
        let mut tampered_body = board_record.kem_ciphertext.body().to_vec();
        tampered_body[..32].fill(0);
        let mut low_order = board_record.clone();
        low_order.kem_ciphertext =
            KemCiphertext::new(fora_core::board_state::pq_secrets::PQ_KEM_ALG, tampered_body)
                .unwrap();
        assert!(open_secret(&sk, &low_order, &PqScope::Board).is_err());
    }
}
