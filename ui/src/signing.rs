//! Signing API for delegate-based hybrid post-quantum signing operations.
//!
//! This module provides async wrapper functions that send signing requests
//! to the chat delegate and wait for responses. The delegate holds the 32-byte
//! master seeds and performs ordinary hybrid (`Ed25519 + ML-DSA-65`) signing
//! operations, so private keys never leave the delegate.
//!
//! Irreversible governance operations (`OwnerTransfer`, `KeyDeactivation`,
//! `required_sig_algs` changes, `UpgradeV1`) require `SLH-DSA-SHA2-128s` and
//! are signed locally in the browser via [`sign_governance_local`] rather than
//! routed through the delegate (avoiding the node's 5 s WASM call timeout).
//!
//! The module also provides fallback functionality that signs locally if the
//! delegate signing fails, for backwards compatibility during migration.

use crate::components::app::chat_delegate::{generate_request_id, send_delegate_request};
use dioxus::logger::tracing::{info, warn};
use fora_core::chat_delegate::{BoardKey, ChatDelegateRequestMsg, ChatDelegateResponseMsg};
use fora_core::crypto::{
    ForaSigningKey, SignatureSet, VerifyingKeySet, REQUIRED_DEFAULT, SIGNING_DOMAIN_BOARD,
};

/// Store a 32-byte master signing seed in the delegate for a board.
///
/// This should be called when creating a new board or when migrating
/// an existing board's signing key to the delegate.
pub async fn store_signing_key(
    board_key: BoardKey,
    signing_key: &ForaSigningKey,
) -> Result<(), String> {
    let request = ChatDelegateRequestMsg::StoreSigningKey {
        board_key,
        signing_key_bytes: signing_key.to_bytes(),
    };

    match send_delegate_request(request).await {
        Ok(ChatDelegateResponseMsg::StoreSigningKeyResponse { result, .. }) => result,
        Ok(other) => Err(format!("Unexpected response: {:?}", other)),
        Err(e) => Err(e),
    }
}

/// Get the public [`VerifyingKeySet`] for a board from the delegate.
///
/// Returns `Ok(Some(vks))` if the signing key exists and returned serialized
/// verifying keys, `Ok(None)` otherwise.
pub async fn get_public_key(board_key: BoardKey) -> Result<Option<VerifyingKeySet>, String> {
    let request = ChatDelegateRequestMsg::GetPublicKey { board_key };

    match send_delegate_request(request).await {
        Ok(ChatDelegateResponseMsg::GetPublicKeyResponse { verifying_keys, .. }) => {
            if let Some(vk_bytes) = verifying_keys {
                let vks = VerifyingKeySet::from_bytes(&vk_bytes)
                    .map_err(|e| format!("Invalid verifying key set: {}", e))?;
                Ok(Some(vks))
            } else {
                Ok(None)
            }
        }
        Ok(other) => Err(format!("Unexpected response: {:?}", other)),
        Err(e) => Err(e),
    }
}

/// Sign a member invitation (Member).
pub async fn sign_member(
    board_key: BoardKey,
    member_bytes: Vec<u8>,
) -> Result<SignatureSet, String> {
    let request = ChatDelegateRequestMsg::SignMember {
        board_key,
        request_id: generate_request_id(),
        member_bytes,
    };

    extract_signature(send_delegate_request(request).await)
}

/// Extract a hybrid [`SignatureSet`] from a delegate response.
fn extract_signature(
    response: Result<ChatDelegateResponseMsg, String>,
) -> Result<SignatureSet, String> {
    match response {
        Ok(ChatDelegateResponseMsg::SignResponse { signature, .. }) => match signature {
            Ok(sig_bytes) => SignatureSet::from_bytes(&sig_bytes)
                .map_err(|e| format!("Invalid signature set: {}", e)),
            Err(e) => Err(e),
        },
        Ok(other) => Err(format!("Unexpected response: {:?}", other)),
        Err(e) => Err(e),
    }
}

// ============================================================================
// Migration and Fallback Functions
// ============================================================================

/// Migrate a signing key to the delegate if not already present.
///
/// Returns true if migration was successful or key already exists in delegate.
/// Returns false if migration failed (fallback to local signing should be used).
pub async fn migrate_signing_key(board_key: BoardKey, signing_key: &ForaSigningKey) -> bool {
    let expected_vks = signing_key.verifying_key();

    // Check if key already exists in delegate
    match get_public_key(board_key).await {
        Ok(Some(existing_vk)) => {
            // Verify it matches our key
            if existing_vk == expected_vks {
                info!("Signing key already migrated to delegate for board");
                return true;
            } else {
                // Delegate has a stale key (e.g. from before re-invitation).
                // Overwrite it so delegate signing produces valid signatures.
                warn!("Delegate has stale key for board - overwriting with current key");
            }
        }
        Ok(None) => {
            // Key not in delegate, try to store it
            info!("Migrating signing key to delegate for board");
        }
        Err(e) => {
            warn!(
                "Failed to check delegate for existing key: {} - will try to store",
                e
            );
        }
    }

    // Store the key
    match store_signing_key(board_key, signing_key).await {
        Ok(()) => {
            // Verify the key was stored correctly
            match get_public_key(board_key).await {
                Ok(Some(stored_vk)) if stored_vk == expected_vks => {
                    info!("Successfully migrated signing key to delegate");
                    true
                }
                Ok(Some(_)) => {
                    warn!("Stored key doesn't match - using local signing");
                    false
                }
                Ok(None) => {
                    warn!("Key not found after storing - using local signing");
                    false
                }
                Err(e) => {
                    warn!("Failed to verify stored key: {} - using local signing", e);
                    false
                }
            }
        }
        Err(e) => {
            warn!(
                "Failed to store signing key in delegate: {} - using local signing",
                e
            );
            false
        }
    }
}

/// Pick the delegate signature only when it verifies against the key the
/// caller will publish. A profile switch or a join updates the key in memory
/// before the delegate finishes storing it, and a signature from the previous
/// profile is rejected by the contract.
fn use_delegate_signature(
    domain: &[u8],
    bytes: &[u8],
    fallback_key: &ForaSigningKey,
    result: Result<SignatureSet, String>,
) -> SignatureSet {
    match result {
        Ok(sig)
            if fallback_key
                .verifying_key()
                .verify_exact(REQUIRED_DEFAULT, domain, bytes, &sig)
                .is_ok() =>
        {
            sig
        }
        Ok(_) => {
            warn!("Delegate signed with a different key; signing with the active profile");
            fallback_key.sign_raw(domain, bytes, REQUIRED_DEFAULT)
        }
        Err(e) => {
            warn!("Delegate signing failed, using fallback: {}", e);
            fallback_key.sign_raw(domain, bytes, REQUIRED_DEFAULT)
        }
    }
}

/// Sign member bytes with delegate, falling back to local signing if the
/// delegate fails or returns a signature for another key.
pub async fn sign_member_with_fallback(
    board_key: BoardKey,
    member_bytes: Vec<u8>,
    fallback_key: &ForaSigningKey,
) -> SignatureSet {
    let result = sign_member(board_key, member_bytes.clone()).await;
    use_delegate_signature(SIGNING_DOMAIN_BOARD, &member_bytes, fallback_key, result)
}
