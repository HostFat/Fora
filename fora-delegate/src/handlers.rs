use super::*;
use fora_core::chat_delegate::{BoardKey, RequestId, SIGNING_KEY_EXPORT_PREFIX};
use fora_core::crypto::{ForaSigningKey, SIGNING_DOMAIN_BOARD};
use freenet_crypto::{SigningKeySet, HYBRID_DEFAULT};

/// Handle an application message using the host function API for direct secret access.
pub(crate) fn handle_application_message<S: SecretStore>(
    ctx: &mut S,
    app_msg: ApplicationMessage,
    origin: &Origin,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let payload = WipeOnDrop(app_msg.payload);
    if payload.0.len() > MAX_APP_MSG_PAYLOAD_BYTES {
        return Err(DelegateError::Deser(format!(
            "Request payload too large ({} bytes > {MAX_APP_MSG_PAYLOAD_BYTES} byte limit)",
            payload.0.len()
        )));
    }
    // Deserialize the request message
    let request: ChatDelegateRequestMsg = ciborium::from_reader(payload.0.as_slice())
        .map_err(|e| DelegateError::Deser(format!("Failed to deserialize request: {e}")))?;
    drop(payload);

    match request {
        // Key-value storage operations
        ChatDelegateRequestMsg::StoreRequest { key, value } => {
            logging::info(
                format!(
                    "Delegate received StoreRequest key: {key:?}, value_len: {}",
                    value.len()
                )
                .as_str(),
            );
            handle_store_request(ctx, origin, key, value)
        }
        ChatDelegateRequestMsg::GetRequest { key } => {
            logging::info(format!("Delegate received GetRequest key: {key:?}").as_str());
            handle_get_request(ctx, origin, key)
        }
        ChatDelegateRequestMsg::DeleteRequest { key } => {
            logging::info(format!("Delegate received DeleteRequest key: {key:?}").as_str());
            handle_delete_request(ctx, origin, key)
        }
        ChatDelegateRequestMsg::ListRequest => {
            logging::info("Delegate received ListRequest");
            handle_list_request(ctx, origin)
        }
        ChatDelegateRequestMsg::ExportAllRequest => {
            logging::info("Delegate received ExportAllRequest");
            handle_export_all_request(ctx, origin)
        }

        // Signing key management
        ChatDelegateRequestMsg::StoreSigningKey {
            board_key,
            signing_key_bytes,
        } => {
            logging::info(
                format!("Delegate received StoreSigningKey for board: {board_key:?}").as_str(),
            );
            handle_store_signing_key(ctx, origin, board_key, signing_key_bytes)
        }
        ChatDelegateRequestMsg::GetPublicKey { board_key } => {
            logging::info(
                format!("Delegate received GetPublicKey for board: {board_key:?}").as_str(),
            );
            handle_get_public_key(ctx, origin, board_key)
        }

        // Signing operations - all include request_id for correlation
        ChatDelegateRequestMsg::SignMessage {
            board_key,
            request_id,
            message_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignMember {
            board_key,
            request_id,
            member_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignBan {
            board_key,
            request_id,
            ban_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignConfig {
            board_key,
            request_id,
            config_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignMemberInfo {
            board_key,
            request_id,
            member_info_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignSecretVersion {
            board_key,
            request_id,
            record_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignEncryptedSecret {
            board_key,
            request_id,
            secret_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignUpgrade {
            board_key,
            request_id,
            upgrade_bytes: payload,
        }
        | ChatDelegateRequestMsg::SignAdmin {
            board_key,
            request_id,
            admin_bytes: payload,
        } => {
            logging::info(
                format!("Delegate received board sign request for board: {board_key:?}").as_str(),
            );
            handle_sign_request(
                ctx,
                origin,
                board_key,
                request_id,
                SIGNING_DOMAIN_BOARD,
                false,
                payload,
            )
        }
        ChatDelegateRequestMsg::SignRequest {
            board_key,
            request_id,
            domain,
            governance,
            payload,
        } => {
            logging::info(
                format!(
                    "Delegate received SignRequest for board: {board_key:?}, governance: {governance}"
                )
                .as_str(),
            );
            handle_sign_request(
                ctx,
                origin,
                board_key,
                request_id,
                &domain,
                governance,
                payload,
            )
        }
    }
}

// ============================================================================
// Key-Value Storage Handlers
// ============================================================================

const MAX_KEY_BYTES: usize = 1024;
const MAX_VALUE_BYTES: usize = 8 * 1024 * 1024;
const MAX_APP_MSG_PAYLOAD_BYTES: usize = MAX_VALUE_BYTES + 64 * 1024;
const MAX_INDEX_KEYS: usize = 4_096;
pub(crate) const HOST_ENUMERATION_CAP: usize = 4_096;
const MAX_SIGN_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;
const MAX_SIGN_DOMAIN_BYTES: usize = 256;

fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Guard that zeroizes its inner secret buffer on every exit path, including
/// early `?` error returns.
struct WipeOnDrop<T: AsMut<[u8]>>(T);

impl<T: AsMut<[u8]>> Drop for WipeOnDrop<T> {
    fn drop(&mut self) {
        wipe_bytes(self.0.as_mut());
    }
}

fn write_secret<S: SecretStore>(
    ctx: &mut S,
    key: &[u8],
    value: &[u8],
    err_msg: &str,
) -> Result<(), DelegateError> {
    let ok = ctx.set_secret(key, value);
    if ctx.fail_on_write_error() && !ok {
        return Err(DelegateError::Other(err_msg.into()));
    }
    Ok(())
}

/// Handle a store request - stores value and updates the index
fn handle_store_request<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
    key: ChatDelegateKey,
    value: Vec<u8>,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let value = WipeOnDrop(value);
    if key.as_bytes().is_empty() || key.as_bytes().len() > MAX_KEY_BYTES {
        let response = ChatDelegateResponseMsg::StoreResponse {
            key,
            result: Err(format!(
                "Key length must be between 1 and {MAX_KEY_BYTES} bytes"
            )),
            value_size: 0,
        };
        return Ok(vec![create_app_response(&response)?]);
    }
    if key.as_bytes().starts_with(SIGNING_KEY_EXPORT_PREFIX) {
        let response = ChatDelegateResponseMsg::StoreResponse {
            key,
            result: Err("Key prefix 'signing_key:' is reserved for signing key exports".to_string()),
            value_size: 0,
        };
        return Ok(vec![create_app_response(&response)?]);
    }
    if value.0.len() > MAX_VALUE_BYTES {
        let response = ChatDelegateResponseMsg::StoreResponse {
            key,
            result: Err(format!(
                "Value exceeds maximum size of {MAX_VALUE_BYTES} bytes"
            )),
            value_size: 0,
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    // Create a unique key for this origin's data
    let secret_key = create_origin_key(origin, &key);
    let index_key = create_index_key(origin);

    // Load index first so decode corruption or cap violation fails before writing.
    let mut key_index = get_key_index(ctx, &index_key)?;
    let is_new_key = !key_index.keys.contains(&key);
    if is_new_key && key_index.keys.len() >= MAX_INDEX_KEYS {
        let response = ChatDelegateResponseMsg::StoreResponse {
            key,
            result: Err(format!("Key index cap of {MAX_INDEX_KEYS} reached")),
            value_size: 0,
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    let value_len = value.0.len();
    // Store the value directly via host function
    write_secret(
        ctx,
        &secret_key,
        &value.0,
        "Failed to store secret via host function",
    )?;
    drop(value);

    logging::info(&format!(
        "Stored secret with key length {}",
        secret_key.len()
    ));

    // Update the key index
    if is_new_key {
        key_index.keys.push(key.clone());
        set_key_index(ctx, &index_key, &key_index)?;
        logging::info(&format!(
            "Added key to index, now has {} keys",
            key_index.keys.len()
        ));
    }

    // Create response for the client
    let response = ChatDelegateResponseMsg::StoreResponse {
        key,
        result: Ok(()),
        value_size: value_len,
    };

    Ok(vec![create_app_response(&response)?])
}

/// Handle a get request - retrieves value directly
fn handle_get_request<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
    key: ChatDelegateKey,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    if key.as_bytes().is_empty() || key.as_bytes().len() > MAX_KEY_BYTES {
        let response = ChatDelegateResponseMsg::GetResponse { key, value: None };
        return Ok(vec![create_app_response(&response)?]);
    }

    // Create a unique key for this origin's data
    let secret_key = create_origin_key(origin, &key);

    // Get the value directly via host function
    let value = ctx.get_secret(&secret_key);
    logging::info(&format!(
        "Retrieved secret, value present: {}",
        value.is_some()
    ));

    // Create response for the client and wipe local copy of retrieved secret bytes.
    let mut response = ChatDelegateResponseMsg::GetResponse { key, value };
    let encoded = create_app_response(&response);
    if let ChatDelegateResponseMsg::GetResponse {
        value: Some(ref mut v),
        ..
    } = response
    {
        wipe_bytes(v);
    }

    Ok(vec![encoded?])
}

/// Handle a delete request - removes value and updates the index
fn handle_delete_request<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
    key: ChatDelegateKey,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    if key.as_bytes().is_empty() || key.as_bytes().len() > MAX_KEY_BYTES {
        let response = ChatDelegateResponseMsg::DeleteResponse {
            key,
            result: Err(format!(
                "Key length must be between 1 and {MAX_KEY_BYTES} bytes"
            )),
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    // Create keys
    let secret_key = create_origin_key(origin, &key);
    let index_key = create_index_key(origin);

    // Load and validate the key index BEFORE removing the secret so index
    // corruption fails cleanly without leaving an orphaned deletion.
    let mut key_index = get_key_index(ctx, &index_key)?;

    // Remove the secret via host function
    ctx.remove_secret(&secret_key);
    logging::info("Removed secret");

    // Update the key index
    key_index.keys.retain(|k| k != &key);
    set_key_index(ctx, &index_key, &key_index)?;
    logging::info(&format!(
        "Removed key from index, now has {} keys",
        key_index.keys.len()
    ));

    // Create response for the client
    let response = ChatDelegateResponseMsg::DeleteResponse {
        key,
        result: Ok(()),
    };

    Ok(vec![create_app_response(&response)?])
}

/// Handle a list request - returns all keys for this origin
fn handle_list_request<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let index_key = create_index_key(origin);

    // Get the key index directly
    let key_index = get_key_index(ctx, &index_key)?;
    logging::info(&format!(
        "Returning list with {} keys",
        key_index.keys.len()
    ));

    // Create response for the client
    let response = ChatDelegateResponseMsg::ListResponse {
        keys: key_index.keys,
    };

    Ok(vec![create_app_response(&response)?])
}

/// Export every KV secret and signing key strictly scoped to the verified caller `origin`.
///
/// Combines the per-origin key indexes (`{origin}:idx`, `{origin}:sk_idx`) with
/// host prefix enumeration (`list_secrets`) so no origin-owned secret is missed.
/// Refuses to return a partial snapshot if enumeration exceeds `HOST_ENUMERATION_CAP`
/// or `MAX_INDEX_KEYS` (`entries: Vec::new(), truncated: true`).
fn handle_export_all_request<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let index_key = create_index_key(origin);
    let key_index = get_key_index(ctx, &index_key)?;
    let data_prefix = create_origin_data_prefix(origin);
    let listed_data_keys = ctx.list_secrets(&data_prefix);

    let sk_index_key = create_signing_key_index_key(origin);
    let sk_index = get_signing_key_index(ctx, &sk_index_key)?;
    let sk_prefix = create_signing_key_prefix(origin);
    let listed_sk_keys = ctx.list_secrets(&sk_prefix);

    if key_index.keys.len() > MAX_INDEX_KEYS
        || listed_data_keys.len() > HOST_ENUMERATION_CAP
        || sk_index.keys.len() > MAX_INDEX_KEYS
        || listed_sk_keys.len() > HOST_ENUMERATION_CAP
    {
        logging::info("ExportAllRequest refused: enumeration exceeded truncation cap");
        let response = ChatDelegateResponseMsg::ExportAllResponse {
            entries: Vec::new(),
            truncated: true,
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    // Collect deduplicated KV keys belonging strictly to `origin`.
    let mut kv_keys: Vec<ChatDelegateKey> = key_index.keys;
    let mut seen_kv: std::collections::BTreeSet<Vec<u8>> =
        kv_keys.iter().map(|k| k.0.clone()).collect();
    for raw_key in listed_data_keys {
        let Some(hex_suffix) = raw_key.strip_prefix(data_prefix.as_slice()) else {
            continue;
        };
        let Some(decoded) = hex_decode(hex_suffix) else {
            continue;
        };
        if seen_kv.insert(decoded.clone()) {
            kv_keys.push(ChatDelegateKey(decoded));
        }
    }

    // Collect deduplicated signing-key board IDs belonging strictly to `origin`.
    let mut board_keys: Vec<BoardKey> = sk_index.keys;
    let mut seen_boards: std::collections::BTreeSet<BoardKey> =
        board_keys.iter().copied().collect();
    for raw_key in listed_sk_keys {
        let Some(b58_suffix) = raw_key.strip_prefix(sk_prefix.as_slice()) else {
            continue;
        };
        let Ok(b58_str) = core::str::from_utf8(b58_suffix) else {
            continue;
        };
        let Ok(decoded) = bs58::decode(b58_str).into_vec() else {
            continue;
        };
        if let Ok(board_key) = <[u8; 32]>::try_from(decoded.as_slice()) {
            if seen_boards.insert(board_key) {
                board_keys.push(board_key);
            }
        }
    }

    if kv_keys.len().saturating_add(board_keys.len()) > MAX_INDEX_KEYS * 2 {
        logging::info("ExportAllRequest refused: combined key count exceeded cap");
        let response = ChatDelegateResponseMsg::ExportAllResponse {
            entries: Vec::new(),
            truncated: true,
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    let mut entries: Vec<(ChatDelegateKey, Vec<u8>)> =
        Vec::with_capacity(kv_keys.len() + board_keys.len());

    for key in kv_keys {
        let secret_key = create_origin_key(origin, &key);
        if let Some(value) = ctx.get_secret(&secret_key) {
            entries.push((key, value));
        }
    }

    for board_key in board_keys {
        let secret_key = create_signing_key_secret_key(origin, &board_key);
        if let Some(sk_bytes) = ctx.get_secret(&secret_key) {
            let mut export_key =
                Vec::with_capacity(SIGNING_KEY_EXPORT_PREFIX.len() + board_key.len());
            export_key.extend_from_slice(SIGNING_KEY_EXPORT_PREFIX);
            export_key.extend_from_slice(&board_key);
            entries.push((ChatDelegateKey(export_key), sk_bytes));
        }
    }

    logging::info(&format!(
        "ExportAllRequest returning {} origin-scoped entries",
        entries.len()
    ));

    let mut response = ChatDelegateResponseMsg::ExportAllResponse {
        entries,
        truncated: false,
    };
    let encoded = create_app_response(&response);
    if let ChatDelegateResponseMsg::ExportAllResponse {
        ref mut entries, ..
    } = response
    {
        for (_, value) in entries.iter_mut() {
            wipe_bytes(value);
        }
    }
    Ok(vec![encoded?])
}

// ============================================================================
// Signing Operations Handlers
// ============================================================================
//
// SECURITY MODEL:
//
// Signing keys are stored and retrieved using origin attestation to ensure that
// only the contract that stored a key can request signatures with it.
//
// The `attested` parameter passed to the delegate is cryptographically verified
// by Freenet - it contains the ContractInstanceId of the webapp that sent the
// message. This cannot be spoofed.
//
// Keys are stored under: "signing_key:{origin_base58}:{board_key_base58}"
//
// This means:
// - When Plaza (contract A) stores a signing key, it's stored under A's origin
// - When Plaza requests a signature, it looks up using A's origin -> found
// - If malicious contract B requests a signature, it looks up using B's origin -> not found
//
// During normal signing operations the private key stays inside the delegate
// and the UI only receives:
// - Public keys (via GetPublicKey)
// - Signatures (via Sign* operations)
// Origin-scoped secrets (including signing keys) are returned to the attested
// origin only on explicit user-initiated `ExportAllRequest` backup/migration.
//
// ============================================================================

/// Create a secret key for storing a signing key for a board.
/// Format: "signing_key:{origin_base58}:{board_key_base58}"
fn create_signing_key_secret_key(origin: &Origin, board_key: &BoardKey) -> Vec<u8> {
    let origin_b58 = origin.to_b58();
    let board_key_b58 = bs58::encode(board_key).into_string();
    format!("{SIGNING_KEY_PREFIX_TAG}{origin_b58}:{board_key_b58}").into_bytes()
}

/// Handle a store signing key request
fn handle_store_signing_key<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
    board_key: BoardKey,
    signing_key_bytes: [u8; 32],
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let signing_key_bytes = WipeOnDrop(signing_key_bytes);
    if signing_key_bytes.0 == [0u8; 32] {
        let response = ChatDelegateResponseMsg::StoreSigningKeyResponse {
            board_key,
            result: Err("Signing key cannot be all zeroes".to_string()),
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    let secret_key = create_signing_key_secret_key(origin, &board_key);
    let sk_index_key = create_signing_key_index_key(origin);
    let mut sk_index = get_signing_key_index(ctx, &sk_index_key)?;
    let is_new_key = !sk_index.keys.contains(&board_key);
    if is_new_key && sk_index.keys.len() >= MAX_INDEX_KEYS {
        let response = ChatDelegateResponseMsg::StoreSigningKeyResponse {
            board_key,
            result: Err(format!("Signing key index cap of {MAX_INDEX_KEYS} reached")),
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    // Store the signing key directly via host function
    let write_result = write_secret(
        ctx,
        &secret_key,
        &signing_key_bytes.0,
        "Failed to store signing key via host function",
    );
    drop(signing_key_bytes);
    write_result?;

    if is_new_key {
        sk_index.keys.push(board_key);
        set_signing_key_index(ctx, &sk_index_key, &sk_index)?;
    }

    logging::info("Stored signing key for board");

    // Create response for the client
    let response = ChatDelegateResponseMsg::StoreSigningKeyResponse {
        board_key,
        result: Ok(()),
    };

    Ok(vec![create_app_response(&response)?])
}

/// Handle a get public key request
fn handle_get_public_key<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
    board_key: BoardKey,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    let secret_key = create_signing_key_secret_key(origin, &board_key);

    // Get the 32-byte master seed directly via host function and derive the
    // canonical 3-algorithm VerifyingKeySet + 32-byte KeySetId.
    let derived: Option<([u8; 32], Vec<u8>)> = ctx.get_secret(&secret_key).and_then(|sk_bytes| {
        let sk_bytes = WipeOnDrop(sk_bytes);
        if sk_bytes.0.len() == 32 {
            <[u8; 32]>::try_from(sk_bytes.0.as_slice())
                .ok()
                .map(|sk_array| {
                    let sk_array = WipeOnDrop(sk_array);
                    let signing_key = ForaSigningKey::from_bytes(&sk_array.0);
                    let key_set_id = signing_key.key_set_id().to_bytes();
                    let verifying_keys = signing_key.verifying_key().to_bytes();
                    (key_set_id, verifying_keys)
                })
        } else {
            None
        }
    });

    let (public_key, verifying_keys) = match derived {
        Some((id, vks)) => (Some(id), Some(vks)),
        None => (None, None),
    };

    logging::info(&format!(
        "Retrieved public key for board, key present: {}",
        public_key.is_some()
    ));

    // Create response for the client
    let response = ChatDelegateResponseMsg::GetPublicKeyResponse {
        board_key,
        public_key,
        verifying_keys,
    };

    Ok(vec![create_app_response(&response)?])
}

/// Handle a hybrid signing request (`Ed25519 + ML-DSA-65`).
///
/// Governance `SLH-DSA` signing is explicitly rejected so the delegate never
/// risks hitting the 5-second delegate execution timeout.
fn handle_sign_request<S: SecretStore>(
    ctx: &mut S,
    origin: &Origin,
    board_key: BoardKey,
    request_id: RequestId,
    domain: &[u8],
    governance: bool,
    data_to_sign: Vec<u8>,
) -> Result<Vec<OutboundDelegateMsg>, DelegateError> {
    if governance {
        let response = ChatDelegateResponseMsg::SignResponse {
            board_key,
            request_id,
            signature: Err(
                "governance SLH-DSA signing must run in the browser UI, not in fora-delegate"
                    .to_string(),
            ),
        };
        return Ok(vec![create_app_response(&response)?]);
    }
    if domain.is_empty() || domain.len() > MAX_SIGN_DOMAIN_BYTES {
        let response = ChatDelegateResponseMsg::SignResponse {
            board_key,
            request_id,
            signature: Err(format!(
                "Signing domain length must be between 1 and {MAX_SIGN_DOMAIN_BYTES} bytes"
            )),
        };
        return Ok(vec![create_app_response(&response)?]);
    }
    if data_to_sign.is_empty() || data_to_sign.len() > MAX_SIGN_PAYLOAD_BYTES {
        let response = ChatDelegateResponseMsg::SignResponse {
            board_key,
            request_id,
            signature: Err(format!(
                "Sign payload length must be between 1 and {MAX_SIGN_PAYLOAD_BYTES} bytes"
            )),
        };
        return Ok(vec![create_app_response(&response)?]);
    }

    let secret_key = create_signing_key_secret_key(origin, &board_key);

    // Get the 32-byte master seed and produce a domain-separated hybrid SignatureSet.
    let signature: Result<Vec<u8>, String> = match ctx.get_secret(&secret_key) {
        Some(sk_bytes) => {
            let sk_bytes = WipeOnDrop(sk_bytes);
            match <[u8; 32]>::try_from(sk_bytes.0.as_slice()) {
                Ok(sk_array) => {
                    let sk_array = WipeOnDrop(sk_array);
                    SigningKeySet::from_seed(&sk_array.0, HYBRID_DEFAULT)
                        .map_err(|e| format!("Failed to derive signing key set: {e}"))
                        .and_then(|sks| {
                            sks.sign(domain, &data_to_sign)
                                .map(|sig| sig.to_bytes())
                                .map_err(|e| format!("Failed to sign payload: {e}"))
                        })
                }
                Err(_) => Err(format!(
                    "Invalid signing key length: expected 32, got {}",
                    sk_bytes.0.len()
                )),
            }
        }
        None => Err("Signing key not found for this board".to_string()),
    };

    logging::info(&format!(
        "Sign request for board, signature created: {}",
        signature.is_ok()
    ));

    // Create response for the client
    let response = ChatDelegateResponseMsg::SignResponse {
        board_key,
        request_id,
        signature,
    };

    Ok(vec![create_app_response(&response)?])
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Get the key index from secrets, returning an error on corrupt CBOR instead
/// of silently wiping the index.
fn get_key_index<S: SecretStore>(ctx: &mut S, index_key: &[u8]) -> Result<KeyIndex, DelegateError> {
    match ctx.get_secret(index_key) {
        None => Ok(KeyIndex::default()),
        Some(data) => ciborium::from_reader::<KeyIndex, _>(data.as_slice())
            .map_err(|e| DelegateError::Deser(format!("Corrupt key index: {e}"))),
    }
}

/// Set the key index in secrets
fn set_key_index<S: SecretStore>(
    ctx: &mut S,
    index_key: &[u8],
    key_index: &KeyIndex,
) -> Result<(), DelegateError> {
    let mut index_bytes = Vec::new();
    ciborium::ser::into_writer(key_index, &mut index_bytes)
        .map_err(|e| DelegateError::Deser(format!("Failed to serialize key index: {e}")))?;

    write_secret(
        ctx,
        index_key,
        &index_bytes,
        "Failed to store key index via host function",
    )
}

/// Get the signing-key index from secrets, returning an error on corrupt CBOR.
fn get_signing_key_index<S: SecretStore>(
    ctx: &mut S,
    index_key: &[u8],
) -> Result<SigningKeyIndex, DelegateError> {
    match ctx.get_secret(index_key) {
        None => Ok(SigningKeyIndex::default()),
        Some(data) => ciborium::from_reader::<SigningKeyIndex, _>(data.as_slice())
            .map_err(|e| DelegateError::Deser(format!("Corrupt signing key index: {e}"))),
    }
}

/// Set the signing-key index in secrets
fn set_signing_key_index<S: SecretStore>(
    ctx: &mut S,
    index_key: &[u8],
    sk_index: &SigningKeyIndex,
) -> Result<(), DelegateError> {
    let mut index_bytes = Vec::new();
    ciborium::ser::into_writer(sk_index, &mut index_bytes)
        .map_err(|e| DelegateError::Deser(format!("Failed to serialize signing key index: {e}")))?;

    write_secret(
        ctx,
        index_key,
        &index_bytes,
        "Failed to store signing key index via host function",
    )
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use freenet_stdlib::prelude::{ContractInstanceId, DelegateCtx, MessageOrigin};

    /// Helper function to create empty parameters for testing
    fn create_test_parameters() -> Parameters<'static> {
        Parameters::from(vec![])
    }

    /// Helper function to create an application message
    fn create_app_message(request: ChatDelegateRequestMsg) -> ApplicationMessage {
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&request, &mut payload)
            .map_err(|e| panic!("Failed to serialize request: {e}"))
            .unwrap();
        ApplicationMessage::new(payload)
    }

    /// Helper function to extract response from outbound messages
    fn extract_response(messages: Vec<OutboundDelegateMsg>) -> Option<ChatDelegateResponseMsg> {
        for msg in messages {
            if let OutboundDelegateMsg::ApplicationMessage(app_msg) = msg {
                return ciborium::from_reader(app_msg.payload.as_slice())
                    .map_err(|e| panic!("Failed to deserialize response: {e}"))
                    .ok();
            }
        }
        None
    }

    // Test origin - using a fixed ContractInstanceId for testing
    fn get_test_origin() -> Option<MessageOrigin> {
        Some(MessageOrigin::WebApp(ContractInstanceId::new([42u8; 32])))
    }

    #[test]
    fn test_store_request() {
        let key = b"test_key".to_vec();
        let value = b"test_value".to_vec();

        let request = ChatDelegateRequestMsg::StoreRequest {
            key: fora_core::chat_delegate::ChatDelegateKey(key.clone()),
            value: value.clone(),
        };
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        )
        .unwrap();

        // Should have 1 message: app response (secrets are stored via host function)
        assert_eq!(result.len(), 1);

        // Check app response
        let response = extract_response(result).unwrap();
        match response {
            ChatDelegateResponseMsg::StoreResponse {
                key: resp_key,
                result,
                value_size,
            } => {
                assert_eq!(
                    resp_key,
                    fora_core::chat_delegate::ChatDelegateKey(key.clone())
                );
                assert!(result.is_ok());
                assert_eq!(value_size, value.len());
            }
            _ => panic!("Expected StoreResponse, got {:?}", response),
        }
    }

    #[test]
    fn test_get_request() {
        let key = b"test_key".to_vec();

        let request = ChatDelegateRequestMsg::GetRequest {
            key: fora_core::chat_delegate::ChatDelegateKey(key.clone()),
        };
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        )
        .unwrap();

        // Should have 1 message: app response with the value (or None if not found)
        assert_eq!(result.len(), 1);

        // Check it's a GetResponse
        let response = extract_response(result).unwrap();
        match response {
            ChatDelegateResponseMsg::GetResponse {
                key: resp_key,
                value: _,
            } => {
                assert_eq!(
                    resp_key,
                    fora_core::chat_delegate::ChatDelegateKey(key.clone())
                );
                // Value will be None in test since we didn't store it first
            }
            _ => panic!("Expected GetResponse, got {:?}", response),
        }
    }

    #[test]
    fn test_delete_request() {
        let key = b"test_key".to_vec();

        let request = ChatDelegateRequestMsg::DeleteRequest {
            key: fora_core::chat_delegate::ChatDelegateKey(key.clone()),
        };
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        )
        .unwrap();

        // Should have 1 message: app response
        assert_eq!(result.len(), 1);

        // Check response
        let response = extract_response(result).unwrap();
        match response {
            ChatDelegateResponseMsg::DeleteResponse {
                key: resp_key,
                result,
            } => {
                assert_eq!(
                    resp_key,
                    fora_core::chat_delegate::ChatDelegateKey(key.clone())
                );
                assert!(result.is_ok());
            }
            _ => panic!("Expected DeleteResponse, got {:?}", response),
        }
    }

    #[test]
    fn test_list_request() {
        let request = ChatDelegateRequestMsg::ListRequest;
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        )
        .unwrap();

        // Should have 1 message: app response with list
        assert_eq!(result.len(), 1);

        // Check response
        let response = extract_response(result).unwrap();
        match response {
            ChatDelegateResponseMsg::ListResponse { keys } => {
                // Empty list since we haven't stored anything
                assert!(keys.is_empty());
            }
            _ => panic!("Expected ListResponse, got {:?}", response),
        }
    }

    #[test]
    fn test_error_on_processed_message() {
        let request = ChatDelegateRequestMsg::ListRequest;
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&request, &mut payload).unwrap();

        let app_msg = ApplicationMessage::new(payload).processed(true);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        );

        assert!(result.is_err());
        if let Err(DelegateError::Other(msg)) = result {
            assert!(msg.contains("already processed"));
        } else {
            panic!("Expected DelegateError::Other, got {:?}", result);
        }
    }

    #[test]
    fn test_error_on_missing_origin() {
        let request = ChatDelegateRequestMsg::ListRequest;
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        // Pass None for origin
        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            None,
            inbound_msg,
        );
        assert!(result.is_err());

        if let Err(DelegateError::Other(msg)) = result {
            assert!(msg.contains("missing message origin"));
        } else {
            panic!("Expected DelegateError::Other, got {:?}", result);
        }
    }

    #[test]
    fn test_store_signing_key() {
        let board_key: fora_core::chat_delegate::BoardKey = [7u8; 32];
        let signing_key_bytes: [u8; 32] = [8u8; 32];

        let request = ChatDelegateRequestMsg::StoreSigningKey {
            board_key,
            signing_key_bytes,
        };
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        )
        .unwrap();

        // Should have 1 message: app response
        assert_eq!(result.len(), 1);

        // Check response
        let response = extract_response(result).unwrap();
        match response {
            ChatDelegateResponseMsg::StoreSigningKeyResponse {
                board_key: resp_board_key,
                result,
            } => {
                assert_eq!(resp_board_key, board_key);
                assert!(result.is_ok());
            }
            _ => panic!("Expected StoreSigningKeyResponse, got {:?}", response),
        }
    }

    #[test]
    fn test_get_public_key_not_found() {
        let board_key: fora_core::chat_delegate::BoardKey = [9u8; 32];

        let request = ChatDelegateRequestMsg::GetPublicKey { board_key };
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        )
        .unwrap();

        // Should have 1 message: app response
        assert_eq!(result.len(), 1);

        // Check response - public key should be None since no key is stored
        let response = extract_response(result).unwrap();
        match response {
            ChatDelegateResponseMsg::GetPublicKeyResponse {
                board_key: resp_board_key,
                public_key,
                verifying_keys,
            } => {
                assert_eq!(resp_board_key, board_key);
                // In non-WASM test environment, get_secret returns None
                assert!(public_key.is_none());
                assert!(verifying_keys.is_none());
            }
            _ => panic!("Expected GetPublicKeyResponse, got {:?}", response),
        }
    }

    #[test]
    fn test_sign_message_without_key_returns_error() {
        let board_key: fora_core::chat_delegate::BoardKey = [10u8; 32];
        let request_id: fora_core::chat_delegate::RequestId = 12345;
        let message_bytes = b"test message to sign".to_vec();

        let request = ChatDelegateRequestMsg::SignMessage {
            board_key,
            request_id,
            message_bytes,
        };
        let app_msg = create_app_message(request);
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(app_msg);

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            get_test_origin(),
            inbound_msg,
        )
        .unwrap();

        // Should have 1 message: app response
        assert_eq!(result.len(), 1);

        // Check response - signature should be an error since no key is stored
        let response = extract_response(result).unwrap();
        match response {
            ChatDelegateResponseMsg::SignResponse {
                board_key: resp_board_key,
                request_id: resp_request_id,
                signature,
            } => {
                assert_eq!(resp_board_key, board_key);
                assert_eq!(resp_request_id, request_id);
                // Should be an error because no signing key is stored
                assert!(signature.is_err());
                let err_msg = signature.unwrap_err();
                assert!(
                    err_msg.contains("not found"),
                    "Expected 'not found' error, got: {}",
                    err_msg
                );
            }
            _ => panic!("Expected SignResponse, got {:?}", response),
        }
    }

    #[derive(Default)]
    struct MockSecretStore {
        data: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    }

    impl SecretStore for MockSecretStore {
        fn get_secret(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.data.get(key).cloned()
        }

        fn set_secret(&mut self, key: &[u8], value: &[u8]) -> bool {
            self.data.insert(key.to_vec(), value.to_vec());
            true
        }

        fn remove_secret(&mut self, key: &[u8]) -> bool {
            self.data.remove(key).is_some()
        }

        fn list_secrets(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
            self.data
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect()
        }

        fn fail_on_write_error(&self) -> bool {
            true
        }
    }

    fn send_with_store(
        store: &mut MockSecretStore,
        origin: Option<MessageOrigin>,
        request: ChatDelegateRequestMsg,
    ) -> Result<ChatDelegateResponseMsg, DelegateError> {
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(create_app_message(request));
        let out = crate::process_with_store(store, create_test_parameters(), origin, inbound_msg)?;
        Ok(extract_response(out).expect("expected ChatDelegateResponseMsg"))
    }

    #[test]
    fn test_error_on_delegate_origin_rejected_before_dispatch() {
        use freenet_stdlib::prelude::{CodeHash, DelegateKey};

        let delegate_key = DelegateKey::new([77u8; 32], CodeHash::new([88u8; 32]));
        // Even an invalid/empty payload must be rejected by origin check BEFORE deserialization.
        let inbound_msg = InboundDelegateMsg::ApplicationMessage(ApplicationMessage::new(vec![]));

        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            Some(MessageOrigin::Delegate(delegate_key)),
            inbound_msg,
        );

        assert!(result.is_err());
        match result {
            Err(DelegateError::Other(msg)) => {
                assert!(
                    msg.contains("does not accept inter-delegate calls"),
                    "unexpected error: {msg}"
                );
            }
            other => panic!("Expected DelegateError::Other, got {:?}", other),
        }
    }

    #[test]
    fn test_missing_origin_rejected_before_dispatch() {
        // Invalid CBOR payload proves origin validation runs before message dispatch/deser.
        let inbound_msg =
            InboundDelegateMsg::ApplicationMessage(ApplicationMessage::new(vec![0xff, 0x00]));
        let result = crate::ChatDelegate::process(
            &mut DelegateCtx::default(),
            create_test_parameters(),
            None,
            inbound_msg,
        );
        match result {
            Err(DelegateError::Other(msg)) => {
                assert!(msg.contains("missing message origin"), "got: {msg}");
            }
            other => panic!("Expected DelegateError::Other, got {:?}", other),
        }
    }

    #[test]
    fn test_export_all_returns_caller_secrets_only_and_isolates_origins() {
        let mut store = MockSecretStore::default();
        let origin_a = Some(MessageOrigin::WebApp(ContractInstanceId::new([1u8; 32])));
        let origin_b = Some(MessageOrigin::WebApp(ContractInstanceId::new([2u8; 32])));
        let origin_c = Some(MessageOrigin::WebApp(ContractInstanceId::new([3u8; 32])));

        // Origin A stores multiple app keys + a board signing key.
        let a_kv = vec![
            (b"boards_data".to_vec(), b"origin-a-boards".to_vec()),
            (b"owned_images_data".to_vec(), b"origin-a-images".to_vec()),
            (b"pending_uploads_data".to_vec(), b"origin-a-pending".to_vec()),
            (b"dm_ui_state_v1".to_vec(), b"origin-a-dm-ui".to_vec()),
            (b"member_favorites_v1".to_vec(), b"origin-a-favs".to_vec()),
        ];
        for (k, v) in &a_kv {
            let resp = send_with_store(
                &mut store,
                origin_a.clone(),
                ChatDelegateRequestMsg::StoreRequest {
                    key: ChatDelegateKey(k.clone()),
                    value: v.clone(),
                },
            )
            .unwrap();
            assert!(matches!(
                resp,
                ChatDelegateResponseMsg::StoreResponse { result: Ok(()), .. }
            ));
        }
        let board_a = [0xAAu8; 32];
        let sk_a = [0x11u8; 32];
        let resp = send_with_store(
            &mut store,
            origin_a.clone(),
            ChatDelegateRequestMsg::StoreSigningKey {
                board_key: board_a,
                signing_key_bytes: sk_a,
            },
        )
        .unwrap();
        assert!(matches!(
            resp,
            ChatDelegateResponseMsg::StoreSigningKeyResponse { result: Ok(()), .. }
        ));

        // Origin B stores its own data + signing key.
        let _ = send_with_store(
            &mut store,
            origin_b.clone(),
            ChatDelegateRequestMsg::StoreRequest {
                key: ChatDelegateKey(b"boards_data".to_vec()),
                value: b"origin-b-boards".to_vec(),
            },
        )
        .unwrap();
        let board_b = [0xBBu8; 32];
        let sk_b = [0x22u8; 32];
        let _ = send_with_store(
            &mut store,
            origin_b.clone(),
            ChatDelegateRequestMsg::StoreSigningKey {
                board_key: board_b,
                signing_key_bytes: sk_b,
            },
        )
        .unwrap();

        // Origin A exports: gets ALL 5 KV keys + 1 signing key, ZERO of Origin B's data.
        let resp_a = send_with_store(
            &mut store,
            origin_a.clone(),
            ChatDelegateRequestMsg::ExportAllRequest,
        )
        .unwrap();
        let ChatDelegateResponseMsg::ExportAllResponse { entries, truncated } = resp_a else {
            panic!("Expected ExportAllResponse, got {resp_a:?}");
        };
        assert!(!truncated);
        assert_eq!(entries.len(), a_kv.len() + 1);

        for (k, v) in &a_kv {
            assert!(
                entries.contains(&(ChatDelegateKey(k.clone()), v.clone())),
                "missing key {:?}",
                String::from_utf8_lossy(k)
            );
        }
        let expected_sk_key = [SIGNING_KEY_EXPORT_PREFIX, &board_a[..]].concat();
        assert!(entries.contains(&(ChatDelegateKey(expected_sk_key), sk_a.to_vec())));
        // Cross-origin check: none of Origin B's values or signing keys leak to Origin A.
        assert!(!entries.iter().any(|(_, v)| v == b"origin-b-boards" || v == &sk_b));

        // Origin B exports: gets ONLY Origin B's 1 KV key + 1 signing key.
        let resp_b = send_with_store(
            &mut store,
            origin_b,
            ChatDelegateRequestMsg::ExportAllRequest,
        )
        .unwrap();
        let ChatDelegateResponseMsg::ExportAllResponse { entries, truncated } = resp_b else {
            panic!("Expected ExportAllResponse, got {resp_b:?}");
        };
        assert!(!truncated);
        assert_eq!(entries.len(), 2);
        assert!(entries.contains(&(
            ChatDelegateKey(b"boards_data".to_vec()),
            b"origin-b-boards".to_vec()
        )));
        let expected_sk_b_key = [SIGNING_KEY_EXPORT_PREFIX, &board_b[..]].concat();
        assert!(entries.contains(&(ChatDelegateKey(expected_sk_b_key), sk_b.to_vec())));
        assert!(!entries.iter().any(|(_, v)| v == b"origin-a-boards" || v == &sk_a));

        // Origin C (empty) exports: gets empty entries, not truncated.
        let resp_c = send_with_store(
            &mut store,
            origin_c,
            ChatDelegateRequestMsg::ExportAllRequest,
        )
        .unwrap();
        let ChatDelegateResponseMsg::ExportAllResponse { entries, truncated } = resp_c else {
            panic!("Expected ExportAllResponse, got {resp_c:?}");
        };
        assert!(!truncated);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_export_all_refuses_when_enumeration_hits_truncation_cap() {
        let mut store = MockSecretStore::default();
        let origin_raw = Origin([5u8; 32].to_vec());
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([5u8; 32])));

        // Seed HOST_ENUMERATION_CAP + 1 raw secrets under origin's data prefix.
        for i in 0..=HOST_ENUMERATION_CAP {
            let k = ChatDelegateKey(format!("k_{i}").into_bytes());
            let raw_key = create_origin_key(&origin_raw, &k);
            store.set_secret(&raw_key, b"v");
        }

        let resp = send_with_store(
            &mut store,
            origin,
            ChatDelegateRequestMsg::ExportAllRequest,
        )
        .unwrap();
        match resp {
            ChatDelegateResponseMsg::ExportAllResponse { entries, truncated } => {
                assert!(
                    truncated,
                    "expected truncated=true above HOST_ENUMERATION_CAP"
                );
                assert!(
                    entries.is_empty(),
                    "expected fail-closed empty entries when truncated"
                );
            }
            other => panic!("Expected ExportAllResponse, got {other:?}"),
        }
    }

    #[test]
    fn test_export_all_succeeds_at_full_capacity() {
        let mut store = MockSecretStore::default();
        let origin_raw = Origin([6u8; 32].to_vec());
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([6u8; 32])));

        // Fill KV store to exact MAX_INDEX_KEYS (4096) AND signing-key store to exact MAX_INDEX_KEYS (4096).
        let mut key_index = KeyIndex::default();
        for i in 0..MAX_INDEX_KEYS {
            let k = ChatDelegateKey(format!("kv_{i}").into_bytes());
            let raw_key = create_origin_key(&origin_raw, &k);
            store.set_secret(&raw_key, b"v");
            key_index.keys.push(k);
        }
        set_key_index(&mut store, &create_index_key(&origin_raw), &key_index).unwrap();

        let mut sk_index = SigningKeyIndex::default();
        for i in 0..MAX_INDEX_KEYS {
            let mut board = [0u8; 32];
            board[..4].copy_from_slice(&(i as u32).to_le_bytes());
            let raw_sk_key = create_signing_key_secret_key(&origin_raw, &board);
            store.set_secret(&raw_sk_key, &[0x33u8; 32]);
            sk_index.keys.push(board);
        }
        set_signing_key_index(
            &mut store,
            &create_signing_key_index_key(&origin_raw),
            &sk_index,
        )
        .unwrap();

        let resp = send_with_store(
            &mut store,
            origin,
            ChatDelegateRequestMsg::ExportAllRequest,
        )
        .unwrap();
        match resp {
            ChatDelegateResponseMsg::ExportAllResponse { entries, truncated } => {
                assert!(
                    !truncated,
                    "expected full-capacity export (MAX_INDEX_KEYS KV + MAX_INDEX_KEYS signing keys) to succeed"
                );
                assert_eq!(entries.len(), MAX_INDEX_KEYS * 2);
            }
            other => panic!("Expected ExportAllResponse, got {other:?}"),
        }
    }

    #[test]
    fn test_export_all_refuses_when_combined_keys_exceed_double_cap() {
        let mut store = MockSecretStore::default();
        let origin_raw = Origin([7u8; 32].to_vec());
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([7u8; 32])));

        // 4096 indexed KV keys + 1 distinct unindexed KV key in store (total listed_data_keys = 1 <= 4096,
        // key_index.len() = 4096 <= 4096, deduplicated kv_keys = 4097) + 4096 signing keys = 8193 > 8192.
        let mut key_index = KeyIndex::default();
        for i in 0..MAX_INDEX_KEYS {
            key_index
                .keys
                .push(ChatDelegateKey(format!("idx_{i}").into_bytes()));
        }
        set_key_index(&mut store, &create_index_key(&origin_raw), &key_index).unwrap();
        let unindexed = ChatDelegateKey(b"unindexed_extra".to_vec());
        store.set_secret(&create_origin_key(&origin_raw, &unindexed), b"extra");

        let mut sk_index = SigningKeyIndex::default();
        for i in 0..MAX_INDEX_KEYS {
            let mut board = [0u8; 32];
            board[..4].copy_from_slice(&(i as u32).to_le_bytes());
            sk_index.keys.push(board);
        }
        set_signing_key_index(
            &mut store,
            &create_signing_key_index_key(&origin_raw),
            &sk_index,
        )
        .unwrap();

        let resp = send_with_store(
            &mut store,
            origin,
            ChatDelegateRequestMsg::ExportAllRequest,
        )
        .unwrap();
        match resp {
            ChatDelegateResponseMsg::ExportAllResponse { entries, truncated } => {
                assert!(
                    truncated,
                    "expected truncated=true when combined keys exceed MAX_INDEX_KEYS * 2"
                );
                assert!(entries.is_empty());
            }
            other => panic!("Expected ExportAllResponse, got {other:?}"),
        }
    }

    #[test]
    fn test_wipe_on_drop_zeroizes_on_early_error_return() {
        fn early_err(buf: &mut [u8]) -> Result<(), ()> {
            let _guard = WipeOnDrop(buf);
            Err(())
        }
        let mut backing = vec![0xABu8; 32];
        assert!(early_err(&mut backing).is_err());
        assert_eq!(backing, vec![0u8; 32]);

        // Also verify StoreSigningKey returns an error cleanly when signing key index is corrupt.
        let mut store = MockSecretStore::default();
        let origin_raw = Origin([8u8; 32].to_vec());
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([8u8; 32])));
        store.set_secret(&create_signing_key_index_key(&origin_raw), &[0xFF, 0xFF]);
        let err = send_with_store(
            &mut store,
            origin,
            ChatDelegateRequestMsg::StoreSigningKey {
                board_key: [1u8; 32],
                signing_key_bytes: [0x99u8; 32],
            },
        );
        assert!(matches!(err, Err(DelegateError::Deser(_))));
    }

    #[test]
    fn test_signing_key_round_trip_and_origin_isolation() {
        use fora_core::crypto::{SIGNING_DOMAIN_BOARD, SIGNING_DOMAIN_SECTION};
        use freenet_crypto::{SignatureSet, VerifyingKeySet};

        let mut store = MockSecretStore::default();
        let origin_a = Some(MessageOrigin::WebApp(ContractInstanceId::new([10u8; 32])));
        let origin_b = Some(MessageOrigin::WebApp(ContractInstanceId::new([20u8; 32])));
        let board_key = [33u8; 32];
        let sk_bytes = [44u8; 32];
        let expected_sk = ForaSigningKey::from_bytes(&sk_bytes);
        let expected_id = expected_sk.key_set_id().to_bytes();
        let expected_vks = expected_sk.verifying_key();

        let _ = send_with_store(
            &mut store,
            origin_a.clone(),
            ChatDelegateRequestMsg::StoreSigningKey {
                board_key,
                signing_key_bytes: sk_bytes,
            },
        )
        .unwrap();

        // Origin A retrieves the canonical 3-algorithm VerifyingKeySet and KeySetId.
        let pk_resp = send_with_store(
            &mut store,
            origin_a.clone(),
            ChatDelegateRequestMsg::GetPublicKey { board_key },
        )
        .unwrap();
        match pk_resp {
            ChatDelegateResponseMsg::GetPublicKeyResponse {
                public_key: Some(pk),
                verifying_keys: Some(vks_bytes),
                ..
            } => {
                assert_eq!(pk, expected_id);
                let parsed_vks = VerifyingKeySet::from_bytes(&vks_bytes).unwrap();
                assert_eq!(parsed_vks, expected_vks);
            }
            other => panic!("Expected populated GetPublicKeyResponse, got {other:?}"),
        }

        // Legacy SignMessage signs under SIGNING_DOMAIN_BOARD with HYBRID_DEFAULT.
        let payload = b"board message".to_vec();
        let sign_resp = send_with_store(
            &mut store,
            origin_a.clone(),
            ChatDelegateRequestMsg::SignMessage {
                board_key,
                request_id: 7,
                message_bytes: payload.clone(),
            },
        )
        .unwrap();
        let ChatDelegateResponseMsg::SignResponse {
            signature: Ok(sig_bytes),
            ..
        } = sign_resp
        else {
            panic!("Expected Ok SignResponse, got {sign_resp:?}");
        };
        let sig = SignatureSet::from_bytes(&sig_bytes).unwrap();
        expected_vks
            .verify_exact(HYBRID_DEFAULT, SIGNING_DOMAIN_BOARD, &payload, &sig)
            .unwrap();
        // Domain separation: must fail under a different domain.
        assert!(expected_vks
            .verify_exact(HYBRID_DEFAULT, SIGNING_DOMAIN_SECTION, &payload, &sig)
            .is_err());

        // Generic SignRequest with custom domain and governance=false verifies under that domain.
        let custom_resp = send_with_store(
            &mut store,
            origin_a.clone(),
            ChatDelegateRequestMsg::SignRequest {
                board_key,
                request_id: 8,
                domain: SIGNING_DOMAIN_SECTION.to_vec(),
                governance: false,
                payload: payload.clone(),
            },
        )
        .unwrap();
        let ChatDelegateResponseMsg::SignResponse {
            signature: Ok(custom_sig_bytes),
            ..
        } = custom_resp
        else {
            panic!("Expected Ok custom SignResponse, got {custom_resp:?}");
        };
        let custom_sig = SignatureSet::from_bytes(&custom_sig_bytes).unwrap();
        expected_vks
            .verify_exact(HYBRID_DEFAULT, SIGNING_DOMAIN_SECTION, &payload, &custom_sig)
            .unwrap();

        // Governance SLH-DSA signing MUST be rejected in fora-delegate.
        let gov_resp = send_with_store(
            &mut store,
            origin_a,
            ChatDelegateRequestMsg::SignRequest {
                board_key,
                request_id: 9,
                domain: SIGNING_DOMAIN_BOARD.to_vec(),
                governance: true,
                payload: payload.clone(),
            },
        )
        .unwrap();
        match gov_resp {
            ChatDelegateResponseMsg::SignResponse {
                request_id: 9,
                signature: Err(msg),
                ..
            } => {
                assert!(
                    msg.contains("governance SLH-DSA signing must run in the browser UI"),
                    "unexpected governance error: {msg}"
                );
            }
            other => panic!("Expected governance Err SignResponse, got {other:?}"),
        }

        // Origin B cannot see or sign with Origin A's key.
        let pk_b = send_with_store(
            &mut store,
            origin_b.clone(),
            ChatDelegateRequestMsg::GetPublicKey { board_key },
        )
        .unwrap();
        assert!(matches!(
            pk_b,
            ChatDelegateResponseMsg::GetPublicKeyResponse {
                public_key: None,
                verifying_keys: None,
                ..
            }
        ));
        let sign_b = send_with_store(
            &mut store,
            origin_b,
            ChatDelegateRequestMsg::SignMessage {
                board_key,
                request_id: 10,
                message_bytes: payload,
            },
        )
        .unwrap();
        assert!(matches!(
            sign_b,
            ChatDelegateResponseMsg::SignResponse {
                signature: Err(_),
                ..
            }
        ));
    }

    #[test]
    fn store_request_rejects_reserved_signing_key_export_prefix() {
        let mut store = MockSecretStore::default();
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([55u8; 32])));
        let mut reserved_key = SIGNING_KEY_EXPORT_PREFIX.to_vec();
        reserved_key.extend_from_slice(&[7u8; 32]);

        let resp = send_with_store(
            &mut store,
            origin.clone(),
            ChatDelegateRequestMsg::StoreRequest {
                key: ChatDelegateKey(reserved_key.clone()),
                value: b"forged".to_vec(),
            },
        )
        .unwrap();

        match resp {
            ChatDelegateResponseMsg::StoreResponse {
                result: Err(msg),
                value_size,
                ..
            } => {
                assert_eq!(value_size, 0);
                assert!(msg.contains("signing_key:"), "unexpected error: {msg}");
            }
            other => panic!("Expected Err StoreResponse for reserved prefix, got {other:?}"),
        }

        let get_resp = send_with_store(
            &mut store,
            origin,
            ChatDelegateRequestMsg::GetRequest {
                key: ChatDelegateKey(reserved_key),
            },
        )
        .unwrap();
        assert!(matches!(
            get_resp,
            ChatDelegateResponseMsg::GetResponse { value: None, .. }
        ));
    }

    #[test]
    fn delete_request_validates_key_index_before_removing_secret() {
        let mut store = MockSecretStore::default();
        let origin = Some(MessageOrigin::WebApp(ContractInstanceId::new([66u8; 32])));
        let caller_origin = check_origin(origin.clone(), "test").unwrap();
        let key = ChatDelegateKey(b"user_secret".to_vec());

        let store_resp = send_with_store(
            &mut store,
            origin.clone(),
            ChatDelegateRequestMsg::StoreRequest {
                key: key.clone(),
                value: b"important-value".to_vec(),
            },
        )
        .unwrap();
        assert!(matches!(
            store_resp,
            ChatDelegateResponseMsg::StoreResponse { result: Ok(()), .. }
        ));

        // Corrupt the per-origin key index so `get_key_index` fails.
        let index_key = create_index_key(&caller_origin);
        store.set_secret(&index_key, b"\xff\xff\xff");

        let delete_res = send_with_store(
            &mut store,
            origin.clone(),
            ChatDelegateRequestMsg::DeleteRequest { key: key.clone() },
        );
        assert!(
            delete_res.is_err(),
            "corrupted key index must fail DeleteRequest"
        );

        // Secret must still exist because index validation ran BEFORE `remove_secret`.
        let get_resp = send_with_store(
            &mut store,
            origin,
            ChatDelegateRequestMsg::GetRequest { key },
        )
        .unwrap();
        match get_resp {
            ChatDelegateResponseMsg::GetResponse {
                value: Some(bytes), ..
            } => assert_eq!(bytes, b"important-value"),
            other => panic!("Expected preserved secret after failed delete, got {other:?}"),
        }
    }
}
