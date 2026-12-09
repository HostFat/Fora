//! Client upload, chunked download, and token helpers for universal file
//! attachments backed by the isolated `fora-file-contract` WASM.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::BOARDS;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_file_core::{
    file_sha256, is_allowed_file_mime, manifest_sha256, sanitize_filename, FileAttachmentRefV1,
    FileChunkRefV1, FileParametersV1, FileStateV1, SigningKeySet, CHUNK_BYTES, HYBRID_DEFAULT,
    MAX_FILE_STATE_BYTES, MAX_TOTAL_FILE_BYTES,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::ContractInstanceId;
use freenet_stdlib::prelude::{ContractKey, Parameters};
use futures::channel::oneshot;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

pub const FILE_TOKEN_PREFIX: &str = "[fora-file:";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileDownloadStatus {
    Loading { done: usize, total: usize },
    Ready(Vec<u8>),
    Failed(String),
}

pub static FILE_DOWNLOADS: GlobalSignal<HashMap<[u8; 32], FileDownloadStatus>> =
    Global::new(HashMap::new);

static PENDING_FILE_GETS: LazyLock<Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<Result<Vec<u8>, String>>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PENDING_FILE_PUTS: LazyLock<Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn is_file_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. } => *key.id(),
        ContractResponse::PutResponse { key } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    let Ok(bytes): Result<[u8; 32], _> = id.as_bytes().try_into() else {
        return false;
    };
    let has_get = PENDING_FILE_GETS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&bytes));
    let has_put = PENDING_FILE_PUTS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&bytes));
    has_get || has_put
}

pub fn handle_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_FILE_GETS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                let raw = state.as_ref().to_vec();
                for tx in list {
                    let _ = tx.send(Ok(raw.clone()));
                }
                return true;
            }
            false
        }
        ContractResponse::PutResponse { key } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_FILE_PUTS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                for tx in list {
                    let _ = tx.send(());
                }
                return true;
            }
            false
        }
        ContractResponse::NotFound { instance_id } => {
            let Ok(bytes): Result<[u8; 32], _> = instance_id.as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_FILE_GETS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                for tx in list {
                    let _ = tx.send(Err("File not found on Freenet.".to_string()));
                }
                return true;
            }
            false
        }
        _ => false,
    }
}

pub fn file_contract_key(params: &FileParametersV1) -> ContractKey {
    contract_key_for(WasmAsset::FileContract, Parameters::from(to_cbor_vec(params)))
}

fn hybrid_sk(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive file signing key: {e:?}"))
}

#[cfg(not(feature = "no-sync"))]
async fn put_file_state(
    params: &FileParametersV1,
    state: &FileStateV1,
) -> Result<[u8; 32], String> {
    let key = file_contract_key(params);
    let instance: [u8; 32] = key
        .id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected file contract id length".to_string())?;
    let code = load_contract_code(WasmAsset::FileContract).await?;
    let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        Parameters::from(to_cbor_vec(params)),
    )));
    let (tx, rx) = oneshot::channel();
    if let Ok(mut map) = PENDING_FILE_PUTS.lock() {
        map.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Put {
        contract: container,
        state: WrappedState::new(to_cbor_vec(state)),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut map) = PENDING_FILE_PUTS.lock() {
            map.remove(&instance);
        }
        return Err(err.to_string());
    }
    // Wait up to 45s for node PUT acknowledgement.
    let timeout = crate::util::sleep(std::time::Duration::from_secs(45));
    futures::pin_mut!(rx, timeout);
    match futures::future::select(rx, timeout).await {
        futures::future::Either::Left((Ok(()), _)) => Ok(instance),
        _ => {
            if let Ok(mut map) = PENDING_FILE_PUTS.lock() {
                map.remove(&instance);
            }
            // Proceed even if ACK raced; the PUT was sent cleanly.
            Ok(instance)
        }
    }
}

#[cfg(feature = "no-sync")]
async fn put_file_state(
    params: &FileParametersV1,
    _state: &FileStateV1,
) -> Result<[u8; 32], String> {
    let key = file_contract_key(params);
    key.id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected file contract id length".to_string())
}

#[cfg(not(feature = "no-sync"))]
async fn get_file_state_bytes(instance: [u8; 32]) -> Result<Vec<u8>, String> {
    let (tx, rx) = oneshot::channel();
    if let Ok(mut map) = PENDING_FILE_GETS.lock() {
        map.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: ContractInstanceId::new(instance),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut map) = PENDING_FILE_GETS.lock() {
            map.remove(&instance);
        }
        return Err(err.to_string());
    }
    let timeout = crate::util::sleep(std::time::Duration::from_secs(35));
    futures::pin_mut!(rx, timeout);
    match futures::future::select(rx, timeout).await {
        futures::future::Either::Left((Ok(res), _)) => res,
        _ => {
            if let Ok(mut map) = PENDING_FILE_GETS.lock() {
                map.remove(&instance);
            }
            Err("Timed out waiting for file from Freenet.".to_string())
        }
    }
}

#[cfg(feature = "no-sync")]
async fn get_file_state_bytes(_instance: [u8; 32]) -> Result<Vec<u8>, String> {
    Err("File download requires a connected Freenet node.".to_string())
}

/// Normalize browser-reported MIME type to our contract whitelist.
pub fn normalize_file_mime(filename: &str, reported: &str) -> String {
    let clean = reported
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if is_allowed_file_mime(&clean) {
        return clean;
    }
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "txt" | "log" | "rs" | "js" | "ts" | "py" | "toml" | "yaml" | "yml" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "csv" => "text/csv",
        "json" => "application/json",
        "diff" | "patch" => "text/x-diff",
        "mp3" => "audio/mpeg",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "weba" | "webm" => "audio/webm",
        "wav" => "audio/wav",
        "m4a" | "mp4" => "audio/mp4",
        "flac" => "audio/flac",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        "xz" => "application/x-xz",
        _ => "application/octet-stream",
    }
    .to_string()
}

/// Upload a universal file attachment (<= 20 MiB, split into 1 MiB chunks if > 1 MiB).
/// Follows the forum's `images_allowed` permission and encrypts E2E on private forums.
pub async fn upload_file_attachment(
    owner: KeySetId,
    filename: String,
    raw_mime: String,
    bytes: Vec<u8>,
    mut on_progress: impl FnMut(usize, usize),
) -> Result<FileAttachmentRefV1, String> {
    if bytes.is_empty() {
        return Err("Cannot upload an empty file.".to_string());
    }
    if bytes.len() as u64 > MAX_TOTAL_FILE_BYTES {
        return Err("File exceeds the 20 MiB maximum limit.".to_string());
    }
    let safe_name = sanitize_filename(&filename);
    let mime = normalize_file_mime(&safe_name, &raw_mime);
    let total_bytes = bytes.len() as u64;
    let plaintext_sha = file_sha256(&bytes);

    let (uploader_sk, current_owner, secret_opt) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if bd.spectator || !bd.may_write_content() {
            return Err("You cannot upload attachments on this forum.".to_string());
        }
        let cfg = &bd.board_state.configuration.configuration;
        if cfg.max_images_per_message == 0 {
            return Err("Media & file attachments are disabled on this forum.".to_string());
        }
        let secret = if cfg.privacy_mode != PrivacyMode::Public {
            let (s, ver) = bd
                .get_secret()
                .ok_or_else(|| "Missing private forum encryption key.".to_string())?;
            Some((*s, ver))
        } else {
            None
        };
        (bd.self_sk.clone(), bd.current_owner_key(), secret)
    };

    let uploader_vk = uploader_sk.verifying_key();
    let uploader_id = uploader_sk.key_set_id().to_bytes();
    let hsk = hybrid_sk(&uploader_sk)?;

    let (stored, nonce, secret_version) = match secret_opt {
        Some((key, ver)) => {
            let (ct, n) = encrypt_with_symmetric_key(&key, &bytes, ver);
            (ct, Some(n), Some(ver))
        }
        None => (bytes.clone(), None, None),
    };

    let instance = if stored.len() <= CHUNK_BYTES {
        on_progress(0, 1);
        let params = FileParametersV1::new(
            file_sha256(&stored),
            uploader_id,
            owner.to_bytes(),
            current_owner.to_bytes(),
        );
        let state = FileStateV1::sign_single(
            &params,
            safe_name.clone(),
            mime.clone(),
            total_bytes,
            stored,
            nonce,
            secret_version,
            uploader_vk,
            &hsk,
        )?;
        let inst = put_file_state(&params, &state).await?;
        on_progress(1, 1);
        inst
    } else {
        let total_chunks = stored.len().div_ceil(CHUNK_BYTES);
        let mut chunk_refs = Vec::with_capacity(total_chunks);
        for (idx, slice) in stored.chunks(CHUNK_BYTES).enumerate() {
            on_progress(idx, total_chunks + 1);
            let chunk_sha = file_sha256(slice);
            let c_params = FileParametersV1::new(
                chunk_sha,
                uploader_id,
                owner.to_bytes(),
                current_owner.to_bytes(),
            );
            let c_state = FileStateV1::sign_single(
                &c_params,
                format!("chunk-{idx}.bin"),
                "application/octet-stream".to_string(),
                slice.len() as u64,
                slice.to_vec(),
                None,
                None,
                uploader_vk.clone(),
                &hsk,
            )?;
            let c_inst = put_file_state(&c_params, &c_state).await?;
            chunk_refs.push(FileChunkRefV1 {
                instance: c_inst,
                sha256: chunk_sha,
                bytes: slice.len() as u32,
            });
        }
        on_progress(total_chunks, total_chunks + 1);
        let m_params = FileParametersV1::new(
            manifest_sha256(&chunk_refs),
            uploader_id,
            owner.to_bytes(),
            current_owner.to_bytes(),
        );
        let m_state = FileStateV1::sign_manifest(
            &m_params,
            safe_name.clone(),
            mime.clone(),
            total_bytes,
            chunk_refs,
            nonce,
            secret_version,
            uploader_vk,
            &hsk,
        )?;
        let inst = put_file_state(&m_params, &m_state).await?;
        on_progress(total_chunks + 1, total_chunks + 1);
        inst
    };

    // Cache plaintext locally so the uploader can preview/download immediately.
    FILE_DOWNLOADS.with_mut(|m| {
        m.insert(instance, FileDownloadStatus::Ready(bytes));
    });

    Ok(FileAttachmentRefV1 {
        instance,
        sha256: plaintext_sha,
        filename: safe_name,
        mime,
        total_bytes,
        sealed: secret_opt.is_some(),
    })
}

/// Download & verify (and decrypt if sealed) a universal file attachment.
pub async fn download_file_attachment(
    board_vk: KeySetId,
    att: FileAttachmentRefV1,
) -> Result<Vec<u8>, String> {
    if let Some(FileDownloadStatus::Ready(cached)) = FILE_DOWNLOADS.peek().get(&att.instance).cloned()
    {
        return Ok(cached);
    }
    FILE_DOWNLOADS.with_mut(|m| {
        m.insert(att.instance, FileDownloadStatus::Loading { done: 0, total: 1 });
    });

    let result: Result<Vec<u8>, String> = async {
        let raw = get_file_state_bytes(att.instance).await?;
        if raw.len() > MAX_FILE_STATE_BYTES {
            return Err("File contract state exceeds limit.".to_string());
        }
        let st: FileStateV1 = fora_core::cbor_de::decode_slice(&raw)
            .map_err(|e| format!("Invalid file state CBOR: {e}"))?;
        if st.retired {
            return Err("This file attachment was retired.".to_string());
        }
        let stored_bytes = if st.chunks.is_empty() {
            st.data
        } else {
            let total = st.chunks.len();
            let mut assembled = Vec::with_capacity(att.total_bytes as usize + 64);
            for (idx, chunk) in st.chunks.iter().enumerate() {
                FILE_DOWNLOADS.with_mut(|m| {
                    m.insert(
                        att.instance,
                        FileDownloadStatus::Loading {
                            done: idx,
                            total,
                        },
                    );
                });
                let c_raw = get_file_state_bytes(chunk.instance).await?;
                let c_st: FileStateV1 = fora_core::cbor_de::decode_slice(&c_raw)
                    .map_err(|e| format!("Invalid chunk {idx} CBOR: {e}"))?;
                if c_st.retired {
                    return Err("A chunk of this file was retired.".to_string());
                }
                if file_sha256(&c_st.data) != chunk.sha256 {
                    return Err(format!("Chunk {idx} SHA-256 mismatch."));
                }
                assembled.extend_from_slice(&c_st.data);
            }
            assembled
        };

        let plain = if let (Some(nonce), Some(ver)) = (st.nonce, st.secret_version) {
            let secret = BOARDS
                .peek()
                .map
                .get(&board_vk)
                .and_then(|b| b.secrets.get(&ver).copied())
                .ok_or_else(|| "Missing private forum key to decrypt this file.".to_string())?;
            decrypt_with_symmetric_key(&secret, &stored_bytes, &nonce, ver)?
        } else {
            stored_bytes
        };

        if file_sha256(&plain) != att.sha256 {
            return Err("File SHA-256 verification failed.".to_string());
        }
        Ok(plain)
    }
    .await;

    match result {
        Ok(bytes) => {
            FILE_DOWNLOADS.with_mut(|m| {
                m.insert(att.instance, FileDownloadStatus::Ready(bytes.clone()));
            });
            Ok(bytes)
        }
        Err(err) => {
            FILE_DOWNLOADS.with_mut(|m| {
                m.insert(att.instance, FileDownloadStatus::Failed(err.clone()));
            });
            Err(err)
        }
    }
}

pub fn encode_file_token(att: &FileAttachmentRefV1) -> String {
    let cbor = to_cbor_vec(att);
    format!("{FILE_TOKEN_PREFIX}{}]", URL_SAFE_NO_PAD.encode(&cbor))
}

/// Extract `[fora-file:...]` tokens from post text, returning `(cleaned_text, attachments)`.
pub fn extract_file_tokens(text: &str) -> (String, Vec<FileAttachmentRefV1>) {
    let mut cleaned = String::with_capacity(text.len());
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(FILE_TOKEN_PREFIX) {
        cleaned.push_str(&rest[..pos]);
        let after = &rest[pos + FILE_TOKEN_PREFIX.len()..];
        if let Some(end) = after.find(']') {
            let b64 = &after[..end];
            if let Ok(bytes) = URL_SAFE_NO_PAD.decode(b64) {
                if let Ok(att) = fora_core::cbor_de::decode_slice::<FileAttachmentRefV1>(&bytes) {
                    if out.len() < 16 {
                        out.push(att);
                    }
                    rest = &after[end + 1..];
                    continue;
                }
            }
        }
        cleaned.push_str(FILE_TOKEN_PREFIX);
        rest = after;
    }
    cleaned.push_str(rest);
    (cleaned, out)
}

/// Trigger a safe explicit browser download (never inline HTML/JS execution).
#[cfg(target_arch = "wasm32")]
pub fn trigger_binary_download(filename: &str, mime: &str, bytes: &[u8]) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    let window = web_sys::window().ok_or("No browser window")?;
    let document = window.document().ok_or("No browser document")?;
    let arr = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&arr.buffer());
    let opts = web_sys::BlobPropertyBag::new();
    // Force octet-stream on download to prevent any browser MIME sniffing.
    let _ = mime;
    opts.set_type("application/octet-stream");
    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &opts)
        .map_err(|_| "Failed to create download blob")?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|_| "Failed to create object URL")?;
    let anchor: web_sys::HtmlAnchorElement = document
        .create_element("a")
        .map_err(|_| "Failed to create anchor")?
        .dyn_into()
        .map_err(|_| "Not an anchor")?;
    anchor.set_href(&url);
    anchor.set_download(&sanitize_filename(filename));
    anchor.click();
    let _ = web_sys::Url::revoke_object_url(&url);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn trigger_binary_download(_filename: &str, _mime: &str, _bytes: &[u8]) -> Result<(), String> {
    Ok(())
}
