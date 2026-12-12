//! Client upload, chunked download, and Owner/Safety-Mod physical retirement
//! helpers for the shared isolated `fora-media-v2-contract` WASM.
//!
//! Used natively by Imageboards (images + WebM/MP4/OGV/MOV up to 20 MiB in
//! 1 MiB chunks) and reusable by Forums without altering legacy `fora-blob`
//! or `fora-file-contract` WASM hashes.

#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_media_v2_core::{
    identity_key_set_id, is_allowed_media_v2_mime, manifest_sha256, media_sha256,
    sanitize_filename, DirectRetirementRole, MediaChunkRefV2, MediaParametersV2, MediaRefV2,
    MediaStateV2, SafetyModDelegationV1, SigningKeySet, CHUNK_BYTES, MAX_MEDIA_STATE_BYTES,
    MAX_TOTAL_MEDIA_BYTES,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractWasmAPIVersion, UpdateData, WrappedContract,
    WrappedState,
};
use freenet_stdlib::prelude::{ContractKey, Parameters};
use futures::channel::oneshot;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediaV2DownloadStatus {
    Loading { done: usize, total: usize },
    Ready(Vec<u8>),
    Retired,
    Failed { message: String, not_found: bool },
}

pub static MEDIA_V2_DOWNLOADS: GlobalSignal<HashMap<[u8; 32], MediaV2DownloadStatus>> =
    Global::new(HashMap::new);

/// Live human-readable upload status shown in Imageboard composers while chunks
/// are being confirmed on Freenet (cleared once upload finishes or fails).
pub static MEDIA_V2_UPLOAD_STATUS: GlobalSignal<Option<String>> = Global::new(|| None);

static PENDING_MEDIA_GETS: LazyLock<
    Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<Result<Vec<u8>, String>>>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));
static PENDING_MEDIA_PUTS: LazyLock<
    Mutex<HashMap<[u8; 32], Vec<oneshot::Sender<Result<(), String>>>>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Surface Freenet `ClientError` strings immediately to any pending Media v2 GET or PUT waiter.
pub fn fail_pending_by_error(err_str: &str) -> bool {
    let mut matched = false;
    let not_found = err_str.to_ascii_lowercase().contains("not found");
    if let Ok(mut map) = PENDING_MEDIA_GETS.lock() {
        let keys: Vec<[u8; 32]> = map
            .keys()
            .copied()
            .filter(|k| err_str.contains(&bs58::encode(k).into_string()))
            .collect();
        for k in keys {
            if let Some(waiters) = map.remove(&k) {
                matched = true;
                let msg = if not_found {
                    "__NOT_FOUND__".to_string()
                } else {
                    format!("Freenet error fetching media: {err_str}")
                };
                for tx in waiters {
                    let _ = tx.send(Err(msg.clone()));
                }
            }
        }
    }
    if let Ok(mut map) = PENDING_MEDIA_PUTS.lock() {
        let keys: Vec<[u8; 32]> = map
            .keys()
            .copied()
            .filter(|k| err_str.contains(&bs58::encode(k).into_string()))
            .collect();
        for k in keys {
            if let Some(waiters) = map.remove(&k) {
                matched = true;
                for tx in waiters {
                    let _ = tx.send(Err(format!("Freenet rejected media upload: {err_str}")));
                }
            }
        }
    }
    matched
}

pub fn is_media_v2_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. } => *key.id(),
        ContractResponse::PutResponse { key } => *key.id(),
        ContractResponse::UpdateResponse { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    let Ok(bytes): Result<[u8; 32], _> = id.as_bytes().try_into() else {
        return false;
    };
    let has_get = PENDING_MEDIA_GETS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&bytes));
    let has_put = PENDING_MEDIA_PUTS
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
            let waiters = PENDING_MEDIA_GETS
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
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            let Ok(bytes): Result<[u8; 32], _> = key.id().as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_MEDIA_PUTS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                for tx in list {
                    let _ = tx.send(Ok(()));
                }
                return true;
            }
            false
        }
        ContractResponse::NotFound { instance_id } => {
            let Ok(bytes): Result<[u8; 32], _> = instance_id.as_bytes().try_into() else {
                return false;
            };
            let waiters = PENDING_MEDIA_GETS
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&bytes));
            if let Some(list) = waiters {
                for tx in list {
                    let _ = tx.send(Err("__NOT_FOUND__".to_string()));
                }
                return true;
            }
            false
        }
        _ => false,
    }
}

pub fn media_v2_contract_key(params: &MediaParametersV2) -> ContractKey {
    contract_key_for(
        WasmAsset::MediaV2Contract,
        Parameters::from(to_cbor_vec(params)),
    )
}

#[cfg(not(feature = "no-sync"))]
async fn put_media_state(
    params: &MediaParametersV2,
    state: &MediaStateV2,
) -> Result<[u8; 32], String> {
    let key = media_v2_contract_key(params);
    let instance: [u8; 32] = key
        .id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected media-v2 contract id length".to_string())?;
    let code = load_contract_code(WasmAsset::MediaV2Contract).await?;
    let params_bytes = to_cbor_vec(params);
    let state_bytes = to_cbor_vec(state);

    // Require REAL Freenet PutResponse confirmation (up to 2 attempts per chunk).
    // Never swallow timeouts or errors — prevents publishing posts with broken media!
    let mut last_err = String::new();
    for attempt in 0u8..2 {
        let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code.clone(),
            Parameters::from(params_bytes.clone()),
        )));
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = PENDING_MEDIA_PUTS.lock() {
            map.entry(instance).or_default().push(tx);
        }
        let req = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::new(state_bytes.clone()),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        });
        if let Err(err) = send_client_request(req).await {
            if let Ok(mut map) = PENDING_MEDIA_PUTS.lock() {
                map.remove(&instance);
            }
            last_err = err.to_string();
        } else {
            let timeout = crate::util::sleep(std::time::Duration::from_secs(45));
            futures::pin_mut!(rx, timeout);
            match futures::future::select(rx, timeout).await {
                futures::future::Either::Left((Ok(Ok(())), _)) => return Ok(instance),
                futures::future::Either::Left((Ok(Err(err)), _)) => {
                    last_err = err;
                }
                _ => {
                    if let Ok(mut map) = PENDING_MEDIA_PUTS.lock() {
                        map.remove(&instance);
                    }
                    last_err =
                        "Timed out waiting for Freenet confirmation of media upload.".to_string();
                }
            }
        }
        if attempt == 0 {
            crate::util::sleep(std::time::Duration::from_millis(800)).await;
        }
    }
    Err(last_err)
}

#[cfg(feature = "no-sync")]
async fn put_media_state(
    params: &MediaParametersV2,
    _state: &MediaStateV2,
) -> Result<[u8; 32], String> {
    let key = media_v2_contract_key(params);
    key.id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected media-v2 contract id length".to_string())
}

#[cfg(not(feature = "no-sync"))]
async fn update_media_state(
    params: &MediaParametersV2,
    state: &MediaStateV2,
) -> Result<(), String> {
    let key = media_v2_contract_key(params);
    let instance: [u8; 32] = key
        .id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected media-v2 contract id length".to_string())?;
    let (tx, rx) = oneshot::channel();
    if let Ok(mut map) = PENDING_MEDIA_PUTS.lock() {
        map.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Update {
        key,
        data: UpdateData::State(to_cbor_vec(state).into()),
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut map) = PENDING_MEDIA_PUTS.lock() {
            map.remove(&instance);
        }
        return Err(err.to_string());
    }
    let timeout = crate::util::sleep(std::time::Duration::from_secs(30));
    futures::pin_mut!(rx, timeout);
    let _ = futures::future::select(rx, timeout).await;
    if let Ok(mut map) = PENDING_MEDIA_PUTS.lock() {
        map.remove(&instance);
    }
    Ok(())
}

#[cfg(feature = "no-sync")]
async fn update_media_state(
    _params: &MediaParametersV2,
    _state: &MediaStateV2,
) -> Result<(), String> {
    Ok(())
}

#[cfg(not(feature = "no-sync"))]
async fn get_media_state_bytes(instance: [u8; 32]) -> Result<Vec<u8>, String> {
    let (tx, rx) = oneshot::channel();
    if let Ok(mut map) = PENDING_MEDIA_GETS.lock() {
        map.entry(instance).or_default().push(tx);
    }
    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: ContractInstanceId::new(instance),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    });
    if let Err(err) = send_client_request(req).await {
        if let Ok(mut map) = PENDING_MEDIA_GETS.lock() {
            map.remove(&instance);
        }
        return Err(err.to_string());
    }
    let timeout = crate::util::sleep(std::time::Duration::from_secs(35));
    futures::pin_mut!(rx, timeout);
    match futures::future::select(rx, timeout).await {
        futures::future::Either::Left((Ok(res), _)) => res,
        _ => {
            if let Ok(mut map) = PENDING_MEDIA_GETS.lock() {
                map.remove(&instance);
            }
            Err("Timed out waiting for media from Freenet.".to_string())
        }
    }
}

#[cfg(feature = "no-sync")]
async fn get_media_state_bytes(_instance: [u8; 32]) -> Result<Vec<u8>, String> {
    Err("Media download requires a connected Freenet node.".to_string())
}

/// Upload an image or HTML5 video to `fora-media-v2-contract` (up to 20 MiB in 1 MiB chunks).
/// Strictly waits for real Freenet `PutResponse` confirmation for every chunk + manifest
/// before returning `Ok`, updating `MEDIA_V2_UPLOAD_STATUS` along the way.
#[allow(clippy::too_many_arguments)]
pub async fn upload_media_v2(
    owner_founding: [u8; 32],
    owner_current: [u8; 32],
    uploader_sk: &SigningKeySet,
    filename: String,
    mime: String,
    width: u32,
    height: u32,
    nsfw: bool,
    thumb_webp: Option<Vec<u8>>,
    bytes: Vec<u8>,
    mut on_progress: impl FnMut(usize, usize),
) -> Result<MediaRefV2, String> {
    if bytes.is_empty() {
        return Err("Cannot upload an empty media file.".to_string());
    }
    if bytes.len() as u64 > MAX_TOTAL_MEDIA_BYTES {
        return Err("Media file exceeds the 20 MiB maximum limit.".to_string());
    }
    if !is_allowed_media_v2_mime(&mime) {
        return Err(format!("Unsupported media-v2 MIME type: {mime}"));
    }
    let safe_thumb = thumb_webp.filter(|t| fora_media_v2_core::is_valid_webp_thumb(t));
    let safe_name = sanitize_filename(&filename);
    let total_bytes = bytes.len() as u64;
    let plaintext_sha = media_sha256(&bytes);
    let uploader_vk = uploader_sk.verifying_keys();
    let uploader_id = identity_key_set_id(&uploader_vk);

    let upload_res: Result<[u8; 32], String> = async {
        if bytes.len() <= CHUNK_BYTES {
            on_progress(0, 1);
            *MEDIA_V2_UPLOAD_STATUS.write() = Some("Uploading media to Freenet (1/1)…".to_string());
            let params =
                MediaParametersV2::new(plaintext_sha, uploader_id, owner_founding, owner_current);
            let state = MediaStateV2::sign_single(
                &params,
                safe_name.clone(),
                mime.clone(),
                width,
                height,
                total_bytes,
                bytes.clone(),
                None,
                None,
                uploader_vk,
                uploader_sk,
            )?;
            let inst = put_media_state(&params, &state).await?;
            on_progress(1, 1);
            Ok(inst)
        } else {
            let total_chunks = bytes.len().div_ceil(CHUNK_BYTES);
            let total_steps = total_chunks + 1;
            let mut chunk_refs = Vec::with_capacity(total_chunks);
            for (idx, slice) in bytes.chunks(CHUNK_BYTES).enumerate() {
                on_progress(idx, total_steps);
                *MEDIA_V2_UPLOAD_STATUS.write() = Some(format!(
                    "Uploading media chunk {}/{} to Freenet…",
                    idx + 1,
                    total_chunks
                ));
                let chunk_sha = media_sha256(slice);
                let c_params =
                    MediaParametersV2::new(chunk_sha, uploader_id, owner_founding, owner_current);
                let c_state = MediaStateV2::sign_single(
                    &c_params,
                    format!("chunk-{idx}.bin"),
                    "application/octet-stream".to_string(),
                    0,
                    0,
                    slice.len() as u64,
                    slice.to_vec(),
                    None,
                    None,
                    uploader_vk.clone(),
                    uploader_sk,
                )?;
                let c_inst = put_media_state(&c_params, &c_state)
                    .await
                    .map_err(|e| format!("Chunk {}/{total_chunks} failed: {e}", idx + 1))?;
                chunk_refs.push(MediaChunkRefV2 {
                    instance: c_inst,
                    sha256: chunk_sha,
                    bytes: slice.len() as u32,
                });
            }
            on_progress(total_chunks, total_steps);
            *MEDIA_V2_UPLOAD_STATUS.write() =
                Some(format!("Confirming media manifest ({total_chunks}/{total_chunks} chunks)…"));
            let m_params = MediaParametersV2::new(
                manifest_sha256(&chunk_refs),
                uploader_id,
                owner_founding,
                owner_current,
            );
            let m_state = MediaStateV2::sign_manifest(
                &m_params,
                safe_name.clone(),
                mime.clone(),
                width,
                height,
                total_bytes,
                chunk_refs,
                None,
                None,
                uploader_vk,
                uploader_sk,
            )?;
            let inst = put_media_state(&m_params, &m_state)
                .await
                .map_err(|e| format!("Media manifest failed: {e}"))?;
            on_progress(total_steps, total_steps);
            Ok(inst)
        }
    }
    .await;

    *MEDIA_V2_UPLOAD_STATUS.write() = None;
    let instance = upload_res?;

    MEDIA_V2_DOWNLOADS.with_mut(|m| {
        m.insert(instance, MediaV2DownloadStatus::Ready(bytes));
    });

    Ok(MediaRefV2 {
        instance,
        sha256: plaintext_sha,
        filename: safe_name,
        mime,
        width,
        height,
        total_bytes,
        sealed: false,
        nsfw,
        thumb_webp: safe_thumb,
    })
}

/// Author self-repair / re-seed: verify that `bytes` matches `expected_ref.sha256`
/// byte-for-byte, then re-PUT all chunks + manifest using `uploader_sk` to the EXACT
/// same deterministic contract `instance` ID so the existing post heals for everyone!
pub async fn repair_media_v2_from_bytes(
    expected_ref: &MediaRefV2,
    owner_founding: [u8; 32],
    owner_current: [u8; 32],
    uploader_sk: &SigningKeySet,
    bytes: Vec<u8>,
) -> Result<(), String> {
    let actual_sha = media_sha256(&bytes);
    if actual_sha != expected_ref.sha256 {
        return Err(
            "Selected file does not match this post's SHA-256 hash. Please select the exact original file."
                .to_string(),
        );
    }
    let uploaded = upload_media_v2(
        owner_founding,
        owner_current,
        uploader_sk,
        expected_ref.filename.clone(),
        expected_ref.mime.clone(),
        expected_ref.width,
        expected_ref.height,
        expected_ref.nsfw,
        expected_ref.thumb_webp.clone(),
        bytes,
        |_, _| {},
    )
    .await?;
    if uploaded.instance != expected_ref.instance {
        return Err(
            "Re-uploaded contract ID did not match the original post reference (different author key)."
                .to_string(),
        );
    }
    Ok(())
}

/// Download and SHA-256 verify a Media v2 blob (single or chunked manifest).
pub async fn download_media_v2(media_ref: &MediaRefV2) -> Result<Vec<u8>, String> {
    if let Some(MediaV2DownloadStatus::Ready(cached)) =
        MEDIA_V2_DOWNLOADS.peek().get(&media_ref.instance).cloned()
    {
        return Ok(cached);
    }
    MEDIA_V2_DOWNLOADS.with_mut(|m| {
        m.insert(
            media_ref.instance,
            MediaV2DownloadStatus::Loading { done: 0, total: 1 },
        );
    });

    let result: Result<Vec<u8>, String> = async {
        let raw = get_media_state_bytes(media_ref.instance).await?;
        if raw.len() > MAX_MEDIA_STATE_BYTES {
            return Err("Media v2 contract state exceeds limit.".to_string());
        }
        let st: MediaStateV2 = fora_core::cbor_de::decode_slice(&raw)
            .map_err(|e| format!("Invalid media-v2 CBOR: {e}"))?;
        if st.retired {
            return Err("__RETIRED__".to_string());
        }
        let assembled = if st.chunks.is_empty() {
            st.data
        } else {
            let total = st.chunks.len();
            let mut buf = Vec::with_capacity(media_ref.total_bytes as usize + 64);
            for (idx, chunk) in st.chunks.iter().enumerate() {
                MEDIA_V2_DOWNLOADS.with_mut(|m| {
                    m.insert(
                        media_ref.instance,
                        MediaV2DownloadStatus::Loading { done: idx, total },
                    );
                });
                let c_raw = get_media_state_bytes(chunk.instance).await?;
                let c_st: MediaStateV2 = fora_core::cbor_de::decode_slice(&c_raw)
                    .map_err(|e| format!("Invalid chunk {idx} CBOR: {e}"))?;
                if c_st.retired {
                    return Err("__RETIRED__".to_string());
                }
                if media_sha256(&c_st.data) != chunk.sha256 {
                    return Err(format!("Chunk {idx} SHA-256 mismatch."));
                }
                buf.extend_from_slice(&c_st.data);
            }
            buf
        };
        if media_sha256(&assembled) != media_ref.sha256 {
            return Err("Media v2 SHA-256 verification failed.".to_string());
        }
        Ok(assembled)
    }
    .await;

    match result {
        Ok(bytes) => {
            MEDIA_V2_DOWNLOADS.with_mut(|m| {
                m.insert(media_ref.instance, MediaV2DownloadStatus::Ready(bytes.clone()));
            });
            Ok(bytes)
        }
        Err(err) if err == "__RETIRED__" => {
            MEDIA_V2_DOWNLOADS.with_mut(|m| {
                m.insert(media_ref.instance, MediaV2DownloadStatus::Retired);
            });
            Err("This media was physically retired by board moderation.".to_string())
        }
        Err(err) if err == "__NOT_FOUND__" => {
            let msg = "Media not found on Freenet peers (incomplete upload or peers offline)."
                .to_string();
            MEDIA_V2_DOWNLOADS.with_mut(|m| {
                m.insert(
                    media_ref.instance,
                    MediaV2DownloadStatus::Failed {
                        message: msg.clone(),
                        not_found: true,
                    },
                );
            });
            Err(msg)
        }
        Err(err) => {
            let not_found = err.to_ascii_lowercase().contains("not found");
            MEDIA_V2_DOWNLOADS.with_mut(|m| {
                m.insert(
                    media_ref.instance,
                    MediaV2DownloadStatus::Failed {
                        message: err.clone(),
                        not_found,
                    },
                );
            });
            Err(err)
        }
    }
}

/// Physically retire a Media v2 contract on Freenet (strips all bytes permanently).
/// - If `delegation` is `None`: signs directly as `OwnerFounding`.
/// - If `delegation` is `Some(del)` with `quorum_required == 1`: signs as a delegated Safety Mod!
pub async fn retire_media_v2_physical(
    media_ref: &MediaRefV2,
    owner_founding: [u8; 32],
    signer_sk: &SigningKeySet,
    delegation: Option<SafetyModDelegationV1>,
) -> Result<(), String> {
    let raw = get_media_state_bytes(media_ref.instance).await?;
    let st: MediaStateV2 =
        fora_core::cbor_de::decode_slice(&raw).map_err(|e| format!("Decode media-v2: {e}"))?;
    if st.retired {
        MEDIA_V2_DOWNLOADS.with_mut(|m| {
            m.insert(media_ref.instance, MediaV2DownloadStatus::Retired);
        });
        return Ok(());
    }
    let signer_vk = signer_sk.verifying_keys();
    let retire_one = |params: &MediaParametersV2| -> Result<MediaStateV2, String> {
        if let Some(del) = delegation.clone() {
            let att =
                MediaStateV2::sign_safety_mod_attestation(params, del.clone(), signer_vk.clone(), signer_sk)?;
            MediaStateV2::from_delegated_retirements(params, del.payload.quorum_required, vec![att])
        } else {
            MediaStateV2::sign_direct_retired(
                params,
                DirectRetirementRole::OwnerFounding,
                signer_vk.clone(),
                signer_sk,
            )
        }
    };

    // Retire chunks first (if manifest) so chunk bytes are also wiped from Freenet.
    for chunk in &st.chunks {
        let c_params = MediaParametersV2::new(
            chunk.sha256,
            st.uploader,
            owner_founding,
            owner_founding,
        );
        let c_ret = retire_one(&c_params)?;
        let _ = update_media_state(&c_params, &c_ret).await;
    }

    let root_sha = if st.chunks.is_empty() {
        media_ref.sha256
    } else {
        manifest_sha256(&st.chunks)
    };
    let params = MediaParametersV2::new(root_sha, st.uploader, owner_founding, owner_founding);
    let ret_state = retire_one(&params)?;
    update_media_state(&params, &ret_state).await?;

    MEDIA_V2_DOWNLOADS.with_mut(|m| {
        m.insert(media_ref.instance, MediaV2DownloadStatus::Retired);
    });
    Ok(())
}

/// Physically retire a Media v2 attachment (all chunks + manifest/direct blob)
/// using the original anonymous uploader's ephemeral signing key (`DirectRetirementRole::Uploader`).
pub async fn retire_media_v2_as_uploader(
    media_ref: &MediaRefV2,
    owner_founding: [u8; 32],
    uploader_sk: &SigningKeySet,
) -> Result<(), String> {
    let raw = get_media_state_bytes(media_ref.instance).await?;
    let st: MediaStateV2 =
        fora_core::cbor_de::decode_slice(&raw).map_err(|e| format!("Decode media-v2: {e}"))?;
    if st.retired {
        MEDIA_V2_DOWNLOADS.with_mut(|m| {
            m.insert(media_ref.instance, MediaV2DownloadStatus::Retired);
        });
        return Ok(());
    }
    let uploader_vk = uploader_sk.verifying_keys();
    if identity_key_set_id(&uploader_vk) != st.uploader {
        return Err("Signer is not the original uploader of this media.".to_string());
    }
    for chunk in &st.chunks {
        let c_params = MediaParametersV2::new(
            chunk.sha256,
            st.uploader,
            owner_founding,
            owner_founding,
        );
        let c_ret = MediaStateV2::sign_direct_retired(
            &c_params,
            DirectRetirementRole::Uploader,
            uploader_vk.clone(),
            uploader_sk,
        )?;
        let _ = update_media_state(&c_params, &c_ret).await;
    }
    let root_sha = if st.chunks.is_empty() {
        media_ref.sha256
    } else {
        manifest_sha256(&st.chunks)
    };
    let params = MediaParametersV2::new(root_sha, st.uploader, owner_founding, owner_founding);
    let ret_state = MediaStateV2::sign_direct_retired(
        &params,
        DirectRetirementRole::Uploader,
        uploader_vk,
        uploader_sk,
    )?;
    update_media_state(&params, &ret_state).await?;

    MEDIA_V2_DOWNLOADS.with_mut(|m| {
        m.insert(media_ref.instance, MediaV2DownloadStatus::Retired);
    });
    Ok(())
}

#[cfg(target_arch = "wasm32")]
pub fn media_v2_object_url(bytes: &[u8], mime: &str) -> Option<String> {
    if !is_allowed_media_v2_mime(mime) || mime == "application/octet-stream" {
        return None;
    }
    let arr = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&arr.buffer());
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type(mime);
    let blob = web_sys::Blob::new_with_buffer_source_sequence_and_options(&parts, &opts).ok()?;
    web_sys::Url::create_object_url_with_blob(&blob).ok()
}

#[cfg(not(target_arch = "wasm32"))]
pub fn media_v2_object_url(_bytes: &[u8], _mime: &str) -> Option<String> {
    None
}
