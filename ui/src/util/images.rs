//! Upload and fetch of image blobs.
//!
//! Each image is its own contract. The client puts the bytes as a blob state,
//! then records only the instance id and the hash in the message. Downloads
//! are on demand and verified against the hash in the message.

use fora_core::sort::CompactSort;
use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::to_cbor_vec;
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use fora_blob_core::{
    manifest_sha256, BlobParametersV1, BlobStateV1, ChunkRef, RetirementRole, SigningKeySet,
    CHUNK_BYTES, HYBRID_DEFAULT, MAX_CHUNKS,
};
use fora_core::crypto::{ForaSigningKey, KeySetId};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract, WrappedState,
};
use futures::channel::oneshot;
use futures::future::{select, Either};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

/// State of one on-demand image download.
#[derive(Clone, Debug, PartialEq)]
pub enum ImageStatus {
    Loading,
    Ready(Vec<u8>),
    Failed(String),
}

/// Images requested by the views, keyed by contract instance id.
#[derive(Clone, Debug)]
pub struct ImageFetch {
    pub expected: [u8; 32],
    pub status: ImageStatus,
}

pub static IMAGES: GlobalSignal<HashMap<[u8; 32], ImageFetch>> = Global::new(HashMap::new);

/// Profile preference: load images without asking in every discussion.
pub static AUTO_LOAD_IMAGES: GlobalSignal<bool> = Global::new(|| false);

/// Per-topic choice, which overrides the profile preference in both directions.
pub static AUTO_LOAD_TOPICS: GlobalSignal<HashMap<String, bool>> = Global::new(HashMap::new);

/// Resolved auto-load value for the topic currently on screen. Views set it;
/// the attachments read it so a toggle reaches images already rendered.
pub static AUTO_LOAD_CURRENT: GlobalSignal<bool> = Global::new(|| false);

/// True when image auto-load is forced ON by the global profile preference or
/// by the active forum's per-forum setting (Model A: forum/global ON always wins).
pub fn auto_load_enforced_by_forum_or_global() -> bool {
    *AUTO_LOAD_IMAGES.read()
        || crate::components::app::CURRENT_BOARD
            .read()
            .owner_key
            .is_some_and(crate::components::app::auto_load_images_enabled_for_board)
}

/// Whether the images of `topic` should open without a click.
pub fn auto_load_for(topic: &str) -> bool {
    if auto_load_enforced_by_forum_or_global() {
        return true;
    }
    AUTO_LOAD_TOPICS.read().get(topic).copied().unwrap_or(false)
}

pub fn image_sha256(bytes: &[u8]) -> [u8; 32] {
    fora_blob_core::sha256(bytes)
}

/// Normalize and allowlist safe non-scriptable raster image MIME types.
/// Rejects active document types such as `image/svg+xml` or `text/html` that
/// would execute scripts if opened via a same-origin `blob:` URL.
pub fn safe_raster_mime(mime: &str) -> Option<&'static str> {
    let base = mime.split(';').next()?.trim().to_ascii_lowercase();
    match base.as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/webp" => Some("image/webp"),
        "image/gif" => Some("image/gif"),
        "image/avif" => Some("image/avif"),
        _ => None,
    }
}

/// Object URL for image bytes. The caller revokes it when the image changes.
pub fn image_object_url(bytes: &[u8], mime: &str) -> Option<String> {
    let safe_mime = safe_raster_mime(mime)?;
    let array = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&array.buffer());
    let options = web_sys::BlobPropertyBag::new();
    options.set_type(safe_mime);
    let blob = web_sys::Blob::new_with_buffer_source_sequence_and_options(&parts, &options).ok()?;
    web_sys::Url::create_object_url_with_blob(&blob).ok()
}

/// Prepared images already uploaded in this page session, keyed by
/// `(plaintext_sha, uploader_vk, owner_founding, owner_current)` so unsealed
/// uploads are never reused across different boards or identities.
type UploadCacheKey = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);
type UploadedImageMap = HashMap<UploadCacheKey, ([u8; 32], u32)>;
type PendingBlobPutMap = HashMap<[u8; 32], Vec<oneshot::Sender<()>>>;
type PendingBlobGetMap = HashMap<[u8; 32], Vec<oneshot::Sender<Result<Vec<u8>, String>>>>;

static UPLOADED_IMAGES: LazyLock<Mutex<UploadedImageMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Blob contracts whose PUT the node has not acknowledged yet. Multiple
/// concurrent transfers for the same content-addressed instance share the key
/// so every waiter is notified rather than cancelling earlier waiters.
static PENDING_BLOB_PUTS: LazyLock<Mutex<PendingBlobPutMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Blob states one or more chunk assemblers or callers are waiting for.
static PENDING_BLOB_GETS: LazyLock<Mutex<PendingBlobGetMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Manifests currently assembling chunks so the top-level `request_image`
/// timeout does not fail an in-progress multi-chunk download.
static CHUNK_LOADS_IN_FLIGHT: LazyLock<Mutex<HashSet<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

struct ChunkLoadGuard([u8; 32]);

impl Drop for ChunkLoadGuard {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = CHUNK_LOADS_IN_FLIGHT.lock() {
            in_flight.remove(&self.0);
        }
    }
}

/// Complete all waiting uploads when the node acknowledges a PUT. Returns true
/// when the contract belonged to an image upload.
pub fn complete_blob_put(instance: &[u8; 32]) -> bool {
    let senders = PENDING_BLOB_PUTS
        .lock()
        .ok()
        .and_then(|mut waiting| waiting.remove(instance));
    match senders {
        Some(senders) if !senders.is_empty() => {
            for sender in senders {
                let _ = sender.send(());
            }
            true
        }
        _ => false,
    }
}

pub fn blob_parameters(
    sha256: [u8; 32],
    uploader: &ForaSigningKey,
    owner_founding: KeySetId,
    owner_current: KeySetId,
) -> BlobParametersV1 {
    BlobParametersV1::new(
        sha256,
        uploader.key_set_id().to_bytes(),
        owner_founding.to_bytes(),
        owner_current.to_bytes(),
    )
}

pub fn blob_contract_key(parameters: &BlobParametersV1) -> ContractKey {
    let params = Parameters::from(to_cbor_vec(parameters));
    contract_key_for(WasmAsset::BlobContract, params)
}

/// One uploaded blob's bytes, kept by the caller for renewal.
#[derive(Clone)]
pub struct BlobCopy {
    pub parameters: Vec<u8>,
    pub state: Vec<u8>,
    /// Chunk copies of a manifest.
    pub chunks: Vec<BlobCopy>,
}

pub struct ImageUploadPayload {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub width: u32,
    pub height: u32,
}

/// Upload one image and return its contract instance id and hash.
///
/// The caller stores the returned id in the message; the bytes stay in their
/// own contract. A payload larger than one chunk is split and the returned id
/// points to its manifest. With `secret`, the payload is sealed with the board
/// or section key before it leaves the client.
pub async fn upload_image(
    payload: ImageUploadPayload,
    uploader: &ForaSigningKey,
    owner_founding: KeySetId,
    owner_current: KeySetId,
    secret: Option<([u8; 32], u32)>,
    progress: Option<&dyn Fn(usize, usize)>,
) -> Result<([u8; 32], [u8; 32], u32, Option<BlobCopy>), String> {
    let ImageUploadPayload {
        bytes,
        mime,
        width,
        height,
    } = payload;
    let plaintext_sha = image_sha256(&bytes);
    let cache_key: UploadCacheKey = (
        plaintext_sha,
        uploader.key_set_id().to_bytes(),
        owner_founding.to_bytes(),
        owner_current.to_bytes(),
    );
    let uploader_keys = uploader.verifying_key();
    let uploader_hybrid_sk = SigningKeySet::from_seed(uploader.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive blob uploader signing key: {e}"))?;
    let size = bytes.len() as u32;
    // The same file attached twice on the same board reuses the contract from this session.
    if secret.is_none() {
        if let Some((instance, size)) = UPLOADED_IMAGES
            .lock()
            .ok()
            .and_then(|uploaded| uploaded.get(&cache_key).copied())
        {
            return Ok((instance, plaintext_sha, size, None));
        }
    }
    let (stored, nonce, secret_version) = match secret {
        Some((key, version)) => {
            let (ciphertext, nonce) = encrypt_with_symmetric_key(&key, &bytes, version);
            (ciphertext, Some(nonce), Some(version))
        }
        None => (bytes, None, None),
    };

    if stored.len() <= CHUNK_BYTES {
        let parameters = blob_parameters(
            image_sha256(&stored),
            uploader,
            owner_founding,
            owner_current,
        );
        let mut state = BlobStateV1::live(&parameters, mime, width, height, stored);
        if let (Some(nonce), Some(version)) = (nonce, secret_version) {
            state = state.sealed(nonce, version);
        }
        let state = state.sign_live_with_keys(&parameters, uploader_keys, &uploader_hybrid_sk)?;
        state.validate(&parameters)?;
        // Unsealed content is content-addressed: if the node already has it,
        // skip the PUT. Sealed ciphertext differs on every upload.
        if secret.is_none() {
            let instance: [u8; 32] = blob_contract_key(&parameters)
                .id()
                .as_bytes()
                .try_into()
                .map_err(|_| "Unexpected contract id length".to_string())?;
            if let Ok(existing) = fetch_blob_state(instance).await {
                if let Ok(blob) = fora_core::cbor_de::decode_slice::<BlobStateV1>(&existing[..]) {
                    if !blob.retired
                        && blob.data.len() == state.data.len()
                        && image_sha256(&blob.data) == parameters.sha256
                    {
                        info!("Image blob {instance:?} already on the node");
                        if let Some(progress) = progress {
                            progress(size as usize, size as usize);
                        }
                        remember_upload(secret, cache_key, instance, size);
                        return Ok((instance, plaintext_sha, size, None));
                    }
                }
            }
        }
        let copy = BlobCopy {
            parameters: to_cbor_vec(&parameters),
            state: to_cbor_vec(&state),
            chunks: Vec::new(),
        };
        if let Some(progress) = progress {
            progress(0, size as usize);
        }
        let instance = put_blob_with_retry(&parameters, &state).await?;
        if let Some(progress) = progress {
            progress(size as usize, size as usize);
        }
        info!("Uploaded image blob {instance:?} ({} bytes)", state.stored_len());
        remember_upload(secret, cache_key, instance, size);
        return Ok((instance, plaintext_sha, size, Some(copy)));
    }

    let pieces: Vec<&[u8]> = stored.chunks(CHUNK_BYTES).collect();
    if pieces.len() > MAX_CHUNKS {
        return Err(format!(
            "The image needs {} chunks, the limit is {}",
            pieces.len(),
            MAX_CHUNKS
        ));
    }

    // A repeat upload of the same unsealed file has the same manifest key.
    // Read the small manifest first: when it is already there, every chunk is
    // there too, and nothing is uploaded again.
    if secret.is_none() {
        let mut refs: Vec<ChunkRef> = Vec::with_capacity(pieces.len());
        for piece in &pieces {
            let chunk_sha = image_sha256(piece);
            let parameters =
                blob_parameters(chunk_sha, uploader, owner_founding, owner_current);
            let instance: [u8; 32] = blob_contract_key(&parameters)
                .id()
                .as_bytes()
                .try_into()
                .map_err(|_| "Unexpected contract id length".to_string())?;
            refs.push(ChunkRef {
                instance,
                sha256: chunk_sha,
                bytes: piece.len() as u32,
            });
        }
        let manifest_parameters = blob_parameters(
            manifest_sha256(&refs),
            uploader,
            owner_founding,
            owner_current,
        );
        let manifest_instance: [u8; 32] = blob_contract_key(&manifest_parameters)
            .id()
            .as_bytes()
            .try_into()
            .map_err(|_| "Unexpected contract id length".to_string())?;
        if let Ok(state) = fetch_blob_state(manifest_instance).await {
            if let Ok(blob) = fora_core::cbor_de::decode_slice::<BlobStateV1>(&state[..]) {
                if !blob.retired && blob.is_manifest() && blob.chunks == refs {
                    if let Some(progress) = progress {
                        progress(size as usize, size as usize);
                    }
                    remember_upload(secret, cache_key, manifest_instance, size);
                    return Ok((manifest_instance, plaintext_sha, size, None));
                }
            }
        }
    }
    // Three PUTs in flight at a time: the socket write is serialized, the
    // confirmation waits overlap. Order inside each batch is preserved.
    let mut chunks = Vec::with_capacity(pieces.len());
    let mut chunk_copies = Vec::with_capacity(pieces.len());
    let mut confirmed = 0usize;
    let total_bytes = stored.len();
    for batch in pieces.chunks(3) {
        let mut in_flight = Vec::new();
        for piece in batch {
            let piece = *piece;
            let chunk_sha = image_sha256(piece);
            let parameters =
                blob_parameters(chunk_sha, uploader, owner_founding, owner_current);
            let state = BlobStateV1::live(
                &parameters,
                mime.clone(),
                width,
                height,
                piece.to_vec(),
            )
            .sign_live_with_keys(&parameters, uploader_keys.clone(), &uploader_hybrid_sk)?;
            state.validate(&parameters)?;
            let (instance, receiver) = send_blob_with_retry(&parameters, &state).await?;
            in_flight.push((
                ChunkRef {
                    instance,
                    sha256: chunk_sha,
                    bytes: piece.len() as u32,
                },
                receiver,
                parameters,
                state,
            ));
        }
        for (chunk, receiver, parameters, state) in in_flight {
            if let Err(first_err) = await_blob_ack(chunk.instance, receiver).await {
                warn!(
                    "Image chunk {:?} ACK failed ({first_err}); retrying upload",
                    chunk.instance
                );
                put_blob_with_retry(&parameters, &state).await?;
            }
            info!(
                "Uploaded image blob {:?} ({} bytes)",
                chunk.instance, chunk.bytes
            );
            confirmed += chunk.bytes as usize;
            if let Some(progress) = progress {
                progress(confirmed.min(total_bytes), total_bytes);
            }
            let copy = BlobCopy {
                parameters: to_cbor_vec(&parameters),
                state: to_cbor_vec(&state),
                chunks: Vec::new(),
            };
            chunks.push(chunk);
            chunk_copies.push(copy);
        }
    }

    let parameters = blob_parameters(
        manifest_sha256(&chunks),
        uploader,
        owner_founding,
        owner_current,
    );
    let mut state = BlobStateV1::manifest(&parameters, mime, width, height, chunks);
    if let (Some(nonce), Some(version)) = (nonce, secret_version) {
        state = state.sealed(nonce, version);
    }
    let state = state.sign_live_with_keys(&parameters, uploader_keys, &uploader_hybrid_sk)?;
    state.validate(&parameters)?;
    let copy = BlobCopy {
        parameters: to_cbor_vec(&parameters),
        state: to_cbor_vec(&state),
        chunks: chunk_copies,
    };
    let instance = put_blob_with_retry(&parameters, &state).await?;
    if let Some(progress) = progress {
        progress(total_bytes, total_bytes);
    }
    info!("Uploaded image manifest {instance:?}");
    remember_upload(secret, cache_key, instance, size);
    Ok((instance, plaintext_sha, size, Some(copy)))
}

fn remember_upload(
    secret: Option<([u8; 32], u32)>,
    cache_key: UploadCacheKey,
    instance: [u8; 32],
    size: u32,
) {
    if secret.is_some() {
        return;
    }
    if let Ok(mut uploaded) = UPLOADED_IMAGES.lock() {
        uploaded.insert(cache_key, (instance, size));
    }
}

/// PUT + ACK with two retries and short backoff. Retries both transient send
/// errors and lost/timed-out node acknowledgements.
async fn put_blob_with_retry(
    parameters: &BlobParametersV1,
    state: &BlobStateV1,
) -> Result<[u8; 32], String> {
    let mut delay = Duration::from_secs(1);
    let mut last = String::new();
    for attempt in 0..3 {
        match send_blob_with_retry(parameters, state).await {
            Ok((instance, receiver)) => match await_blob_ack(instance, receiver).await {
                Ok(()) => return Ok(instance),
                Err(error) => {
                    last = error;
                }
            },
            Err(error) => {
                last = error;
            }
        }
        if attempt < 2 {
            crate::util::sleep(delay).await;
            delay *= 2;
        }
    }
    Err(last)
}

async fn send_blob_with_retry(
    parameters: &BlobParametersV1,
    state: &BlobStateV1,
) -> Result<([u8; 32], oneshot::Receiver<()>), String> {
    let mut delay = Duration::from_secs(1);
    let mut last = String::new();
    for attempt in 0..3 {
        match send_blob(parameters, state).await {
            Ok(sent) => return Ok(sent),
            Err(error) => {
                last = error;
                if attempt < 2 {
                    crate::util::sleep(delay).await;
                    delay *= 2;
                }
            }
        }
    }
    Err(last)
}

/// PUT a stored blob exactly as it was uploaded, used by the renewal task.
pub async fn put_raw_blob(parameters: &[u8], state: &[u8]) -> Result<(), String> {
    let params = Parameters::from(parameters.to_vec());
    let key = contract_key_for(WasmAsset::BlobContract, params.clone());
    let instance: [u8; 32] = key
        .id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected contract id length".to_string())?;
    let code = load_contract_code(WasmAsset::BlobContract).await?;
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        params,
    )));
    let request = ContractRequest::Put {
        contract,
        state: WrappedState::new(state.to_vec()),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    };

    let (acknowledged, wait_for_node) = oneshot::channel();
    if let Ok(mut waiting) = PENDING_BLOB_PUTS.lock() {
        waiting.entry(instance).or_default().push(acknowledged);
    }
    if let Err(error) =
        crate::components::app::send_client_request(ClientRequest::ContractOp(request)).await
    {
        drop(wait_for_node);
        prune_blob_put(&instance);
        return Err(error.to_string());
    }
    await_blob_ack(instance, wait_for_node).await
}

/// Send the PUT but do not wait for the node. The lock is held only for the
/// socket write, so several chunks can be in flight at once.
async fn send_blob(
    parameters: &BlobParametersV1,
    state: &BlobStateV1,
) -> Result<([u8; 32], oneshot::Receiver<()>), String> {
    let key = blob_contract_key(parameters);
    let instance: [u8; 32] = key
        .id()
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected contract id length".to_string())?;

    let code = load_contract_code(WasmAsset::BlobContract).await?;
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        Parameters::from(to_cbor_vec(parameters)),
    )));
    let request = ContractRequest::Put {
        contract,
        state: WrappedState::new(to_cbor_vec(state)),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    };

    let (acknowledged, wait_for_node) = oneshot::channel();
    if let Ok(mut waiting) = PENDING_BLOB_PUTS.lock() {
        waiting.entry(instance).or_default().push(acknowledged);
    }

    if let Err(error) =
        crate::components::app::send_client_request(ClientRequest::ContractOp(request)).await
    {
        drop(wait_for_node);
        prune_blob_put(&instance);
        return Err(error.to_string());
    }
    Ok((instance, wait_for_node))
}

async fn await_blob_ack(
    instance: [u8; 32],
    wait_for_node: oneshot::Receiver<()>,
) -> Result<(), String> {
    // A busy or high-latency node can take a while to compile and store a new
    // blob contract; the queue keeps the upload if this window passes.
    let timeout = Box::pin(crate::util::sleep(Duration::from_secs(90)));
    match select(wait_for_node, timeout).await {
        Either::Left((Ok(()), _)) => Ok(()),
        Either::Left((Err(_), _)) => {
            prune_blob_put(&instance);
            Err("The upload was cancelled".to_string())
        }
        Either::Right((_, wait_for_node)) => {
            drop(wait_for_node);
            prune_blob_put(&instance);
            Err(
                "The node did not confirm the image; it stays in the queue for the next try"
                    .to_string(),
            )
        }
    }
}

fn prune_blob_put(instance: &[u8; 32]) {
    if let Ok(mut waiting) = PENDING_BLOB_PUTS.lock() {
        if let Some(senders) = waiting.get_mut(instance) {
            senders.retain(|tx| !tx.is_canceled());
            if senders.is_empty() {
                waiting.remove(instance);
            }
        }
    }
}

/// Whether this device refuses an image hash. The list lives in the board
/// store, so it does not depend on any board adopting the same rule.
pub fn is_hash_blocked(hash: &[u8; 32]) -> bool {
    BOARDS
        .read()
        .blocked_image_hashes
        .iter()
        .any(|blocked| blocked == hash)
}

fn is_hash_blocked_peek(hash: &[u8; 32]) -> bool {
    BOARDS
        .peek()
        .blocked_image_hashes
        .iter()
        .any(|blocked| blocked == hash)
}

/// Add a hash to the device denylist and persist it.
pub fn block_hash(hash: [u8; 32]) {
    let already = is_hash_blocked_peek(&hash);
    if !already {
        BOARDS.with_mut(|boards| boards.blocked_image_hashes.push(hash));
    }
    crate::util::safe_spawn_local(async {
        if let Err(error) = crate::components::app::chat_delegate::save_boards_to_delegate().await
        {
            warn!("Could not persist the blocked image hash: {error}");
        }
    });
}

/// Add a hash to the device denylist and hide that image now.
pub fn block_image(instance: [u8; 32], hash: [u8; 32]) {
    block_hash(hash);
    IMAGES.with_mut(|images| {
        images.insert(
            instance,
            ImageFetch {
                expected: hash,
                status: ImageStatus::Failed("blocked on this device".to_string()),
            },
        );
    });
}

/// Ask for an image, unless it is already cached or being fetched.
pub fn request_image(instance: [u8; 32], expected_sha256: [u8; 32]) {
    if is_hash_blocked_peek(&expected_sha256) {
        fail_image(instance, "blocked on this device".to_string());
        return;
    }
    {
        let images = IMAGES.peek();
        if let Some(existing) = images.get(&instance) {
            if matches!(existing.status, ImageStatus::Loading | ImageStatus::Ready(_)) {
                return;
            }
        }
    }
    IMAGES.with_mut(|images| {
        images.insert(
            instance,
            ImageFetch {
                expected: expected_sha256,
                status: ImageStatus::Loading,
            },
        );
    });

    let request = ContractRequest::Get {
        key: ContractInstanceId::new(instance),
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    };
    crate::util::safe_spawn_local(async move {
        if let Err(error) =
            crate::components::app::send_client_request(ClientRequest::ContractOp(request)).await
        {
            fail_image(instance, error.to_string());
            return;
        }
        // Recover from dropped or not-found GET responses so the placeholder
        // transitions out of `Loading` and lets the user retry instead of
        // spinning forever.
        crate::util::sleep(Duration::from_secs(25)).await;
        let assembling_chunks = CHUNK_LOADS_IN_FLIGHT
            .lock()
            .map(|in_flight| in_flight.contains(&instance))
            .unwrap_or(false);
        if assembling_chunks {
            return;
        }
        let still_loading = IMAGES
            .peek()
            .get(&instance)
            .is_some_and(|entry| matches!(entry.status, ImageStatus::Loading));
        if still_loading {
            fail_image(
                instance,
                "The image did not respond in time. Click to retry.".to_string(),
            );
        }
    });
}

/// Called from the GET response handler for every response whose instance id
/// is a pending image.
pub fn handle_image_response(instance: [u8; 32], state: &[u8]) -> bool {
    // A chunk or manifest fetched by one or more callers: hand the raw state
    // to every waiter.
    if let Some(senders) = PENDING_BLOB_GETS
        .lock()
        .ok()
        .and_then(|mut waiting| waiting.remove(&instance))
    {
        let mut delivered = false;
        for sender in senders {
            if sender.send(Ok(state.to_vec())).is_ok() {
                delivered = true;
            }
        }
        if delivered {
            let also_loading_view = IMAGES
                .peek()
                .get(&instance)
                .is_some_and(|entry| matches!(entry.status, ImageStatus::Loading));
            if !also_loading_view {
                return true;
            }
        }
    }

    let expected = {
        let images = IMAGES.peek();
        match images.get(&instance) {
            Some(entry) => entry.expected,
            None => return false,
        }
    };

    let mut blob = match fora_core::cbor_de::decode_slice::<BlobStateV1>(state) {
        Ok(blob) => blob,
        Err(error) => {
            fail_image(instance, error.to_string());
            return true;
        }
    };
    if blob.retired {
        fail_image(instance, "retired".to_string());
        return true;
    }
    if let Some(chunks) = resolve_manifest_chunks(&blob) {
        if !blob.is_manifest() {
            blob.chunks = chunks;
            blob.data.clear();
        }
        start_chunk_load(instance, expected, blob);
        return true;
    }
    let actual_public = if blob.nonce.is_none() {
        Some(image_sha256(&blob.data))
    } else {
        None
    };
    let data_len = blob.data.len();
    let status = payload_status(blob.data, blob.nonce, blob.secret_version, expected);
    if matches!(&status, ImageStatus::Failed(reason) if reason == "hash mismatch") {
        dioxus::logger::tracing::warn!(
            "Image hash mismatch for {:?}: expected {:?}, actual {:?}, data_len={}, sealed={}",
            instance,
            expected,
            actual_public,
            data_len,
            blob.nonce.is_some()
        );
    }
    set_image_status(instance, status);
    true
}

const MAX_IMAGE_CACHE_BYTES: usize = 48 * 1024 * 1024;
const MAX_IMAGE_CACHE_ENTRIES: usize = 64;

static IMAGE_CACHE_ORDER: LazyLock<Mutex<std::collections::VecDeque<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(std::collections::VecDeque::new()));

fn set_image_status(instance: [u8; 32], status: ImageStatus) {
    let is_ready = matches!(status, ImageStatus::Ready(_));
    IMAGES.with_mut(|images| {
        if let Some(entry) = images.get_mut(&instance) {
            entry.status = status;
        }
        if is_ready {
            if let Ok(mut order) = IMAGE_CACHE_ORDER.lock() {
                order.retain(|id| *id != instance);
                order.push_back(instance);
                let mut total_bytes: usize = images
                    .values()
                    .map(|fetch| match &fetch.status {
                        ImageStatus::Ready(bytes) => bytes.len(),
                        _ => 0,
                    })
                    .sum();
                while (total_bytes > MAX_IMAGE_CACHE_BYTES || order.len() > MAX_IMAGE_CACHE_ENTRIES)
                    && order.len() > 1
                {
                    let Some(oldest) = order.pop_front() else {
                        break;
                    };
                    if let Some(removed) = images.remove(&oldest) {
                        if let ImageStatus::Ready(bytes) = removed.status {
                            total_bytes = total_bytes.saturating_sub(bytes.len());
                        }
                    }
                }
            }
        }
    });
}

/// Decrypt when sealed, then verify the hash of the plaintext.
fn payload_status(
    mut data: Vec<u8>,
    nonce: Option<[u8; 12]>,
    version: Option<u32>,
    expected: [u8; 32],
) -> ImageStatus {
    if let Some(nonce) = nonce {
        match unlock(&data, &nonce, version) {
            Ok(plain) => data = plain,
            Err(error) => return ImageStatus::Failed(error),
        }
    }
    if image_sha256(&data) != expected {
        return ImageStatus::Failed("hash mismatch".to_string());
    }
    if is_hash_blocked_peek(&expected) {
        return ImageStatus::Failed("blocked on this device".to_string());
    }
    ImageStatus::Ready(data)
}

/// Try the board and section secrets the client holds; the hash check in the
/// caller confirms the right one.
fn unlock(data: &[u8], nonce: &[u8; 12], version: Option<u32>) -> Result<Vec<u8>, String> {
    let candidates = candidate_secrets();
    unlock_with_candidates(data, nonce, version, &candidates)
}

/// Try decrypting sealed image bytes against candidate `(secret, version)` pairs,
/// preferring exact `secret_version` matches first so historical secrets work
/// cleanly alongside rotated current secrets.
pub(crate) fn unlock_with_candidates(
    data: &[u8],
    nonce: &[u8; 12],
    version: Option<u32>,
    candidates: &[([u8; 32], u32)],
) -> Result<Vec<u8>, String> {
    if let Some(target_version) = version {
        // 1. Exact version matches first (current or historical secrets).
        for (key, candidate_version) in candidates {
            if *candidate_version == target_version {
                if let Ok(plain) = decrypt_with_symmetric_key(key, data, nonce, target_version) {
                    return Ok(plain);
                }
            }
        }
        // 2. Remaining candidate keys tried with the blob's recorded version.
        for (key, candidate_version) in candidates {
            if *candidate_version != target_version {
                if let Ok(plain) = decrypt_with_symmetric_key(key, data, nonce, target_version) {
                    return Ok(plain);
                }
            }
        }
        // 3. Fallback: remaining candidate keys tried with their own version.
        for (key, candidate_version) in candidates {
            if *candidate_version != target_version {
                if let Ok(plain) =
                    decrypt_with_symmetric_key(key, data, nonce, *candidate_version)
                {
                    return Ok(plain);
                }
            }
        }
    } else {
        for (key, candidate_version) in candidates {
            if let Ok(plain) = decrypt_with_symmetric_key(key, data, nonce, *candidate_version) {
                return Ok(plain);
            }
        }
    }
    Err("the key for this private image is not available".to_string())
}

fn candidate_secrets() -> Vec<([u8; 32], u32)> {
    let current_key = CURRENT_BOARD.peek().owner_key;
    let boards = BOARDS.peek();
    let mut out = Vec::new();
    let mut seen: HashSet<([u8; 32], u32)> = HashSet::new();
    if let Some(key) = current_key {
        if let Some(board) = boards.map.get(&key) {
            for candidate in board.image_secret_candidates() {
                if seen.insert(candidate) {
                    out.push(candidate);
                }
            }
        }
    }
    for (key, board) in &boards.map {
        if current_key == Some(*key) {
            continue;
        }
        for candidate in board.image_secret_candidates() {
            if seen.insert(candidate) {
                out.push(candidate);
            }
        }
    }
    out
}

/// Fetch the manifest's chunks one by one, verify each piece, then reassemble,
/// decrypt and verify the whole image.
fn start_chunk_load(instance: [u8; 32], expected: [u8; 32], manifest: BlobStateV1) {
    if manifest.chunks.is_empty() || manifest.chunks.len() > MAX_CHUNKS {
        fail_image(
            instance,
            format!("invalid chunk count ({})", manifest.chunks.len()),
        );
        return;
    }
    let mut declared_total: usize = 0;
    for chunk in &manifest.chunks {
        if chunk.bytes == 0 || chunk.bytes as usize > CHUNK_BYTES {
            fail_image(instance, "invalid chunk size in manifest".to_string());
            return;
        }
        declared_total = declared_total.saturating_add(chunk.bytes as usize);
    }
    if declared_total > MAX_CHUNKS.saturating_mul(CHUNK_BYTES) {
        fail_image(instance, "manifest exceeds maximum image size".to_string());
        return;
    }

    if let Ok(mut in_flight) = CHUNK_LOADS_IN_FLIGHT.lock() {
        in_flight.insert(instance);
    }

    crate::util::safe_spawn_local(async move {
        let _guard = ChunkLoadGuard(instance);
        let mut all = Vec::with_capacity(declared_total);
        // Three chunk downloads in flight at a time.
        for batch in manifest.chunks.chunks(3) {
            let futures = batch.iter().map(|chunk| async move {
                let state = fetch_blob_state(chunk.instance).await?;
                Ok::<(&ChunkRef, Vec<u8>), String>((chunk, state))
            });
            for result in futures::future::join_all(futures).await {
                let (chunk, state) = match result {
                    Ok(pair) => pair,
                    Err(error) => {
                        fail_image(instance, error);
                        return;
                    }
                };
                match fora_core::cbor_de::decode_slice::<BlobStateV1>(&state[..]) {
                    Ok(blob) if blob.retired => {
                        fail_image(instance, "a chunk was retired".to_string());
                        return;
                    }
                    Ok(blob)
                        if blob.data.len() as u32 != chunk.bytes
                            || image_sha256(&blob.data) != chunk.sha256 =>
                    {
                        fail_image(instance, "a chunk does not match its hash".to_string());
                        return;
                    }
                    Ok(blob) => all.extend(blob.data),
                    Err(error) => {
                        fail_image(instance, error.to_string());
                        return;
                    }
                }
            }
        }
        let status = payload_status(all, manifest.nonce, manifest.secret_version, expected);
        set_image_status(instance, status);
    });
}

/// GET one blob state and wait for its response.
async fn fetch_blob_state(instance: [u8; 32]) -> Result<Vec<u8>, String> {
    let (sender, receiver) = oneshot::channel();
    if let Ok(mut waiting) = PENDING_BLOB_GETS.lock() {
        waiting.entry(instance).or_default().push(sender);
    }

    {
        let request = ContractRequest::Get {
            key: ContractInstanceId::new(instance),
            return_contract_code: false,
            subscribe: false,
            blocking_subscribe: false,
        };
        if let Err(error) =
            crate::components::app::send_client_request(ClientRequest::ContractOp(request)).await
        {
            drop(receiver);
            prune_blob_get(instance);
            return Err(error.to_string());
        }
    }

    let timeout = Box::pin(crate::util::sleep(Duration::from_secs(20)));
    match select(receiver, timeout).await {
        Either::Left((Ok(Ok(state)), _)) => Ok(state),
        Either::Left((Ok(Err(error)), _)) => Err(error),
        Either::Left((Err(_), _)) => {
            prune_blob_get(instance);
            Err("The download was cancelled".to_string())
        }
        Either::Right((_, receiver)) => {
            drop(receiver);
            prune_blob_get(instance);
            Err("The node did not answer the chunk request".to_string())
        }
    }
}

fn fail_pending_blob_gets_not_found(contract_id_str: &str) -> bool {
    let removed = PENDING_BLOB_GETS.lock().ok().map(|mut waiting| {
        let matching_ids: Vec<[u8; 32]> = waiting
            .keys()
            .copied()
            .filter(|id| ContractInstanceId::new(*id).to_string() == contract_id_str)
            .collect();
        let mut senders = Vec::new();
        for id in &matching_ids {
            if let Some(list) = waiting.remove(id) {
                senders.extend(list);
            }
        }
        (!matching_ids.is_empty(), senders)
    });
    match removed {
        Some((matched, senders)) => {
            for sender in senders {
                let _ = sender.send(Err("not found".to_string()));
            }
            matched
        }
        None => false,
    }
}

/// Fail any pending blob GET waiters and `Loading` view entries matching
/// `contract_id_str` when the node reports the contract is not found.
/// Returns `true` if any pending blob GET or loading image matched.
pub fn fail_blob_not_found(contract_id_str: &str) -> bool {
    let mut matched = fail_pending_blob_gets_not_found(contract_id_str);
    let matching_loading: Vec<[u8; 32]> = IMAGES
        .peek()
        .iter()
        .filter(|(id, entry)| {
            matches!(entry.status, ImageStatus::Loading)
                && ContractInstanceId::new(**id).to_string() == contract_id_str
        })
        .map(|(id, _)| *id)
        .collect();
    if !matching_loading.is_empty() {
        matched = true;
        for id in matching_loading {
            fail_image(id, "not found".to_string());
        }
    }
    matched
}

fn prune_blob_get(instance: [u8; 32]) {
    if let Ok(mut waiting) = PENDING_BLOB_GETS.lock() {
        if let Some(senders) = waiting.get_mut(&instance) {
            senders.retain(|tx| !tx.is_canceled());
            if senders.is_empty() {
                waiting.remove(&instance);
            }
        }
    }
}

fn fail_image(instance: [u8; 32], reason: String) {
    warn!("Image {instance:?} unavailable: {reason}");
    IMAGES.with_mut(|images| {
        if let Some(entry) = images.get_mut(&instance) {
            entry.status = ImageStatus::Failed(reason.clone());
        } else {
            // The image was never fetched in this session: keep a failed entry
            // so the placeholder shows the reason right away.
            images.insert(
                instance,
                ImageFetch {
                    expected: [0u8; 32],
                    status: ImageStatus::Failed(reason.clone()),
                },
            );
        }
    });
}

/// Retire the blob itself, for its uploader or a board owner. The contract
/// verifies the signer against its parameters; the board record is a separate
/// lever that follows the live admin list.
pub async fn retire_in_contract(instance: [u8; 32]) -> Result<(), String> {
    let state_bytes = fetch_blob_state(instance).await?;
    let state = fora_core::cbor_de::decode_slice::<BlobStateV1>(&state_bytes[..])
        .map_err(|error| error.to_string())?;
    if state.retired {
        fail_image(instance, "retired".to_string());
        return Ok(());
    }
    let content = if state.is_manifest() {
        manifest_sha256(&state.chunks)
    } else {
        image_sha256(&state.data)
    };

    let (signing_key, role, params) = resolve_retirement_signer(
        ContractInstanceId::new(instance),
        content,
        &state.uploader,
    )?;

    let signer_keys = signing_key.verifying_key();
    let signer_hybrid_sk = SigningKeySet::from_seed(signing_key.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive blob retirement signing key: {e}"))?;
    let retired = BlobStateV1::retired_by(
        &params,
        signer_keys.clone(),
        &signer_hybrid_sk,
        role,
    )?;
    send_retirement(instance, &retired).await?;

    // A manifest leaves its chunks reachable by key; the same owner keys are
    // in every chunk's parameters, so retire them too (including when a legacy
    // manifest was type-confused into `data`).
    if let Some(chunks) = resolve_manifest_chunks(&state) {
        for chunk in &chunks {
            let Ok(chunk_bytes) = fetch_blob_state(chunk.instance).await else {
                continue;
            };
            let Ok(chunk_state) = fora_core::cbor_de::decode_slice::<BlobStateV1>(&chunk_bytes[..])
            else {
                continue;
            };
            if chunk_state.retired {
                continue;
            }
            let chunk_content = image_sha256(&chunk_state.data);
            let chunk_params = BlobParametersV1::new(
                chunk_content,
                params.uploader,
                params.owner_founding,
                params.owner_current,
            );
            let retired = match BlobStateV1::retired_by(
                &chunk_params,
                signer_keys.clone(),
                &signer_hybrid_sk,
                role,
            ) {
                Ok(r) => r,
                Err(error) => {
                    warn!("Could not sign retirement for chunk {:?}: {error}", chunk.instance);
                    continue;
                }
            };
            if let Err(error) = send_retirement(chunk.instance, &retired).await {
                warn!("Could not retire chunk {:?}: {error}", chunk.instance);
            }
        }
    }

    fail_image(instance, "retired".to_string());
    info!("Sent contract retirement for image {instance:?}");
    Ok(())
}

struct RetirementBoardCandidate {
    owner_founding: [u8; 32],
    /// Candidate `owner_current` keys for this board: current owner, founding
    /// owner, and any historical owners from `ownership.transfers`.
    owner_currents: Vec<[u8; 32]>,
    self_sk: ForaSigningKey,
    owner_sk: Option<ForaSigningKey>,
}

fn push_unique_32(out: &mut Vec<[u8; 32]>, value: [u8; 32]) {
    if !out.contains(&value) {
        out.push(value);
    }
}

/// Pure retirement signer and parameter resolver that verifies candidate
/// `BlobParametersV1` against `instance` via `blob_contract_key` before
/// selecting an authorized signer (`Uploader`, `OwnerFounding`, or `OwnerCurrent`).
fn resolve_retirement_signer_from_candidates(
    instance: ContractInstanceId,
    sha256: [u8; 32],
    state_uploader: &[u8; 32],
    owned_params: Option<&BlobParametersV1>,
    boards: &[RetirementBoardCandidate],
    profile_keys: &[ForaSigningKey],
) -> Result<(ForaSigningKey, RetirementRole, BlobParametersV1), String> {
    // 1. Collect candidate (owner_founding, owner_current) pairs in deterministic order.
    let mut owner_pairs: Vec<([u8; 32], [u8; 32])> = Vec::new();
    let mut push_pair = |of: [u8; 32], oc: [u8; 32]| {
        if !owner_pairs.contains(&(of, oc)) {
            owner_pairs.push((of, oc));
        }
    };
    if let Some(params) = owned_params {
        push_pair(params.owner_founding, params.owner_current);
    }
    for board in boards {
        for &oc in &board.owner_currents {
            push_pair(board.owner_founding, oc);
        }
    }

    // 2. Cryptographically verify which candidate BlobParametersV1 matches `instance`.
    let mut verified_params = None;
    for (of, oc) in owner_pairs {
        let candidate = BlobParametersV1::new(sha256, *state_uploader, of, oc);
        if blob_contract_key(&candidate).id().as_bytes() == instance.as_bytes() {
            verified_params = Some(candidate);
            break;
        }
    }
    let params = verified_params.ok_or_else(|| {
        "Could not match this image's contract parameters to any joined forum".to_string()
    })?;

    // 3. Collect local signing keys in deterministic order (deduplicated by KeySetId).
    let mut local_keys: Vec<ForaSigningKey> = Vec::new();
    let mut seen_key_ids: HashSet<[u8; 32]> = HashSet::new();
    let mut push_key = |sk: &ForaSigningKey| {
        if seen_key_ids.insert(sk.key_set_id().to_bytes()) {
            local_keys.push(sk.clone());
        }
    };
    for board in boards {
        push_key(&board.self_sk);
        if let Some(ref owner_sk) = board.owner_sk {
            push_key(owner_sk);
        }
    }
    for profile_key in profile_keys {
        push_key(profile_key);
    }

    // 4. Match Uploader role first, then OwnerFounding / OwnerCurrent against verified `params`.
    for sk in &local_keys {
        if sk.key_set_id().to_bytes() == params.uploader {
            return Ok((sk.clone(), RetirementRole::Uploader, params));
        }
    }
    for sk in &local_keys {
        let id = sk.key_set_id().to_bytes();
        if id == params.owner_founding {
            return Ok((sk.clone(), RetirementRole::OwnerFounding, params));
        }
        if id == params.owner_current {
            return Ok((sk.clone(), RetirementRole::OwnerCurrent, params));
        }
    }

    Err("Only the uploader or a forum owner can retire the contract itself".to_string())
}

/// Whether the active identity on the current board may retire the blob contract
/// for `(instance, sha256)` — true for the board owner (current or founding) or
/// the image's own uploader (either tracked in `owned_images` or matching the
/// deterministic `BlobParametersV1` contract key for the active signing key).
pub fn can_retire_blob_for_current_board(instance: [u8; 32], sha256: [u8; 32]) -> bool {
    if crate::components::app::view_as_member() {
        return false;
    }
    let Some(key) = CURRENT_BOARD.read().owner_key else {
        return false;
    };
    let boards = BOARDS.read();
    let Some(board) = boards.map.get(&key) else {
        return false;
    };
    if board.spectator {
        return false;
    }
    if board.is_active_owner() || board.founding_owner_key().is_some() {
        return true;
    }
    if boards.owned_images.iter().any(|entry| {
        entry.image.instance == instance
            || entry
                .image
                .thumb
                .as_ref()
                .is_some_and(|thumb| thumb.instance == instance)
    }) {
        return true;
    }
    let uploader = board.self_sk.key_set_id().to_bytes();
    let owner_founding = board.owner_vk.to_bytes();
    let owner_current = board.current_owner_key().to_bytes();
    let candidates = [
        BlobParametersV1::new(sha256, uploader, owner_founding, owner_current),
        BlobParametersV1::new(sha256, uploader, owner_founding, owner_founding),
    ];
    candidates
        .iter()
        .any(|params| blob_contract_key(params).id().as_bytes() == instance.as_slice())
}

/// Find a local signing key and verified `BlobParametersV1` authorized to retire
/// `instance`. Verifies every candidate `(owner_founding, owner_current)` pair
/// (including historical owners from ownership transfers) against `instance` via
/// `blob_contract_key`, so multi-board profiles and post-transfer retirements
/// always sign the exact contract parameters.
fn resolve_retirement_signer(
    instance: ContractInstanceId,
    sha256: [u8; 32],
    state_uploader: &[u8; 32],
) -> Result<(ForaSigningKey, RetirementRole, BlobParametersV1), String> {
    let boards = BOARDS.peek();
    let instance_bytes: [u8; 32] = instance
        .as_bytes()
        .try_into()
        .map_err(|_| "Unexpected contract id length".to_string())?;

    let owned_params = boards
        .owned_images
        .iter()
        .find(|entry| {
            entry.image.instance == instance_bytes
                || entry
                    .image
                    .thumb
                    .as_ref()
                    .is_some_and(|thumb| thumb.instance == instance_bytes)
        })
        .and_then(|entry| {
            fora_core::cbor_de::decode_slice::<BlobParametersV1>(&entry.parameters[..]).ok()
        });

    let current_board_key = CURRENT_BOARD.peek().owner_key;
    let mut sorted_keys: Vec<KeySetId> = boards.map.keys().copied().collect();
    sorted_keys.compact_sort_by_key(|k| {
        let is_current = current_board_key == Some(*k);
        (!is_current, k.to_bytes())
    });

    let board_candidates: Vec<RetirementBoardCandidate> = sorted_keys
        .into_iter()
        .filter_map(|key| boards.map.get(&key))
        .map(|board| {
            let of = board.owner_vk.to_bytes();
            let mut owner_currents = Vec::new();
            push_unique_32(&mut owner_currents, board.current_owner_key().to_bytes());
            push_unique_32(&mut owner_currents, of);
            for transfer in board.board_state.ownership.transfers.iter().rev() {
                push_unique_32(
                    &mut owner_currents,
                    KeySetId::from(transfer.transfer.to).to_bytes(),
                );
                push_unique_32(
                    &mut owner_currents,
                    KeySetId::from(transfer.transfer.from).to_bytes(),
                );
            }
            RetirementBoardCandidate {
                owner_founding: of,
                owner_currents,
                self_sk: board.self_sk.clone(),
                owner_sk: board.owner_sk.clone(),
            }
        })
        .collect();

    let profile_keys: Vec<ForaSigningKey> = boards
        .profiles
        .iter()
        .map(|profile| profile.signing_key.clone())
        .collect();

    resolve_retirement_signer_from_candidates(
        instance,
        sha256,
        state_uploader,
        owned_params.as_ref(),
        &board_candidates,
        &profile_keys,
    )
}

async fn send_retirement(instance: [u8; 32], retired: &BlobStateV1) -> Result<(), String> {
    let key = ContractKey::from_id_and_code(
        ContractInstanceId::new(instance),
        WasmAsset::BlobContract.code_hash(),
    );
    let request = ContractRequest::Update {
        key,
        data: UpdateData::State(to_cbor_vec(retired).into()),
    };
    crate::components::app::send_client_request(ClientRequest::ContractOp(request))
        .await
        .map_err(|error| error.to_string())
}

/// Resolve a blob's chunk list even if a legacy unauthenticated observer
/// type-confused a chunk manifest into `blob.data` (where `sha256(data) ==
/// manifest_sha256(chunks)`).
fn resolve_manifest_chunks(blob: &BlobStateV1) -> Option<Vec<ChunkRef>> {
    if blob.is_manifest() {
        return Some(blob.chunks.clone());
    }
    if blob.data.is_empty() {
        return None;
    }
    #[derive(serde::Deserialize)]
    struct DecodedManifest {
        chunks: Vec<ChunkRef>,
    }
    let decoded = fora_core::cbor_de::decode_slice_exact::<DecodedManifest>(&blob.data).ok()?;
    if decoded.chunks.is_empty() || decoded.chunks.len() > fora_blob_core::MAX_CHUNKS {
        return None;
    }
    if manifest_sha256(&decoded.chunks) == image_sha256(&blob.data) {
        Some(decoded.chunks)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_blob_key_follows_the_parameters() {
        let uploader = ForaSigningKey::from_bytes(&[1u8; 32]);
        let founding = ForaSigningKey::from_bytes(&[2u8; 32]);
        let current = ForaSigningKey::from_bytes(&[3u8; 32]);
        let parameters = blob_parameters(
            [7u8; 32],
            &uploader,
            founding.key_set_id(),
            current.key_set_id(),
        );
        let first = blob_contract_key(&parameters);
        assert_eq!(first, blob_contract_key(&parameters));

        let other = blob_parameters(
            [8u8; 32],
            &uploader,
            founding.key_set_id(),
            current.key_set_id(),
        );
        assert_ne!(first, blob_contract_key(&other));
    }

    #[test]
    fn safe_raster_mime_rejects_active_content_types() {
        assert_eq!(safe_raster_mime("image/png"), Some("image/png"));
        assert_eq!(safe_raster_mime("IMAGE/JPEG; charset=binary"), Some("image/jpeg"));
        assert_eq!(safe_raster_mime("image/jpg"), Some("image/jpeg"));
        assert_eq!(safe_raster_mime("image/webp"), Some("image/webp"));
        assert_eq!(safe_raster_mime("image/gif"), Some("image/gif"));
        assert_eq!(safe_raster_mime("image/avif"), Some("image/avif"));
        assert_eq!(safe_raster_mime("image/svg+xml"), None);
        assert_eq!(safe_raster_mime("text/html"), None);
        assert_eq!(safe_raster_mime("application/xhtml+xml"), None);
        assert_eq!(safe_raster_mime(""), None);
    }

    #[test]
    fn concurrent_blob_put_waiters_all_receive_ack_and_pruning_preserves_live_waiters() {
        let instance = [0xABu8; 32];
        let (tx1, mut rx1) = oneshot::channel();
        let (tx2, mut rx2) = oneshot::channel();
        let (tx_dropped, rx_dropped) = oneshot::channel();
        {
            let mut waiting = PENDING_BLOB_PUTS.lock().unwrap();
            let list = waiting.entry(instance).or_default();
            list.push(tx1);
            list.push(tx_dropped);
            list.push(tx2);
        }
        drop(rx_dropped);
        prune_blob_put(&instance);
        assert!(complete_blob_put(&instance));
        assert_eq!(rx1.try_recv(), Ok(Some(())));
        assert_eq!(rx2.try_recv(), Ok(Some(())));
        assert!(!complete_blob_put(&instance));
    }

    #[test]
    fn concurrent_blob_get_waiters_prune_only_cancelled_waiters() {
        let instance = [0xCDu8; 32];
        let (tx1, mut rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        {
            let mut waiting = PENDING_BLOB_GETS.lock().unwrap();
            let list = waiting.entry(instance).or_default();
            list.push(tx1);
            list.push(tx2);
        }
        drop(rx2);
        prune_blob_get(instance);
        let senders = PENDING_BLOB_GETS
            .lock()
            .unwrap()
            .remove(&instance)
            .expect("live waiter must remain registered");
        assert_eq!(senders.len(), 1);
        for tx in senders {
            let _ = tx.send(Ok(vec![1, 2, 3]));
        }
        assert_eq!(rx1.try_recv(), Ok(Some(Ok(vec![1, 2, 3]))));
    }

    #[test]
    fn fail_pending_blob_gets_not_found_notifies_all_waiters() {
        let instance = [0xDEu8; 32];
        let contract_id_str = ContractInstanceId::new(instance).to_string();
        let (tx1, mut rx1) = oneshot::channel();
        let (tx2, mut rx2) = oneshot::channel();
        {
            let mut waiting = PENDING_BLOB_GETS.lock().unwrap();
            let list = waiting.entry(instance).or_default();
            list.push(tx1);
            list.push(tx2);
        }
        assert!(fail_pending_blob_gets_not_found(&contract_id_str));
        assert_eq!(rx1.try_recv(), Ok(Some(Err("not found".to_string()))));
        assert_eq!(rx2.try_recv(), Ok(Some(Err("not found".to_string()))));
        assert!(!fail_pending_blob_gets_not_found(&contract_id_str));
    }

    #[test]
    fn unlock_with_candidates_prefers_exact_version_including_historical_secrets() {
        let v1_key = [0x11u8; 32];
        let v2_key = [0x22u8; 32];
        let plaintext = b"historical sealed image";
        let (ciphertext, nonce) = encrypt_with_symmetric_key(&v1_key, plaintext, 1);

        // Current v2 appears before historical v1 in the candidate list.
        let candidates = vec![(v2_key, 2), (v1_key, 1)];
        let decrypted = unlock_with_candidates(&ciphertext, &nonce, Some(1), &candidates)
            .expect("historical version 1 secret must decrypt version 1 image");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn resolve_retirement_signer_picks_right_board_in_multi_board_profile() {
        let shared_uploader = ForaSigningKey::from_bytes(&[10u8; 32]);
        let board_a_owner = ForaSigningKey::from_bytes(&[11u8; 32]);
        let board_b_owner = ForaSigningKey::from_bytes(&[12u8; 32]);
        let content_sha = [0x55u8; 32];

        // Image was uploaded to Board B, while Board A is listed first.
        let expected_params = blob_parameters(
            content_sha,
            &shared_uploader,
            board_b_owner.key_set_id(),
            board_b_owner.key_set_id(),
        );
        let instance = *blob_contract_key(&expected_params).id();

        let boards = vec![
            RetirementBoardCandidate {
                owner_founding: board_a_owner.key_set_id().to_bytes(),
                owner_currents: vec![board_a_owner.key_set_id().to_bytes()],
                self_sk: shared_uploader.clone(),
                owner_sk: None,
            },
            RetirementBoardCandidate {
                owner_founding: board_b_owner.key_set_id().to_bytes(),
                owner_currents: vec![board_b_owner.key_set_id().to_bytes()],
                self_sk: shared_uploader.clone(),
                owner_sk: None,
            },
        ];

        let (signer, role, resolved_params) = resolve_retirement_signer_from_candidates(
            instance,
            content_sha,
            &shared_uploader.key_set_id().to_bytes(),
            None,
            &boards,
            &[],
        )
        .expect("must resolve matching board parameters");
        assert_eq!(role, RetirementRole::Uploader);
        assert_eq!(signer.key_set_id(), shared_uploader.key_set_id());
        assert_eq!(resolved_params, expected_params);
    }

    #[test]
    fn resolve_retirement_signer_matches_historical_owner_after_transfer() {
        let uploader = ForaSigningKey::from_bytes(&[20u8; 32]);
        let founding_owner = ForaSigningKey::from_bytes(&[21u8; 32]);
        let historical_owner = ForaSigningKey::from_bytes(&[22u8; 32]);
        let current_owner = ForaSigningKey::from_bytes(&[23u8; 32]);
        let bystander = ForaSigningKey::from_bytes(&[24u8; 32]);
        let content_sha = [0x77u8; 32];

        // Blob uploaded while `historical_owner` was current owner of the board
        // (board later transferred to `current_owner`).
        let expected_params = blob_parameters(
            content_sha,
            &uploader,
            founding_owner.key_set_id(),
            historical_owner.key_set_id(),
        );
        let instance = *blob_contract_key(&expected_params).id();
        let owner_currents = vec![
            current_owner.key_set_id().to_bytes(),
            founding_owner.key_set_id().to_bytes(),
            historical_owner.key_set_id().to_bytes(),
        ];

        // 1. Historical owner retiring another member's upload after stepping down.
        let hist_boards = vec![RetirementBoardCandidate {
            owner_founding: founding_owner.key_set_id().to_bytes(),
            owner_currents: owner_currents.clone(),
            self_sk: historical_owner.clone(),
            owner_sk: None,
        }];
        let (signer, role, params) = resolve_retirement_signer_from_candidates(
            instance,
            content_sha,
            &uploader.key_set_id().to_bytes(),
            None,
            &hist_boards,
            &[],
        )
        .expect("historical owner must match verified owner_current");
        assert_eq!(role, RetirementRole::OwnerCurrent);
        assert_eq!(signer.key_set_id(), historical_owner.key_set_id());
        assert_eq!(params, expected_params);

        // 2. Founding owner retiring the same post-transfer blob.
        let founding_boards = vec![RetirementBoardCandidate {
            owner_founding: founding_owner.key_set_id().to_bytes(),
            owner_currents: owner_currents.clone(),
            self_sk: founding_owner.clone(),
            owner_sk: Some(founding_owner.clone()),
        }];
        let (signer, role, params) = resolve_retirement_signer_from_candidates(
            instance,
            content_sha,
            &uploader.key_set_id().to_bytes(),
            None,
            &founding_boards,
            &[],
        )
        .expect("founding owner must match verified owner_founding");
        assert_eq!(role, RetirementRole::OwnerFounding);
        assert_eq!(signer.key_set_id(), founding_owner.key_set_id());
        assert_eq!(params, expected_params);

        // 3. Unrelated bystander who joined the board must be rejected even though params match.
        let bystander_boards = vec![RetirementBoardCandidate {
            owner_founding: founding_owner.key_set_id().to_bytes(),
            owner_currents,
            self_sk: bystander,
            owner_sk: None,
        }];
        let err = resolve_retirement_signer_from_candidates(
            instance,
            content_sha,
            &uploader.key_set_id().to_bytes(),
            None,
            &bystander_boards,
            &[],
        )
        .expect_err("unrelated member must not be authorized");
        assert!(err.contains("Only the uploader or a forum owner"));
    }
}
