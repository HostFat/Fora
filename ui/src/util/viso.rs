//! Viso (`scobru/viso`) identity integration:
//! - Deterministic identity generation & recovery via `connect=v1&key=v1&epk=...`
//!   (X25519 + HKDF-SHA256 + AES-256-GCM decryption of `#esk=...`).
//! - On-chain persona delegation (`wd1.<member_vk_hex>.<nonce>`) verified via
//!   `whoiam-connect-v1`.
//! - Offline contract key derivation (`IDENTITY_CODE_HASH`) and client-side
//!   verification of Viso `profile`, `avatar`, and `ante` (`AnteProof` v0.2.0)
//!   slots fetched over Freenet.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use fora_core::board_state::identity_proof::{
    viso_connect_message, VisoAnteProofV1, VisoDelegationCertV1, VisoIdentityProofV1,
};
use fora_core::board_state::member::MemberId;
use fora_core::crypto::ForaSigningKey;
use freenet_stdlib::prelude::{ContractKey, Parameters};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

/// Default Viso web-container site contract key (configurable in UI settings).
pub const DEFAULT_VISO_SITE_CONTRACT_ID: &str = "GzHy3jnEtj26EoGqMsBpoawcY378hK9kp91rTcNYiAac";

/// Pinned bs58 code hash of Viso's `identity_contract.wasm` (`scobru/viso`).
pub const VISO_IDENTITY_CODE_HASH: &str = "3DWnYfkZE9BZrAjNNpSWcYKk5wJ3bhSHWfrjksfEztkg";

/// Delegate storage key for in-flight Viso Connect flow across redirects.
pub const VISO_PENDING_STORAGE_KEY: &[u8] = b"viso_connect_pending_v1";

const VISO_HKDF_INFO: &[u8] = b"viso connect v1 app secret";
const VISO_SLOT_DOMAIN: &[u8] = b"whoiam-slot-v1";
const VISO_DESTROY_DOMAIN: &[u8] = b"whoiam-destroy-v1";
const VISO_FRESHNESS_MAX_MS: u64 = 10 * 60 * 1000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum VisoConnectMode {
    /// Step 1: Derive/restore a deterministic Fora IdentityProfile via `key=v1`.
    GenerateOrRestoreIdentity,
    /// Step 2: Sign `wd1.<member_vk_hex>.<nonce>` to prove `viso_pk -> member_vk` on-chain.
    BindDelegation {
        profile_id: String,
        member_vk_bytes: [u8; 32],
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PendingVisoConnect {
    pub mode: VisoConnectMode,
    pub challenge: String,
    pub epk_secret: Option<[u8; 32]>,
    pub epk_pub_hex: Option<String>,
    pub return_base: String,
    pub canonical_base: String,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug)]
pub struct VisoCallbackParams {
    pub status: String, // "ok" or "denied"
    pub pk_hex: Option<String>,
    pub sig_hex: Option<String>,
    pub challenge: Option<String>,
    pub ts: Option<u64>,
    pub esk: Option<String>,
}

/// Pure HMAC-SHA256 helper (RFC 2104) to avoid adding an extra `hmac`/`hkdf` crate.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Derive the 32-byte AES-256-GCM key specified by Viso `connect=v1&key=v1`:
/// `HKDF-SHA256(ikm = shared, salt = viso_epk || your_epk, info = "viso connect v1 app secret")`.
pub fn derive_viso_esk_key(
    shared: &[u8; 32],
    viso_epk: &[u8; 32],
    your_epk: &[u8; 32],
) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(viso_epk);
    salt[32..].copy_from_slice(your_epk);
    let prk = hmac_sha256(&salt, shared);
    let mut info_block = Vec::with_capacity(VISO_HKDF_INFO.len() + 1);
    info_block.extend_from_slice(VISO_HKDF_INFO);
    info_block.push(1u8);
    hmac_sha256(&prk, &info_block)
}

/// Decrypt Viso's `#esk=<viso_epk_hex>.<ciphertext_hex>` fragment into the
/// 32-byte deterministic per-app secret.
pub fn decrypt_viso_esk(
    esk: &str,
    your_epk_secret: &[u8; 32],
    your_epk_pub: &[u8; 32],
    returned_challenge: &str,
) -> Result<[u8; 32], String> {
    let (viso_epk_hex, ct_hex) = esk
        .split_once('.')
        .ok_or("Malformed Viso #esk fragment (expected <viso_epk>.<ciphertext>)")?;
    let viso_epk_vec = HEXLOWER_PERMISSIVE
        .decode(viso_epk_hex.as_bytes())
        .map_err(|_| "Invalid hex in Viso ephemeral public key")?;
    let viso_epk_arr: [u8; 32] = viso_epk_vec
        .try_into()
        .map_err(|_| "Viso ephemeral public key must be 32 bytes")?;
    let ciphertext = HEXLOWER_PERMISSIVE
        .decode(ct_hex.as_bytes())
        .map_err(|_| "Invalid hex in Viso encrypted app secret")?;

    let secret = X25519StaticSecret::from(*your_epk_secret);
    let shared = secret.diffie_hellman(&X25519PublicKey::from(viso_epk_arr));
    if !shared.was_contributory() {
        return Err("Non-contributory X25519 shared secret".to_string());
    }
    let aes_key = derive_viso_esk_key(shared.as_bytes(), &viso_epk_arr, your_epk_pub);

    let cipher = Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|_| "Failed to initialize AES-256-GCM for Viso secret")?;
    let nonce = Nonce::from_slice(&[0u8; 12]);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad: returned_challenge.as_bytes(),
            },
        )
        .map_err(|_| "Failed to decrypt Viso app secret (key or challenge mismatch)".to_string())?;
    plaintext
        .try_into()
        .map_err(|_| "Decrypted Viso app secret was not 32 bytes".to_string())
}

/// Deterministically derive a Fora hybrid [`ForaSigningKey`] from Viso's
/// 32-byte per-app secret.
pub fn signing_key_from_viso_app_secret(app_secret: &[u8; 32]) -> ForaSigningKey {
    let derived = blake3::derive_key("fora-viso-profile-v1", app_secret);
    ForaSigningKey::from_bytes(&derived)
}

/// Build the Viso Connect URL and pending state for generating/restoring a
/// deterministic Fora identity (`key=v1`).
pub fn prepare_viso_identity_connect(
    viso_site_contract_id: &str,
    origin_host: &str,
    return_url: &str,
    return_base: &str,
    canonical_base: &str,
    now_ms: u64,
) -> (String, PendingVisoConnect) {
    let mut secret_bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret_bytes);
    let epk_secret = X25519StaticSecret::from(secret_bytes);
    let epk_pub = X25519PublicKey::from(&epk_secret);
    let epk_hex = HEXLOWER.encode(epk_pub.as_bytes());

    let pending = PendingVisoConnect {
        mode: VisoConnectMode::GenerateOrRestoreIdentity,
        challenge: epk_hex.clone(),
        epk_secret: Some(epk_secret.to_bytes()),
        epk_pub_hex: Some(epk_hex.clone()),
        return_base: return_base.to_string(),
        canonical_base: canonical_base.to_string(),
        created_at_ms: now_ms,
    };

    let url = format!(
        "{origin_host}/v1/contract/web/{viso_site_contract_id}/?connect=v1&key=v1&epk={epk_hex}&challenge={epk_hex}&return={}&base={}",
        encode_uri_component(return_url),
        encode_uri_component(canonical_base),
    );
    (url, pending)
}

/// Routing endpoints for constructing a Viso Connect redirect URL.
pub struct VisoConnectEndpoint<'a> {
    pub viso_site_contract_id: &'a str,
    pub origin_host: &'a str,
    pub return_url: &'a str,
    pub return_base: &'a str,
    pub canonical_base: &'a str,
}

/// Build the Viso Connect URL and pending state for binding `viso_pk -> member_id`
/// (`wd1.<member_id_hex>.<nonce>`) for on-chain `VisoIdentityProofV1` verification.
pub fn prepare_viso_delegation_connect(
    endpoint: VisoConnectEndpoint<'_>,
    profile_id: String,
    member_id: &MemberId,
    now_ms: u64,
) -> (String, PendingVisoConnect) {
    let VisoConnectEndpoint {
        viso_site_contract_id,
        origin_host,
        return_url,
        return_base,
        canonical_base,
    } = endpoint;
    let mut nonce_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce_bytes);
    let challenge = format!(
        "wd1.{}.{}",
        HEXLOWER.encode(member_id.as_bytes()),
        HEXLOWER.encode(&nonce_bytes)
    );
    let pending = PendingVisoConnect {
        mode: VisoConnectMode::BindDelegation {
            profile_id,
            member_vk_bytes: *member_id.as_bytes(),
        },
        challenge: challenge.clone(),
        epk_secret: None,
        epk_pub_hex: None,
        return_base: return_base.to_string(),
        canonical_base: canonical_base.to_string(),
        created_at_ms: now_ms,
    };
    let url = format!(
        "{origin_host}/v1/contract/web/{viso_site_contract_id}/?connect=v1&challenge={challenge}&return={}&base={}",
        encode_uri_component(return_url),
        encode_uri_component(canonical_base),
    );
    (url, pending)
}

/// Extract a same-origin relative path (`"/v1/contract/web/..."`) from a full
/// `http(s)://host/v1/contract/web/...` URL for Freenet's sandbox shell
/// `navigate` bridge.
///
/// `freenetBridge` enforces `resolved.origin === location.origin` before
/// applying `crossContractTarget(..., CLEAN_URLS, PUBLIC_ORIGIN)`. Passing an
/// absolute cross-origin URL (such as `https://web.freenet.org/...` from a
/// custom domain) causes the shell to silently drop the navigation; passing
/// the relative contract path satisfies the same-origin check on both local
/// nodes and custom domains.
pub fn shell_navigate_href(url: &str) -> &str {
    if let Some(scheme_pos) = url.find("://") {
        let after_scheme = &url[scheme_pos + 3..];
        if let Some(slash_pos) = after_scheme.find('/') {
            return &after_scheme[slash_pos..];
        }
    }
    url
}

/// Navigate to Viso using the Freenet sandbox shell bridge when framed, or
/// directly when top-level.
pub fn navigate_to_viso(url: &str) {
    #[cfg(target_arch = "wasm32")]
    {
        let shell_href = shell_navigate_href(url);
        if crate::util::navigate_in_shell(shell_href) {
            return;
        }
        if let Some(win) = web_sys::window() {
            let _ = win.location().set_href(url);
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = url;
    }
}

static EARLY_VISO_CALLBACK: std::sync::LazyLock<std::sync::Mutex<Option<VisoCallbackParams>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

/// Capture `?viso=...` + `#esk=...` before Dioxus `HashHistory` boots and
/// overwrites `window.location.hash`, stripping the callback params from the URL.
pub fn capture_viso_callback_early() {
    if let Some(cb) = parse_viso_callback_from_location() {
        let mut guard = EARLY_VISO_CALLBACK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(cb);
        clear_viso_query_from_url();
    }
}

/// Consume any Viso callback captured before router startup, falling back to
/// parsing the live browser location if none was cached.
pub fn take_captured_viso_callback() -> Option<VisoCallbackParams> {
    let cached = EARLY_VISO_CALLBACK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    cached.or_else(parse_viso_callback_from_location)
}

/// Strip `?viso=...` query parameters and `#esk=...` fragments from the browser URL.
pub fn clear_viso_query_from_url() {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(win) = web_sys::window() {
            if let Ok(history) = win.history() {
                if let Ok(path) = win.location().pathname() {
                    let _ = history.replace_state_with_url(
                        &wasm_bindgen::JsValue::NULL,
                        "",
                        Some(&format!("{path}#/")),
                    );
                }
            }
        }
    }
}

/// Parse `?viso=...` callback parameters from current browser URL (search + hash).
pub fn parse_viso_callback_from_location() -> Option<VisoCallbackParams> {
    #[cfg(target_arch = "wasm32")]
    {
        let win = web_sys::window()?;
        let loc = win.location();
        let search = loc.search().ok().unwrap_or_default();
        let hash = loc.hash().ok().unwrap_or_default();
        parse_viso_callback(&search, &hash)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        None
    }
}

pub fn parse_viso_callback(search: &str, hash: &str) -> Option<VisoCallbackParams> {
    let query = search.strip_prefix('?').unwrap_or(search);
    let mut map = BTreeMap::<String, String>::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), percent_decode(v));
        }
    }
    let status = map.get("viso")?.clone();
    let esk = hash
        .trim_start_matches('#')
        .split('&')
        .find_map(|part| part.strip_prefix("esk=").map(percent_decode));
    Some(VisoCallbackParams {
        status,
        pk_hex: map.get("pk").cloned(),
        sig_hex: map.get("sig").cloned(),
        challenge: map.get("challenge").cloned(),
        ts: map.get("ts").and_then(|s| s.parse::<u64>().ok()),
        esk,
    })
}

/// Verify a Viso `connect=v1` callback proof against `pending` and return the
/// verified `(viso_pk, signed_base, VisoDelegationCertV1)`.
pub fn verify_viso_callback(
    cb: &VisoCallbackParams,
    pending: &PendingVisoConnect,
    now_ms: u64,
) -> Result<(VerifyingKey, VisoDelegationCertV1), String> {
    if cb.status != "ok" {
        return Err("Viso sign-in was cancelled.".to_string());
    }
    let pk_hex = cb.pk_hex.as_deref().ok_or("Missing Viso pk parameter")?;
    let sig_hex = cb.sig_hex.as_deref().ok_or("Missing Viso sig parameter")?;
    let challenge = cb
        .challenge
        .as_deref()
        .ok_or("Missing Viso challenge parameter")?;
    let ts = cb.ts.ok_or("Missing Viso ts parameter")?;

    // Check challenge match (for `key=v1`, Viso may echo `<epk>` or `wd1.<app>.<epk>` ending in `.<epk>`)
    let challenge_ok = challenge == pending.challenge
        || pending
            .epk_pub_hex
            .as_deref()
            .is_some_and(|epk| challenge == epk || challenge.ends_with(&format!(".{epk}")));
    if !challenge_ok {
        return Err("Viso callback challenge mismatch.".to_string());
    }

    if now_ms.abs_diff(ts) > VISO_FRESHNESS_MAX_MS {
        return Err("Viso sign-in proof has expired (> 10 minutes old).".to_string());
    }

    let pk_bytes: [u8; 32] = HEXLOWER_PERMISSIVE
        .decode(pk_hex.as_bytes())
        .map_err(|_| "Invalid hex in Viso pk")?
        .try_into()
        .map_err(|_| "Viso pk must be 32 bytes")?;
    let sig_bytes: [u8; 64] = HEXLOWER_PERMISSIVE
        .decode(sig_hex.as_bytes())
        .map_err(|_| "Invalid hex in Viso sig")?
        .try_into()
        .map_err(|_| "Viso sig must be 64 bytes")?;
    let viso_pk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "Invalid Viso Ed25519 key")?;
    let sig = Signature::from_bytes(&sig_bytes);

    // Per Viso spec: try `canonical_base` first, fall back to `return_base`.
    let candidates = [&pending.canonical_base, &pending.return_base];
    for base in candidates {
        let msg = viso_connect_message(&viso_pk, base, challenge, ts);
        if viso_pk.verify(&msg, &sig).is_ok() {
            return Ok((
                viso_pk,
                VisoDelegationCertV1 {
                    base: base.clone(),
                    challenge: challenge.to_string(),
                    ts,
                    sig,
                },
            ));
        }
    }
    Err("Viso callback Ed25519 signature verification failed.".to_string())
}

// ============================================================================
// Viso Persona Contract Key Derivation & Slot Verification
// ============================================================================

#[derive(Serialize, Deserialize)]
struct VisoIdentityParamsV1 {
    version: u32,
    pubkey: VerifyingKey,
}

#[derive(Deserialize)]
struct VisoSignedSlot {
    time_ms: u64,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    sig: Signature,
}

#[derive(Deserialize)]
struct VisoDestroyedMarker {
    time_ms: u64,
    sig: Signature,
}

#[derive(Deserialize)]
struct VisoIdentityStateV1 {
    #[serde(default)]
    slots: BTreeMap<String, VisoSignedSlot>,
    #[serde(default)]
    destroyed: Option<VisoDestroyedMarker>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct VisoProfileSlot {
    pub name: String,
    pub bio: String,
}

#[derive(Deserialize)]
struct VisoAnteSlotWire {
    identity_vk: [u8; 32],
    purpose: String,
    nonce: u64,
    ts: u64,
    signature: Signature,
}

#[derive(Clone, Debug, Default)]
pub struct VerifiedVisoPersona {
    pub profile: Option<VisoProfileSlot>,
    pub avatar: Option<Vec<u8>>,
    pub ante: Option<VisoAnteProofV1>,
    pub ante_bits: Option<u8>,
    pub has_poh_github: bool,
}

/// Derive a Viso persona's Freenet `ContractKey` offline from its public key.
pub fn viso_persona_contract_key(viso_pk: &VerifyingKey) -> Result<ContractKey, String> {
    let mut params = Vec::new();
    ciborium::ser::into_writer(
        &VisoIdentityParamsV1 {
            version: 1,
            pubkey: *viso_pk,
        },
        &mut params,
    )
    .map_err(|e| format!("Failed to encode Viso params: {e}"))?;
    ContractKey::from_params(VISO_IDENTITY_CODE_HASH, Parameters::from(params))
        .map_err(|e| format!("Failed to derive Viso contract key: {e}"))
}

fn check_viso_slot(slot: &VisoSignedSlot, name: &str, pk: &VerifyingKey) -> bool {
    let hash = blake3::hash(&slot.bytes);
    let mut msg = Vec::with_capacity(VISO_SLOT_DOMAIN.len() + 32 + 4 + name.len() + 8 + 32);
    msg.extend_from_slice(VISO_SLOT_DOMAIN);
    msg.extend_from_slice(pk.as_bytes());
    msg.extend_from_slice(&(name.len() as u32).to_le_bytes());
    msg.extend_from_slice(name.as_bytes());
    msg.extend_from_slice(&slot.time_ms.to_le_bytes());
    msg.extend_from_slice(hash.as_bytes());
    pk.verify(&msg, &slot.sig).is_ok()
}

fn check_viso_destroyed(marker: &VisoDestroyedMarker, pk: &VerifyingKey) -> bool {
    let mut msg = Vec::with_capacity(VISO_DESTROY_DOMAIN.len() + 32 + 8);
    msg.extend_from_slice(VISO_DESTROY_DOMAIN);
    msg.extend_from_slice(pk.as_bytes());
    msg.extend_from_slice(&marker.time_ms.to_le_bytes());
    pk.verify(&msg, &marker.sig).is_ok()
}

/// Decode and cryptographically verify a Viso `IdentityStateV1` CBOR state blob.
pub fn verify_viso_identity_state(
    viso_pk: &VerifyingKey,
    cbor_bytes: &[u8],
) -> Result<VerifiedVisoPersona, String> {
    let state: VisoIdentityStateV1 = fora_core::cbor_de::decode_slice(cbor_bytes)
        .map_err(|e| format!("Failed to decode Viso identity state: {e}"))?;
    if let Some(ref destroyed) = state.destroyed {
        if check_viso_destroyed(destroyed, viso_pk) {
            return Err("This Viso identity has been destroyed on Freenet.".to_string());
        }
    }
    let mut out = VerifiedVisoPersona::default();

    if let Some(slot) = state.slots.get("profile") {
        if !slot.bytes.is_empty() && check_viso_slot(slot, "profile", viso_pk) {
            if let Ok(p) = fora_core::cbor_de::decode_slice::<VisoProfileSlot>(slot.bytes.as_slice()) {
                out.profile = Some(p);
            }
        }
    }
    if let Some(slot) = state.slots.get("avatar") {
        if !slot.bytes.is_empty() && check_viso_slot(slot, "avatar", viso_pk) {
            out.avatar = Some(slot.bytes.clone());
        }
    }
    if let Some(slot) = state.slots.get("ante") {
        if !slot.bytes.is_empty() && check_viso_slot(slot, "ante", viso_pk) {
            if let Ok(wire) =
                fora_core::cbor_de::decode_slice::<VisoAnteSlotWire>(slot.bytes.as_slice())
            {
                if wire.identity_vk == viso_pk.to_bytes()
                    && wire.purpose == "viso:persona-level:v1"
                {
                    let ante = VisoAnteProofV1 {
                        nonce: wire.nonce,
                        ts: wire.ts,
                        signature: wire.signature,
                    };
                    if let Ok(bits) = ante.verify(viso_pk) {
                        out.ante = Some(ante);
                        out.ante_bits = Some(bits);
                    }
                }
            }
        }
    }
    if let Some(slot) = state.slots.get("poh:github") {
        if !slot.bytes.is_empty() && check_viso_slot(slot, "poh:github", viso_pk) {
            out.has_poh_github = true;
        }
    }
    Ok(out)
}

/// Assemble a `VisoIdentityProofV1` from a verified delegation cert + optional `ante`.
pub fn build_viso_identity_proof(
    viso_pk: VerifyingKey,
    delegation: VisoDelegationCertV1,
    ante: Option<VisoAnteProofV1>,
) -> VisoIdentityProofV1 {
    VisoIdentityProofV1 {
        viso_pk,
        delegation,
        ante,
    }
}

fn encode_uri_component(input: &str) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::encode_uri_component(input)
            .as_string()
            .unwrap_or_else(|| input.to_string())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        input.to_string()
    }
}

fn percent_decode(input: &str) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::decode_uri_component(input)
            .ok()
            .and_then(|v| v.as_string())
            .unwrap_or_else(|| input.to_string())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        input.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Golden test vector directly from `scobru/viso/docs/dapp-integration.md`:
    /// `shared = 01..01`, `viso_epk = 02..02`, `your_epk = 03..03` ->
    /// `key = 19d4be8a0f28c60650e355bd8db0549ca0db302e5330c0c7353725981de879d2`.
    #[test]
    fn viso_hkdf_matches_official_golden_vector() {
        let shared = [0x01u8; 32];
        let viso_epk = [0x02u8; 32];
        let your_epk = [0x03u8; 32];
        let key = derive_viso_esk_key(&shared, &viso_epk, &your_epk);
        assert_eq!(
            HEXLOWER.encode(&key),
            "19d4be8a0f28c60650e355bd8db0549ca0db302e5330c0c7353725981de879d2"
        );
    }

    #[test]
    fn viso_esk_roundtrip_decrypts_app_secret() {
        let your_sk = X25519StaticSecret::from([0x11u8; 32]);
        let your_pk = X25519PublicKey::from(&your_sk);
        let viso_sk = X25519StaticSecret::from([0x22u8; 32]);
        let viso_pk = X25519PublicKey::from(&viso_sk);
        let shared = viso_sk.diffie_hellman(&your_pk);
        let key = derive_viso_esk_key(shared.as_bytes(), viso_pk.as_bytes(), your_pk.as_bytes());
        let app_secret = [0x99u8; 32];
        let challenge = "wd1.abcd.1234";
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&[0u8; 12]),
                Payload {
                    msg: &app_secret,
                    aad: challenge.as_bytes(),
                },
            )
            .unwrap();
        let esk = format!(
            "{}.{}",
            HEXLOWER.encode(viso_pk.as_bytes()),
            HEXLOWER.encode(&ct)
        );
        let decrypted =
            decrypt_viso_esk(&esk, &your_sk.to_bytes(), your_pk.as_bytes(), challenge).unwrap();
        assert_eq!(decrypted, app_secret);
    }

    #[test]
    fn viso_esk_rejects_low_order_ephemeral_key() {
        let your_sk = X25519StaticSecret::from([0x11u8; 32]);
        let your_pk = X25519PublicKey::from(&your_sk);
        let low_order_epk = [0u8; 32];
        let esk = format!("{}.{}", HEXLOWER.encode(&low_order_epk), HEXLOWER.encode(&[0u8; 48]));
        let err = decrypt_viso_esk(&esk, &your_sk.to_bytes(), your_pk.as_bytes(), "challenge")
            .expect_err("low-order X25519 public key must be rejected");
        assert!(err.contains("Non-contributory"));
    }

    #[test]
    fn viso_persona_contract_key_derives_offline() {
        let pk = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]).verifying_key();
        let key = viso_persona_contract_key(&pk).expect("valid Viso contract key");
        assert!(!key.id().to_string().is_empty());
    }

    #[test]
    fn verify_viso_identity_state_verifies_destroyed_marker_signature() {
        #[derive(Serialize)]
        struct TestDestroyed {
            time_ms: u64,
            sig: Signature,
        }
        #[derive(Serialize)]
        struct TestState {
            slots: BTreeMap<String, Vec<u8>>,
            destroyed: Option<TestDestroyed>,
        }

        // Golden vector from `scobru/viso/common/src/state.rs`:
        // sk = [42u8; 32], time_ms = 99999
        let sk = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key();
        let golden_sig_bytes: [u8; 64] = HEXLOWER
            .decode(
                b"59104fe94693ac16e9cc4d69358eb8169eb0f14e21d2c92b3dffa52a944a6edbae7fb727684a2b0c6e0f4c30dc09c5eef2873aeb5e7060e86483212f65265201",
            )
            .unwrap()
            .try_into()
            .unwrap();
        let valid_state = TestState {
            slots: BTreeMap::new(),
            destroyed: Some(TestDestroyed {
                time_ms: 99_999,
                sig: Signature::from_bytes(&golden_sig_bytes),
            }),
        };
        let mut valid_cbor = Vec::new();
        ciborium::ser::into_writer(&valid_state, &mut valid_cbor).unwrap();
        let err = verify_viso_identity_state(&pk, &valid_cbor)
            .expect_err("validly signed destroyed marker must reject persona");
        assert!(err.contains("destroyed"));

        // Forged destroyed marker (wrong signature bytes) must NOT deny service.
        let forged_state = TestState {
            slots: BTreeMap::new(),
            destroyed: Some(TestDestroyed {
                time_ms: 99_999,
                sig: Signature::from_bytes(&[0u8; 64]),
            }),
        };
        let mut forged_cbor = Vec::new();
        ciborium::ser::into_writer(&forged_state, &mut forged_cbor).unwrap();
        assert!(verify_viso_identity_state(&pk, &forged_cbor).is_ok());
    }

    #[test]
    fn shell_navigate_href_strips_origin_for_custom_domain_bridge() {
        assert_eq!(
            shell_navigate_href(
                "https://web.freenet.org/v1/contract/web/GzHy3j/?connect=v1&key=v1"
            ),
            "/v1/contract/web/GzHy3j/?connect=v1&key=v1"
        );
        assert_eq!(
            shell_navigate_href(
                "http://127.0.0.1:7509/v1/contract/web/GzHy3j/?connect=v1"
            ),
            "/v1/contract/web/GzHy3j/?connect=v1"
        );
        assert_eq!(
            shell_navigate_href("/v1/contract/web/GzHy3j/?connect=v1"),
            "/v1/contract/web/GzHy3j/?connect=v1"
        );
    }
}
