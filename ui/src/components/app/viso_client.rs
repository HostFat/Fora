//! Freenet WebSocket & delegate orchestration for Viso (`scobru/viso`).
//!
//! - Starts `connect=v1&key=v1` (deterministic identity generation/recovery)
//!   and `connect=v1&challenge=wd1.<member_vk>.<nonce>` (on-chain delegation).
//! - Persists pending connect state in `chat_delegate` across sandbox redirects.
//! - Fetches Viso persona contracts (`profile`, `avatar`, `ante`, `poh:github`)
//!   over `WEB_API` and verifies every signature client-side.

use crate::board_data::IdentityProfile;
use crate::components::app::chat_delegate::{
    delete_raw_value_from_delegate, load_raw_value_from_delegate, save_boards_and_wait,
    save_raw_value_to_delegate,
};
use crate::components::app::{send_client_request, BOARDS, VISO_SITE_CONTRACT_ID};
use crate::util::viso::{
    build_viso_identity_proof, clear_viso_query_from_url, decrypt_viso_esk, navigate_to_viso,
    prepare_viso_delegation_connect, prepare_viso_identity_connect,
    signing_key_from_viso_app_secret, take_captured_viso_callback, verify_viso_callback,
    verify_viso_identity_state, viso_persona_contract_key, PendingVisoConnect, VerifiedVisoPersona,
    VisoConnectMode, VISO_PENDING_STORAGE_KEY,
};
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::ReadableExt;
use ed25519_dalek::VerifyingKey;
use fora_core::board_state::member::MemberId;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::ContractInstanceId;
use futures::channel::oneshot;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

static NEXT_VISO_FETCH_ID: AtomicU64 = AtomicU64::new(1);

type PendingVisoWaiter = (u64, oneshot::Sender<Result<Vec<u8>, String>>);

static PENDING_VISO_FETCHES: LazyLock<Mutex<HashMap<ContractInstanceId, Vec<PendingVisoWaiter>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn remove_viso_waiter(instance_id: &ContractInstanceId, waiter_id: u64) {
    let mut map = PENDING_VISO_FETCHES
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(waiters) = map.get_mut(instance_id) {
        waiters.retain(|(id, _)| *id != waiter_id);
        if waiters.is_empty() {
            map.remove(instance_id);
        }
    }
}

pub fn fail_all_pending(reason: &str) {
    let drained: Vec<_> = {
        let mut map = PENDING_VISO_FETCHES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.drain().flat_map(|(_, waiters)| waiters).collect()
    };
    for (_, tx) in drained {
        let _ = tx.send(Err(reason.to_string()));
    }
}

pub fn fail_persona_not_found(contract_id_str: &str) -> bool {
    let matched_senders = {
        let mut map = PENDING_VISO_FETCHES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let found = map
            .keys()
            .copied()
            .find(|id| id.to_string() == contract_id_str);
        found.and_then(|id| map.remove(&id))
    };
    if let Some(senders) = matched_senders {
        for (_, tx) in senders {
            let _ = tx.send(Err(
                "Viso persona contract not found on Freenet.".to_string(),
            ));
        }
        true
    } else {
        false
    }
}

pub fn is_viso_persona_response(resp: &ContractResponse) -> bool {
    let instance_id = match resp {
        ContractResponse::GetResponse { key, .. } => key.id(),
        ContractResponse::NotFound { instance_id } => instance_id,
        _ => return false,
    };
    PENDING_VISO_FETCHES
        .lock()
        .ok()
        .is_some_and(|map| map.contains_key(instance_id))
}

pub fn handle_viso_persona_response(resp: ContractResponse) {
    match resp {
        ContractResponse::GetResponse { key, state, .. } => {
            let senders = PENDING_VISO_FETCHES
                .lock()
                .ok()
                .and_then(|mut map| map.remove(key.id()));
            if let Some(list) = senders {
                let bytes = state.to_vec();
                for (_, tx) in list {
                    let _ = tx.send(Ok(bytes.clone()));
                }
            }
        }
        ContractResponse::NotFound { instance_id } => {
            let senders = PENDING_VISO_FETCHES
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&instance_id));
            if let Some(list) = senders {
                for (_, tx) in list {
                    let _ = tx.send(Err(
                        "Viso persona contract not found on Freenet.".to_string()
                    ));
                }
            }
        }
        _ => {}
    }
}

/// Fetch and verify a Viso persona's contract state (`profile`, `avatar`, `ante`, `poh:github`).
pub async fn fetch_viso_persona(viso_pk: &VerifyingKey) -> Result<VerifiedVisoPersona, String> {
    let key = viso_persona_contract_key(viso_pk)?;
    let instance_id = *key.id();
    let waiter_id = NEXT_VISO_FETCH_ID.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel();
    {
        let mut map = PENDING_VISO_FETCHES
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(instance_id).or_default().push((waiter_id, tx));
    }

    let req = ClientRequest::ContractOp(ContractRequest::Get {
        key: instance_id,
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    });
    if let Err(e) = send_client_request(req).await {
        remove_viso_waiter(&instance_id, waiter_id);
        return match e {
            freenet_stdlib::client_api::Error::ConnectionClosed => {
                Err("Not connected to Freenet node.".to_string())
            }
            other => Err(format!("Failed to request Viso persona contract: {other}")),
        };
    }

    #[cfg(target_arch = "wasm32")]
    let raw_bytes = {
        use futures::future::{select, Either};
        let timeout_fut = async {
            let promise = js_sys::Promise::new(&mut |resolve, _reject| {
                if let Some(win) = web_sys::window() {
                    let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, 10_000);
                }
            });
            let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
        };
        futures::pin_mut!(rx);
        futures::pin_mut!(timeout_fut);
        match select(rx, timeout_fut).await {
            Either::Left((Ok(res), _)) => res?,
            Either::Left((Err(_), _)) => return Err("Viso fetch channel closed.".to_string()),
            Either::Right((_, _)) => {
                remove_viso_waiter(&instance_id, waiter_id);
                return Err("Timed out fetching Viso persona from Freenet.".to_string());
            }
        }
    };

    #[cfg(not(target_arch = "wasm32"))]
    let raw_bytes = rx
        .await
        .map_err(|_| "Viso fetch channel closed.".to_string())??;

    verify_viso_identity_state(viso_pk, &raw_bytes)
}

/// Compute `(viso_origin, return_url, return_base, canonical_base)` from the
/// active browser location.
///
/// Always preserves `/v1/contract/web/<id>/` (or `/v2/contract/web/<id>/`) in
/// `return_base` whenever Fora is served under a contract-web path — including
/// self-hosted personal Freenet peers behind a public domain name (such as
/// `https://my-peer-address.com/v1/contract/web/<id>/`), even when a reverse
/// proxy or browser strips `document.referrer`.
pub fn compute_viso_location_bases(
    protocol: &str,
    host: &str,
    pathname: &str,
) -> (String, String, String, String) {
    let origin = format!("{protocol}//{host}");
    let base_path = crate::util::site_base_path_from_pathname(pathname);
    let has_contract_path = base_path.starts_with("/v1/contract/web/")
        || base_path.starts_with("/v2/contract/web/");
    let viso_origin = crate::util::links::freenet_origin_for_location(protocol, host, &base_path);
    let return_base = if has_contract_path {
        format!("{origin}{base_path}")
    } else {
        format!("{origin}/")
    };
    let canonical_base = format!(
        "http://127.0.0.1:7509/v1/contract/web/{}/",
        crate::util::DEFAULT_SITE_CONTRACT_ID
    );
    let is_default_contract_path = base_path
        == format!(
            "/v1/contract/web/{}/",
            crate::util::DEFAULT_SITE_CONTRACT_ID
        )
        || base_path
            == format!(
                "/v2/contract/web/{}/",
                crate::util::DEFAULT_SITE_CONTRACT_ID
            );
    let effective_canonical = if is_default_contract_path {
        canonical_base
    } else {
        return_base.clone()
    };
    (
        viso_origin,
        return_base.clone(),
        return_base,
        effective_canonical,
    )
}

fn current_location_bases() -> Result<(String, String, String, String), String> {
    #[cfg(target_arch = "wasm32")]
    {
        let win = web_sys::window().ok_or("No browser window")?;
        let loc = win.location();
        let protocol = loc.protocol().unwrap_or_else(|_| "http:".to_string());
        let host = loc.host().unwrap_or_else(|_| "127.0.0.1:7509".to_string());
        let pathname = loc.pathname().unwrap_or_else(|_| "/".to_string());
        Ok(compute_viso_location_bases(&protocol, &host, &pathname))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err("Viso redirect requires a browser".to_string())
    }
}

fn now_ms_u64() -> u64 {
    crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Start "Sign in / Generate with Viso" (`key=v1` deterministic identity derivation).
/// Returns the target Viso URL so callers can show a direct fallback link if
/// navigation is ignored by an older Freenet shell.
pub async fn start_viso_identity_connect() -> Result<String, String> {
    let (origin, return_url, return_base, canonical_base) = current_location_bases()?;
    let viso_id = VISO_SITE_CONTRACT_ID.peek().trim().to_string();
    if viso_id.is_empty() {
        return Err("Viso site contract ID is empty.".to_string());
    }
    let (url, pending) = prepare_viso_identity_connect(
        &viso_id,
        &origin,
        &return_url,
        &return_base,
        &canonical_base,
        now_ms_u64(),
    );
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&pending, &mut bytes)
        .map_err(|e| format!("Failed to serialize pending Viso connect: {e}"))?;
    save_raw_value_to_delegate(VISO_PENDING_STORAGE_KEY, bytes).await?;
    navigate_to_viso(&url);
    Ok(url)
}

/// Start 1-click Viso delegation (`wd1.<member_id_hex>.<nonce>`) to bind a Viso
/// persona (and its `ante` PoW) on-chain to an existing Fora profile.
/// Returns the target Viso URL for fallback rendering if navigation stalls.
pub async fn start_viso_delegation_connect(
    profile_id: String,
    member_id: MemberId,
) -> Result<String, String> {
    let (origin, return_url, return_base, canonical_base) = current_location_bases()?;
    let viso_id = VISO_SITE_CONTRACT_ID.peek().trim().to_string();
    if viso_id.is_empty() {
        return Err("Viso site contract ID is empty.".to_string());
    }
    let (url, pending) = prepare_viso_delegation_connect(
        crate::util::viso::VisoConnectEndpoint {
            viso_site_contract_id: &viso_id,
            origin_host: &origin,
            return_url: &return_url,
            return_base: &return_base,
            canonical_base: &canonical_base,
        },
        profile_id,
        &member_id,
        now_ms_u64(),
    );
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&pending, &mut bytes)
        .map_err(|e| format!("Failed to serialize pending Viso delegation: {e}"))?;
    save_raw_value_to_delegate(VISO_PENDING_STORAGE_KEY, bytes).await?;
    navigate_to_viso(&url);
    Ok(url)
}

/// Refresh Viso persona metadata (`profile`, `ante`, `poh:github`) for an
/// existing profile linked to `viso_pk`.
pub async fn refresh_viso_persona_for_profile(
    profile_id: &str,
    viso_pk: VerifyingKey,
) -> Result<VerifiedVisoPersona, String> {
    let persona = fetch_viso_persona(&viso_pk).await?;
    BOARDS.with_mut(|boards| {
        if let Some(p) = boards.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.viso_pk = Some(viso_pk);
            if let Some(prof) = &persona.profile {
                if !prof.name.trim().is_empty() && p.name.starts_with("Viso ") {
                    p.name = prof.name.trim().to_string();
                }
            }
            p.viso_ante_bits = persona.ante_bits;
            p.viso_poh_github = persona.has_poh_github;
            if let Some(existing_proof) = &mut p.viso_proof {
                if existing_proof.viso_pk == viso_pk && persona.ante.is_some() {
                    existing_proof.ante = persona.ante.clone();
                }
            }
            p.updated_at = now_ms_u64();
        }
    });
    save_boards_and_wait()
        .await
        .map_err(|e| format!("Failed to save refreshed Viso profile: {e}"))?;
    Ok(persona)
}

/// Check on app startup (after delegate load) whether the browser returned from
/// a Viso Connect redirect (`?viso=ok&...`), verify it, and update `BOARDS`.
pub async fn maybe_handle_viso_callback() {
    let Some(cb) = take_captured_viso_callback() else {
        return;
    };
    clear_viso_query_from_url();

    let pending_bytes = match load_raw_value_from_delegate(VISO_PENDING_STORAGE_KEY).await {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            warn!("Received ?viso callback without a pending Viso connect state");
            return;
        }
        Err(e) => {
            warn!("Failed to load pending Viso state from delegate: {e}");
            return;
        }
    };
    let _ = delete_raw_value_from_delegate(VISO_PENDING_STORAGE_KEY).await;

    let pending: PendingVisoConnect = match fora_core::cbor_de::decode_slice(pending_bytes.as_slice()) {
        Ok(p) => p,
        Err(e) => {
            crate::components::app::toasts::show_error(format!(
                "Invalid pending Viso sign-in state: {e}"
            ));
            return;
        }
    };

    let (viso_pk, delegation) = match verify_viso_callback(&cb, &pending, now_ms_u64()) {
        Ok(v) => v,
        Err(err) => {
            crate::components::app::toasts::show_error(err);
            return;
        }
    };

    match pending.mode {
        VisoConnectMode::GenerateOrRestoreIdentity => {
            let Some(esk) = cb.esk.as_deref() else {
                crate::components::app::toasts::show_error(
                    "Viso did not return an encrypted app secret (#esk). Make sure your Viso build supports key=v1.",
                );
                return;
            };
            let (Some(epk_secret), Some(epk_pub_hex)) =
                (pending.epk_secret, pending.epk_pub_hex.as_deref())
            else {
                crate::components::app::toasts::show_error(
                    "Missing ephemeral X25519 key for Viso secret decryption.",
                );
                return;
            };
            let epk_pub_vec = match data_encoding::HEXLOWER_PERMISSIVE
                .decode(epk_pub_hex.as_bytes())
            {
                Ok(v) => v,
                Err(err) => {
                    crate::components::app::toasts::show_error(format!(
                        "Corrupted Viso ephemeral public key: {err}"
                    ));
                    return;
                }
            };
            let epk_pub_arr = match <[u8; 32]>::try_from(epk_pub_vec.as_slice()) {
                Ok(arr) => arr,
                Err(_) => {
                    crate::components::app::toasts::show_error(
                        "Invalid Viso ephemeral public key length.",
                    );
                    return;
                }
            };

            let app_secret = match decrypt_viso_esk(
                esk,
                &epk_secret,
                &epk_pub_arr,
                &delegation.challenge,
            ) {
                Ok(s) => s,
                Err(err) => {
                    crate::components::app::toasts::show_error(err);
                    return;
                }
            };
            let signing_key = signing_key_from_viso_app_secret(&app_secret);
            let derived_id = signing_key.key_set_id().to_base58();
            let short_viso = bs58::encode(viso_pk.as_bytes())
                .into_string()
                .chars()
                .take(8)
                .collect::<String>();
            let default_name = format!("Viso {short_viso}");

            // Best-effort fetch of persona profile + ante PoW from Freenet
            let persona = fetch_viso_persona(&viso_pk).await.ok();
            let display_name = persona
                .as_ref()
                .and_then(|p| p.profile.as_ref())
                .map(|pr| pr.name.trim().to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or(default_name);

            BOARDS.with_mut(|boards| {
                if let Some(existing) = boards.profiles.iter_mut().find(|p| p.id == derived_id) {
                    existing.viso_pk = Some(viso_pk);
                    if let Some(ref pers) = persona {
                        existing.viso_ante_bits = pers.ante_bits;
                        existing.viso_poh_github = pers.has_poh_github;
                        if let Some(ref mut proof) = existing.viso_proof {
                            if proof.viso_pk == viso_pk && pers.ante.is_some() {
                                proof.ante = pers.ante.clone();
                            }
                        }
                    }
                    existing.updated_at = now_ms_u64();
                } else {
                    let mut profile = IdentityProfile::new(display_name.clone(), signing_key);
                    profile.viso_pk = Some(viso_pk);
                    if let Some(ref pers) = persona {
                        profile.viso_ante_bits = pers.ante_bits;
                        profile.viso_poh_github = pers.has_poh_github;
                    }
                    boards.profiles.push(profile);
                }
            });
            if let Err(e) = save_boards_and_wait().await {
                crate::components::app::toasts::show_error(format!(
                    "Imported Viso identity \"{display_name}\", but failed to save to local storage: {e}"
                ));
                return;
            }
            let ante_note = persona
                .as_ref()
                .and_then(|p| p.ante_bits)
                .map(|b| format!(" (ante {b}-bit PoW)"))
                .unwrap_or_default();
            info!("Imported/restored deterministic Viso identity {derived_id}{ante_note}");
            crate::components::app::toasts::show(format!(
                "Viso identity \"{display_name}\" ready{ante_note}."
            ));
            crate::components::device_drawer::open(
                crate::components::device_drawer::DeviceTab::Identities,
            );
        }
        VisoConnectMode::BindDelegation {
            profile_id,
            member_vk_bytes,
        } => {
            let member_id = MemberId::from_bytes(member_vk_bytes);
            let persona = fetch_viso_persona(&viso_pk).await.ok();
            let ante = persona.as_ref().and_then(|p| p.ante.clone());
            let proof = build_viso_identity_proof(viso_pk, delegation, ante);
            match proof.verify(&member_id) {
                Ok(ante_bits) => {
                    let mut found = false;
                    BOARDS.with_mut(|boards| {
                        if let Some(p) = boards.profiles.iter_mut().find(|p| p.id == profile_id) {
                            p.viso_pk = Some(viso_pk);
                            p.viso_proof = Some(proof);
                            p.viso_ante_bits =
                                ante_bits.or_else(|| persona.as_ref().and_then(|x| x.ante_bits));
                            p.viso_poh_github = persona.as_ref().is_some_and(|x| x.has_poh_github);
                            p.updated_at = now_ms_u64();
                            found = true;
                        }
                    });
                    if !found {
                        crate::components::app::toasts::show_error(
                            "Could not bind Viso certificate: target identity profile was not found on this device.",
                        );
                        return;
                    }
                    if let Err(e) = save_boards_and_wait().await {
                        crate::components::app::toasts::show_error(format!(
                            "Bound Viso certificate, but failed to save to local storage: {e}"
                        ));
                        return;
                    }
                    let bits_label = ante_bits
                        .map(|b| format!(" with {b}-bit ante PoW"))
                        .unwrap_or_default();
                    crate::components::app::toasts::show(format!(
                        "Viso on-chain certificate bound{bits_label}."
                    ));
                    crate::components::device_drawer::open(
                        crate::components::device_drawer::DeviceTab::Identities,
                    );
                }
                Err(e) => {
                    crate::components::app::toasts::show_error(format!(
                        "Viso certificate verification failed: {e}"
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::compute_viso_location_bases;

    #[test]
    fn self_hosted_peer_domain_preserves_contract_path_in_return_url() {
        let id = crate::util::DEFAULT_SITE_CONTRACT_ID;
        let path = format!("/v1/contract/web/{id}/");
        let (viso_origin, return_url, return_base, canonical) =
            compute_viso_location_bases("https:", "my-peer-address.com", &path);
        assert_eq!(viso_origin, "https://my-peer-address.com");
        assert_eq!(
            return_url,
            format!("https://my-peer-address.com/v1/contract/web/{id}/")
        );
        assert_eq!(return_base, return_url);
        assert_eq!(canonical, format!("http://127.0.0.1:7509/v1/contract/web/{id}/"));
    }

    #[test]
    fn top_level_custom_domain_without_contract_path_uses_root_and_public_proxy() {
        let (viso_origin, return_url, return_base, canonical) =
            compute_viso_location_bases("https:", "fora.example.org", "/");
        assert_eq!(viso_origin, crate::util::PUBLIC_FREENET_PROXY_ORIGIN);
        assert_eq!(return_url, "https://fora.example.org/");
        assert_eq!(return_base, "https://fora.example.org/");
        assert_eq!(canonical, "https://fora.example.org/");
    }

    #[test]
    fn local_node_and_mirror_contract_paths_work_cleanly() {
        let (viso_origin, return_url, _, canonical) = compute_viso_location_bases(
            "http:",
            "127.0.0.1:7509",
            "/v1/contract/web/CustomMirror123/index.html",
        );
        assert_eq!(viso_origin, "http://127.0.0.1:7509");
        assert_eq!(
            return_url,
            "http://127.0.0.1:7509/v1/contract/web/CustomMirror123/"
        );
        assert_eq!(canonical, return_url);
    }
}
