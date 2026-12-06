//! Export and restore the identities and local state this device holds.
//!
//! Board content lives on Freenet, but the signing keys, private-board secrets
//! and local preferences live only in the delegate store. This backup captures
//! them; it does not include the raw image bytes or composer upload queues.

use crate::board_data::{Boards, IdentityProfile};
use crate::components::app::BOARDS;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use dioxus::prelude::ReadableExt;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use wasm_bindgen::JsCast;
use zeroize::Zeroize;

const BACKUP_MAGIC: &[u8] = b"FORABK01";
const MIN_PASSPHRASE: usize = 8;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const CURRENT_BACKUP_FORMAT: u32 = 3;

#[derive(Serialize, Deserialize)]
pub struct BackupV1 {
    format: u32,
    created_at: i64,
    boards: Boards,
    /// `BoardData.secrets` is skipped by serde, so it travels separately.
    secrets: HashMap<KeySetId, HashMap<u32, [u8; 32]>>,
    current_secret_versions: HashMap<KeySetId, u32>,
    /// `DmBackupV1` bytes exported by the DM delegate. Optional so format 1
    /// backups still import.
    #[serde(default)]
    dm: Option<Vec<u8>>,
    /// Optional HD Master Seed store so full encrypted `.forabk` backups also
    /// carry the 24-word Master Seed and sync settings seamlessly.
    #[serde(default)]
    master_seed: Option<crate::util::hd_wallet::MasterSeedStoreV1>,
}

/// Legacy pre-PQ (format 1 or 2) profile record used to rescue 32-byte signing
/// seeds on cutover to hybrid post-quantum identities.
#[derive(Deserialize)]
struct LegacyBackupProfile {
    name: String,
    signing_key: ed25519_dalek::SigningKey,
    #[serde(default)]
    mail_address: Option<String>,
    #[serde(default)]
    updated_at: u64,
    #[serde(default)]
    viso_pk: Option<ed25519_dalek::VerifyingKey>,
}

#[derive(Deserialize)]
struct LegacyBackupBoards {
    #[serde(default)]
    profiles: Vec<LegacyBackupProfile>,
    #[serde(default)]
    blocked_image_hashes: Vec<[u8; 32]>,
    #[serde(default)]
    auto_renew_images: bool,
    #[serde(default)]
    last_auto_renew_at: i64,
}

#[derive(Deserialize)]
struct LegacyBackupV2 {
    format: u32,
    #[serde(default)]
    boards: Option<LegacyBackupBoards>,
    #[serde(default)]
    dm: Option<Vec<u8>>,
}

enum DecodedBackup {
    Current(Box<BackupV1>),
    Legacy(LegacyBackupV2),
}

fn decode_backup_payload(plain: &[u8]) -> Result<DecodedBackup, String> {
    if let Ok(backup) = fora_core::cbor_de::decode_slice::<BackupV1>(plain) {
        if backup.format == CURRENT_BACKUP_FORMAT {
            return Ok(DecodedBackup::Current(Box::new(backup)));
        }
        if backup.format == 0 || backup.format > CURRENT_BACKUP_FORMAT {
            return Err(format!("Unsupported backup format {}", backup.format));
        }
        // Format 1 or 2 with empty map/profiles can accidentally deserialize into BackupV1;
        // re-parse via LegacyBackupV2 so legacy handling runs uniformly.
    }
    let legacy = fora_core::cbor_de::decode_slice::<LegacyBackupV2>(plain)
        .map_err(|error| format!("This is not a Fora backup: {error}"))?;
    if legacy.format == 1 || legacy.format == 2 {
        Ok(DecodedBackup::Legacy(legacy))
    } else if legacy.format == CURRENT_BACKUP_FORMAT {
        // Re-run BackupV1 decode to surface the exact deserialization error.
        fora_core::cbor_de::decode_slice::<BackupV1>(plain)
            .map(|backup| DecodedBackup::Current(Box::new(backup)))
            .map_err(|error| format!("This is not a Fora backup: {error}"))
    } else {
        Err(format!("Unsupported backup format {}", legacy.format))
    }
}

pub async fn export_bytes() -> Result<Vec<u8>, String> {
    let dm = match crate::components::app::dm_delegate::send_request(
        fora_dm_core::delegate::DmDelegateRequestMsg::ExportBackup,
    )
    .await
    {
        Ok(fora_dm_core::delegate::DmDelegateResponseMsg::Backup { bytes }) => Some(bytes),
        Ok(fora_dm_core::delegate::DmDelegateResponseMsg::Error { message }) => {
            dioxus::logger::tracing::warn!(
                "DM backup export returned an error; continuing without DM keys: {message}"
            );
            None
        }
        Ok(other) => {
            dioxus::logger::tracing::warn!(
                "Unexpected DM backup response; continuing without DM keys: {other:?}"
            );
            None
        }
        Err(error) => {
            dioxus::logger::tracing::warn!(
                "DM delegate unavailable during backup; continuing without DM keys: {error}"
            );
            None
        }
    };
    if let Some(bytes) = &dm {
        if let Ok(parsed) = fora_core::cbor_de::decode_slice::<fora_dm_core::delegate::DmBackupV1>(
            bytes.as_slice(),
        ) {
            dioxus::logger::tracing::info!(
                "DM backup export: {} identities, {} conversation keys",
                parsed.identities.len(),
                parsed
                    .identities
                    .iter()
                    .map(|identity| identity.keys.len())
                    .sum::<usize>()
            );
        }
    }

    let boards = BOARDS.peek();
    let mut secrets = HashMap::new();
    let mut current_secret_versions = HashMap::new();
    for (key, board) in &boards.map {
        if !board.secrets.is_empty() {
            secrets.insert(*key, board.secrets.clone());
        }
        if let Some(version) = board.current_secret_version {
            current_secret_versions.insert(*key, version);
        }
    }
    let backup = BackupV1 {
        format: CURRENT_BACKUP_FORMAT,
        created_at: chrono::Utc::now().timestamp_millis(),
        boards: boards.clone(),
        secrets,
        current_secret_versions,
        dm,
        master_seed: crate::util::hd_wallet::HD_STORE.peek().clone(),
    };
    let mut buffer = Vec::new();
    ciborium::ser::into_writer(&backup, &mut buffer)
        .map_err(|error| format!("Could not build the backup: {error}"))?;
    Ok(buffer)
}

async fn import_dm_backup_to_delegate(dm_bytes: Vec<u8>) -> Result<(), String> {
    if let Ok(parsed) = fora_core::cbor_de::decode_slice::<fora_dm_core::delegate::DmBackupV1>(
        dm_bytes.as_slice(),
    ) {
        dioxus::logger::tracing::info!(
            "DM backup import: {} identities, {} conversation keys",
            parsed.identities.len(),
            parsed
                .identities
                .iter()
                .map(|identity| identity.keys.len())
                .sum::<usize>()
        );
    }
    match crate::components::app::dm_delegate::send_request(
        fora_dm_core::delegate::DmDelegateRequestMsg::ImportBackup { bytes: dm_bytes },
    )
    .await?
    {
        fora_dm_core::delegate::DmDelegateResponseMsg::Ok => Ok(()),
        fora_dm_core::delegate::DmDelegateResponseMsg::Error { message } => {
            Err(format!("DM backup import failed: {message}"))
        }
        other => Err(format!("DM backup import returned unexpected response: {other:?}")),
    }
}

/// Summary of what restoring a backup will replace on this device, computed
/// without modifying local state so the UI can ask for explicit confirmation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupRestoreImpact {
    /// True when the backup carries an HD Master Seed different from the one
    /// currently stored on this device.
    pub replaces_master_seed: bool,
    /// Number of existing non-spectator forums on this device that share a key
    /// with a forum in the backup and will be replaced by the backup copy.
    pub replaced_forums: usize,
}

/// Decrypt and inspect a backup payload in memory without modifying local state.
pub fn inspect_bytes_impact(bytes: &[u8], passphrase: &str) -> Result<BackupRestoreImpact, String> {
    let mut plain = open_backup(bytes, passphrase)?;
    let decoded = decode_backup_payload(plain.as_slice());
    plain.zeroize();
    let decoded = decoded?;

    match decoded {
        DecodedBackup::Current(backup) => {
            let current_seed = crate::util::hd_wallet::HD_STORE
                .peek()
                .as_ref()
                .map(|s| s.master_seed);
            let replaces_master_seed = backup.master_seed.as_ref().is_some_and(|incoming| {
                current_seed.is_some_and(|cur| cur != incoming.master_seed)
            });
            let replaced_forums = {
                let boards = BOARDS.peek();
                backup
                    .boards
                    .map
                    .keys()
                    .filter(|vk| {
                        boards
                            .map
                            .get(vk)
                            .is_some_and(|existing| !existing.spectator)
                    })
                    .count()
            };
            Ok(BackupRestoreImpact {
                replaces_master_seed,
                replaced_forums,
            })
        }
        DecodedBackup::Legacy(_) => Ok(BackupRestoreImpact::default()),
    }
}

/// Decode and inspect copy-pasted encrypted backup text without modifying local state.
pub fn inspect_encrypted_text_impact(
    text: &str,
    passphrase: &str,
) -> Result<BackupRestoreImpact, String> {
    let bytes = decode_backup_text(text)?;
    inspect_bytes_impact(&bytes, passphrase)
}

/// Merge a backup into the current store. Boards in the file win; local-only
/// preferences from this device are kept when the file has none.
pub async fn import_bytes(bytes: &[u8], passphrase: &str) -> Result<usize, String> {
    let mut plain = open_backup(bytes, passphrase)?;
    let decoded = decode_backup_payload(plain.as_slice());
    plain.zeroize();
    let decoded = decoded?;

    // The initial delegate load replaces BOARDS when it finishes. Importing
    // before that point would be wiped by the load; wait briefly for it.
    let deadline = crate::util::get_current_system_time() + std::time::Duration::from_secs(3);
    while !*crate::components::app::BOARDS_LOADED.peek()
        && crate::util::get_current_system_time() < deadline
    {
        crate::util::sleep(std::time::Duration::from_millis(50)).await;
    }

    match decoded {
        DecodedBackup::Current(backup) => {
            let backup = *backup;
            dioxus::logger::tracing::info!(
                "Backup (v{}) decoded: {} forums, boards_loaded={}",
                backup.format,
                backup.boards.map.len(),
                *crate::components::app::BOARDS_LOADED.peek()
            );

            // Step 1: Import DM backup first BEFORE detaching foreign HD links or
            // mutating BOARDS/HD_STORE so a DM delegate failure leaves local state untouched.
            let had_dm_backup = backup.dm.is_some();
            if let Some(dm_bytes) = backup.dm {
                import_dm_backup_to_delegate(dm_bytes).await?;
            }

            // Step 2: Persist incoming HD master seed to the delegate BEFORE detaching
            // foreign boards so a delegate error never detaches boards without switching seeds.
            let prev_hd_store = crate::util::hd_wallet::HD_STORE.peek().clone();
            let current_seed = prev_hd_store.as_ref().map(|s| s.master_seed);
            let incoming_different_seed = backup
                .master_seed
                .as_ref()
                .filter(|ms| current_seed.is_some_and(|cur| cur != ms.master_seed))
                .map(|ms| ms.master_seed);

            let merged_master_seed = if let Some(ref ms) = backup.master_seed {
                let merged_ms = merge_hd_master_seed(prev_hd_store.as_ref(), ms);
                crate::components::app::chat_delegate::store_master_seed_to_delegate(&merged_ms)
                    .await?;
                Some(merged_ms)
            } else {
                None
            };

            // Step 3: Apply boards snapshot with rollback on delegate write failure.
            let prev_boards = BOARDS.peek().clone();
            let prev_delegate_had_boards = *crate::components::app::DELEGATE_HAD_BOARDS.peek();
            let imported_keys: Vec<KeySetId> = backup.boards.map.keys().copied().collect();
            let mut imported = 0usize;
            BOARDS.with_mut(|boards| {
                if let Some(ref new_seed) = incoming_different_seed {
                    crate::util::hd_wallet::detach_foreign_hd_links(boards, new_seed);
                }
                for (key, mut board) in backup.boards.map {
                    if let Some(versions) = backup.secrets.get(&key) {
                        board.secrets = versions.clone();
                    }
                    if let Some(version) = backup.current_secret_versions.get(&key) {
                        board.current_secret_version = Some(*version);
                    }
                    boards.map.insert(key, board);
                    imported += 1;
                }
                // Merge identity profiles (deduplicating by id or root verifying key
                // and preserving/upgrading PoW, Viso, and GhostKey proofs from the backup).
                for profile in backup.boards.profiles {
                    boards.remember_profile(profile);
                }
                for key in backup.boards.board_order {
                    if !boards.board_order.contains(&key) {
                        boards.board_order.push(key);
                    }
                }
                for key in backup.boards.archived {
                    if !boards.archived.contains(&key) {
                        boards.archived.push(key);
                    }
                }
                // An imported board must not stay tombstoned from an earlier removal:
                // the next load would drop the copy the backup just restored.
                let import_now = fora_core::board_state::rate_limit::system_time_ms(
                    crate::util::get_current_system_time(),
                );
                for key in &imported_keys {
                    boards.mark_board_joined(*key, import_now);
                }
                boards.auto_renew_images = backup.boards.auto_renew_images;
                boards.last_auto_renew_at = backup.boards.last_auto_renew_at;
                for hash in backup.boards.blocked_image_hashes {
                    if !boards.blocked_image_hashes.contains(&hash) {
                        boards.blocked_image_hashes.push(hash);
                    }
                }
                if backup.boards.current_board_key.is_some() {
                    boards.current_board_key = backup.boards.current_board_key;
                }
            });
            if imported > 0 {
                // The store is no longer empty; an empty-map guard must not block this
                // save if a concurrent load produced no boards.
                *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
            }
            dioxus::logger::tracing::info!("Backup imported {imported} boards; saving");
            let save_result: Result<(), String> = async {
                crate::components::app::chat_delegate::save_boards_direct().await?;
                let persisted =
                    crate::components::app::chat_delegate::stored_boards_contain(&imported_keys)
                        .await?;
                if !persisted {
                    return Err(
                        "The backup was written but the delegate does not contain every forum"
                            .to_string(),
                    );
                }
                Ok(())
            }
            .await;

            if let Err(err) = save_result {
                // Roll back in-memory BOARDS and restore previous master seed in delegate if needed.
                *BOARDS.write() = prev_boards;
                *crate::components::app::DELEGATE_HAD_BOARDS.write() = prev_delegate_had_boards;
                if backup.master_seed.is_some() {
                    if let Some(ref prev_ms) = prev_hd_store {
                        let _ = crate::components::app::chat_delegate::store_master_seed_to_delegate(
                            prev_ms,
                        )
                        .await;
                    }
                }
                return Err(err);
            }

            if let Some(ms) = merged_master_seed {
                crate::util::hd_wallet::apply_loaded_hd_store(Some(ms));
            }
            if had_dm_backup {
                let _ = crate::components::app::dm_contract::load_conversations().await;
            }
            dioxus::logger::tracing::info!(
                "Backup saved; FORUMS has {} forums",
                BOARDS.peek().map.len()
            );

            Ok(imported)
        }
        DecodedBackup::Legacy(legacy) => {
            let mut rescued_profiles = 0usize;
            if let Some(legacy_boards) = legacy.boards {
                BOARDS.with_mut(|boards| {
                    for lp in legacy_boards.profiles {
                        let seed = lp.signing_key.to_bytes();
                        if seed == [0u8; 32] {
                            continue;
                        }
                        let sk = ForaSigningKey::from_bytes(&seed);
                        let mut profile = IdentityProfile::new(lp.name, sk);
                        profile.mail_address = lp.mail_address;
                        profile.updated_at = lp.updated_at;
                        profile.viso_pk = lp.viso_pk;
                        boards.remember_profile(profile);
                        rescued_profiles += 1;
                    }
                    boards.auto_renew_images = legacy_boards.auto_renew_images;
                    boards.last_auto_renew_at = legacy_boards.last_auto_renew_at;
                    for hash in legacy_boards.blocked_image_hashes {
                        if !boards.blocked_image_hashes.contains(&hash) {
                            boards.blocked_image_hashes.push(hash);
                        }
                    }
                });
            }
            dioxus::logger::tracing::info!(
                "Legacy v{} backup rescued {} identity profile(s) to hybrid PQ keys",
                legacy.format,
                rescued_profiles
            );
            crate::components::app::chat_delegate::save_boards_direct().await?;
            if let Some(dm_bytes) = legacy.dm {
                // dm-delegate auto-migrates legacy v2 DM backups into v3 PQ format.
                import_dm_backup_to_delegate(dm_bytes).await?;
                let _ = crate::components::app::dm_contract::load_conversations().await;
            }
            Ok(rescued_profiles)
        }
    }
}

/// Wrap the cleartext CBOR backup. The file starts with `FORABK01`, then a
/// 16-byte salt, a 12-byte nonce, and the ChaCha20-Poly1305 ciphertext.
pub fn seal_backup(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err("Use a passphrase of at least 8 characters.".to_string());
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);
    let mut key = derive_backup_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| "Could not encrypt the backup.".to_string());
    key.zeroize();
    let ciphertext = encrypted?;
    let mut out = Vec::with_capacity(BACKUP_MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(BACKUP_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a sealed backup. Only passphrase-encrypted `FORABK01` files are
/// accepted.
pub fn open_backup(bytes: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    if !bytes.starts_with(BACKUP_MAGIC) {
        return Err("This is not an encrypted Fora backup.".to_string());
    }
    if bytes.len() < BACKUP_MAGIC.len() + SALT_LEN + NONCE_LEN + 16 {
        return Err("This backup file is incomplete.".to_string());
    }
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return Err("Enter the backup passphrase (at least 8 characters).".to_string());
    }
    let salt_at = BACKUP_MAGIC.len();
    let nonce_at = salt_at + SALT_LEN;
    let body_at = nonce_at + NONCE_LEN;
    let salt: [u8; SALT_LEN] = bytes[salt_at..nonce_at]
        .try_into()
        .map_err(|_| "This backup file is incomplete.".to_string())?;
    let nonce = Nonce::from_slice(&bytes[nonce_at..body_at]);
    let mut key = derive_backup_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    let decrypted = cipher
        .decrypt(nonce, &bytes[body_at..])
        .map_err(|_| "Wrong passphrase, or the backup file is damaged.".to_string());
    key.zeroize();
    decrypted
}

fn derive_backup_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|error| format!("Could not prepare the passphrase: {error}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|error| format!("Could not derive the backup key: {error}"))?;
    Ok(key)
}

const TEXT_BACKUP_PREFIX: &str = "FORABK01:";

/// Encode sealed (`FORABK01`) backup bytes into a portable copy-pasteable string.
pub fn encode_backup_text(sealed: &[u8]) -> String {
    use base64::Engine;
    format!(
        "{TEXT_BACKUP_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(sealed)
    )
}

/// Decode a copy-pasted encrypted backup string back into raw sealed bytes.
pub fn decode_backup_text(text: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err("Paste an encrypted backup string first.".to_string());
    }
    let b64 = compact
        .strip_prefix(TEXT_BACKUP_PREFIX)
        .unwrap_or(compact.as_str());
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "This is not a valid Fora encrypted backup string.".to_string())?;
    if !bytes.starts_with(BACKUP_MAGIC) {
        return Err("This is not an encrypted Fora backup.".to_string());
    }
    Ok(bytes)
}

/// Export an encrypted backup as a copy-pasteable string (useful inside
/// sandboxed webviews / hosted gateways where file downloads may be restricted).
pub async fn export_encrypted_text(passphrase: &str) -> Result<String, String> {
    let mut plain = export_bytes().await?;
    let sealed = seal_backup(&plain, passphrase);
    plain.zeroize();
    let bytes = sealed?;
    Ok(encode_backup_text(&bytes))
}

/// Restore a backup from a copy-pasted encrypted backup string.
pub async fn import_encrypted_text(text: &str, passphrase: &str) -> Result<usize, String> {
    let bytes = decode_backup_text(text)?;
    import_bytes(&bytes, passphrase).await
}

/// Download the backup through a temporary object URL.
pub async fn download(passphrase: &str) -> Result<(), String> {
    let mut plain = export_bytes().await?;
    let sealed = seal_backup(&plain, passphrase);
    plain.zeroize();
    let bytes = sealed?;
    let parts = js_sys::Array::new();
    parts.push(&js_sys::Uint8Array::from(bytes.as_slice()));
    let blob = web_sys::Blob::new_with_u8_array_sequence(&parts)
        .map_err(|error| format!("Could not create the backup file: {error:?}"))?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|error| format!("Could not create the download link: {error:?}"))?;
    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or("No browser document")?;
    let anchor = document
        .create_element("a")
        .map_err(|error| format!("Could not create the link: {error:?}"))?;
    let date = chrono::Utc::now().format("%Y%m%d-%H%M");
    anchor.set_attribute("href", &url).ok();
    anchor
        .set_attribute("download", &format!("fora-backup-{date}.cbor"))
        .ok();
    // Some browsers only start a download for an anchor attached to the page.
    if let Some(body) = document.body() {
        let _ = body.append_child(&anchor);
    }
    if let Ok(html) = anchor.clone().dyn_into::<web_sys::HtmlElement>() {
        html.click();
    }
    anchor.remove();
    // Revoke the temporary object URL after the browser has started the download
    // so exported private key material does not stay pinned in memory.
    crate::util::safe_spawn_local(async move {
        crate::util::sleep(std::time::Duration::from_secs(5)).await;
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    Ok(())
}

/// File currently chosen in the restore input, without clearing it. The
/// change handler uses this; only the restore action consumes the file.
pub fn peek_selected_file(input_id: &str) -> Option<web_sys::File> {
    let document = web_sys::window()?.document()?;
    let input = document
        .get_element_by_id(input_id)?
        .dyn_into::<web_sys::HtmlInputElement>()
        .ok()?;
    input.files()?.get(0)
}

/// Clear the restore file input after a completed restore.
pub fn clear_selected_file(input_id: &str) {
    let Some(document) = web_sys::window().and_then(|window| window.document()) else {
        return;
    };
    let Some(input) = document
        .get_element_by_id(input_id)
        .and_then(|element| element.dyn_into::<web_sys::HtmlInputElement>().ok())
    else {
        return;
    };
    input.set_value("");
}

/// Merge an imported HD master seed with the device's current store when both
/// share the same 32-byte seed so derivation counters and vault revision never
/// regress in either delegate storage or in-memory `HD_STORE`.
fn merge_hd_master_seed(
    prev: Option<&crate::util::hd_wallet::MasterSeedStoreV1>,
    incoming: &crate::util::hd_wallet::MasterSeedStoreV1,
) -> crate::util::hd_wallet::MasterSeedStoreV1 {
    match prev {
        Some(cur) if cur.master_seed == incoming.master_seed => {
            let mut merged = cur.clone();
            merged.next_profile_index = merged.next_profile_index.max(incoming.next_profile_index);
            merged.next_board_owner_index = merged
                .next_board_owner_index
                .max(incoming.next_board_owner_index);
            merged.last_vault_revision =
                merged.last_vault_revision.max(incoming.last_vault_revision);
            merged.backup_confirmed_at =
                merged.backup_confirmed_at.or(incoming.backup_confirmed_at);
            merged.backup_nudge_dismissed_at = merged
                .backup_nudge_dismissed_at
                .or(incoming.backup_nudge_dismissed_at);
            merged.vault_sync_enabled = incoming.vault_sync_enabled;
            merged
        }
        _ => incoming.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passphrase_round_trips_and_a_wrong_one_fails() {
        let sealed = seal_backup(b"board-keys", "correct horse").unwrap();
        assert!(sealed.starts_with(BACKUP_MAGIC));
        assert_eq!(open_backup(&sealed, "correct horse").unwrap(), b"board-keys");
        assert!(open_backup(&sealed, "wrong passphrase").is_err());
    }

    #[test]
    fn a_short_passphrase_is_rejected() {
        assert!(seal_backup(b"x", "short").is_err());
    }

    #[test]
    fn an_unencrypted_file_is_rejected() {
        assert!(open_backup(b"legacy-cbor", "correct horse").is_err());
    }

    #[test]
    fn text_backup_round_trips_with_whitespace() {
        let sealed = seal_backup(b"board-keys", "correct horse").unwrap();
        let encoded = encode_backup_text(&sealed);
        assert!(encoded.starts_with(TEXT_BACKUP_PREFIX));
        let wrapped = format!("  {}\n  {} ", &encoded[..16], &encoded[16..]);
        let decoded = decode_backup_text(&wrapped).unwrap();
        assert_eq!(open_backup(&decoded, "correct horse").unwrap(), b"board-keys");
    }

    #[test]
    fn legacy_v2_backup_rescues_profiles_and_dm_bytes() {
        #[derive(Serialize)]
        struct OldProfile {
            id: String,
            name: String,
            signing_key: ed25519_dalek::SigningKey,
            updated_at: u64,
        }
        #[derive(Serialize)]
        struct OldBoards {
            map: HashMap<ed25519_dalek::VerifyingKey, String>,
            profiles: Vec<OldProfile>,
        }
        #[derive(Serialize)]
        struct OldBackup {
            format: u32,
            created_at: i64,
            boards: OldBoards,
            dm: Option<Vec<u8>>,
        }

        let seed = [0x42u8; 32];
        let old_sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let old_vk = old_sk.verifying_key();
        let mut old_map = HashMap::new();
        old_map.insert(old_vk, "legacy-board-state".to_string());
        let old_backup = OldBackup {
            format: 2,
            created_at: 1_700_000_000_000,
            boards: OldBoards {
                map: old_map,
                profiles: vec![OldProfile {
                    id: bs58::encode(old_vk.as_bytes()).into_string(),
                    name: "Alice".to_string(),
                    signing_key: old_sk,
                    updated_at: 123,
                }],
            },
            dm: Some(vec![1, 2, 3, 4]),
        };
        let mut buf = Vec::new();
        ciborium::ser::into_writer(&old_backup, &mut buf).unwrap();

        match decode_backup_payload(&buf).expect("legacy v2 backup decodes") {
            DecodedBackup::Legacy(legacy) => {
                assert_eq!(legacy.format, 2);
                assert_eq!(legacy.dm, Some(vec![1, 2, 3, 4]));
                let boards = legacy.boards.expect("legacy boards present");
                assert_eq!(boards.profiles.len(), 1);
                assert_eq!(boards.profiles[0].name, "Alice");
                assert_eq!(boards.profiles[0].signing_key.to_bytes(), seed);
            }
            DecodedBackup::Current(_) => panic!("expected legacy decode"),
        }
    }

    #[test]
    fn merge_hd_master_seed_preserves_higher_counters_for_same_seed() {
        let mut cur = crate::util::hd_wallet::MasterSeedStoreV1::from_seed([7u8; 32]);
        cur.next_profile_index = 5;
        cur.next_board_owner_index = 4;
        cur.last_vault_revision = 9;
        cur.backup_confirmed_at = Some(200);

        let mut incoming = crate::util::hd_wallet::MasterSeedStoreV1::from_seed([7u8; 32]);
        incoming.next_profile_index = 2;
        incoming.next_board_owner_index = 6;
        incoming.last_vault_revision = 3;
        incoming.vault_sync_enabled = false;

        let merged = merge_hd_master_seed(Some(&cur), &incoming);
        assert_eq!(merged.next_profile_index, 5);
        assert_eq!(merged.next_board_owner_index, 6);
        assert_eq!(merged.last_vault_revision, 9);
        assert_eq!(merged.backup_confirmed_at, Some(200));
        assert!(!merged.vault_sync_enabled);
    }
}
