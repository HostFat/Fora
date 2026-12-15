//! Client synchronization, authority checks, text redaction, and community soft
//! moderation overlay evaluation (`fora-mod-overlay-contract`).

use crate::board_data::{has_moderation_power, BoardData};
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::{BoardModOverlayPrefsV1, BOARDS, MOD_OVERLAY_PREFS};
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::board_state::roles::ModerationPower;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_mod_overlay_core::{
    identity_key_set_id, CoModeratorRecordV1, DirectorySettingsPayloadV1, ModDirectoryStateV1,
    ModOverlayContractStateV1, ModOverlayParametersV1, ModOverlayScopeV1, ModOverlayStateV1,
    OverlayActionEntryV1, OverlayActionKindV1, OverlayActionPayloadV1, OverlayListingPayloadV1,
    OverlayProfilePayloadV1, OverlayTextV1, RedactionRuleV1,
    SelfLeavePayloadV1, SignedDirectorySettingsV1, SignedOverlayListingV1, SignedOverlayProfileV1,
    SignedSelfLeaveV1, SigningKeySet, VerifyingKeySet as OverlayVk, IDENTITY_KEY_ALGS,
    MAX_STATE_BYTES,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, Parameters, UpdateData};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

pub static MOD_DIRECTORIES: GlobalSignal<HashMap<KeySetId, ModDirectoryStateV1>> =
    Global::new(HashMap::new);
pub static MOD_OVERLAYS: GlobalSignal<HashMap<(KeySetId, [u8; 32]), ModOverlayStateV1>> =
    Global::new(HashMap::new);

#[derive(Clone, Debug)]
enum TargetKind {
    Directory(KeySetId),
    Overlay(KeySetId, [u8; 32], OverlayVk),
}

static INSTANCE_TARGETS: LazyLock<Mutex<HashMap<ContractInstanceId, TargetKind>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PROBED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static PUBLISHED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut p) = PROBED_INSTANCES.lock() {
        p.clear();
    }
    if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
        pubd.clear();
    }
}

/// Collect and clear all known mod-directory and overlay contract instances for `owner`.
pub fn collect_and_clear_board_contracts(owner: KeySetId) -> Vec<ContractInstanceId> {
    let mut ids = vec![*directory_key(owner).id()];
    if let Ok(mut map) = INSTANCE_TARGETS.lock() {
        map.retain(|id, target| {
            let belongs = match target {
                TargetKind::Directory(o) | TargetKind::Overlay(o, _, _) => *o == owner,
            };
            if belongs {
                ids.push(*id);
            }
            !belongs
        });
    }
    if let Ok(mut p) = PROBED_INSTANCES.lock() {
        for id in &ids {
            p.remove(id);
        }
    }
    MOD_DIRECTORIES.with_mut(|m| {
        m.remove(&owner);
    });
    MOD_OVERLAYS.with_mut(|m| {
        m.retain(|(o, _), _| *o != owner);
    });
    ids
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn hybrid_sk(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), IDENTITY_KEY_ALGS)
        .map_err(|e| format!("Failed to derive moderation overlay signing key: {e:?}"))
}

fn root_owner_signing_key(bd: &BoardData, owner: KeySetId) -> Option<ForaSigningKey> {
    if let Some(sk) = &bd.owner_sk {
        if sk.key_set_id() == owner {
            return Some(sk.clone());
        }
    }
    if bd.self_sk.key_set_id() == owner {
        return Some(bd.self_sk.clone());
    }
    bd.owner_sk.clone()
}

pub fn directory_params(owner: KeySetId) -> ModOverlayParametersV1 {
    ModOverlayParametersV1::board_directory(owner.to_bytes())
}

pub fn directory_key(owner: KeySetId) -> ContractKey {
    let params = directory_params(owner);
    let key = contract_key_for(
        WasmAsset::ModOverlayContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TARGETS.lock() {
        m.insert(*key.id(), TargetKind::Directory(owner));
    }
    key
}

pub fn overlay_params(owner: KeySetId, founder_vk: OverlayVk) -> ModOverlayParametersV1 {
    ModOverlayParametersV1::overlay(owner.to_bytes(), founder_vk)
}

pub fn overlay_key(owner: KeySetId, founder_vk: OverlayVk) -> ContractKey {
    let fid = identity_key_set_id(&founder_vk);
    let params = overlay_params(owner, founder_vk.clone());
    let key = contract_key_for(
        WasmAsset::ModOverlayContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TARGETS.lock() {
        m.insert(*key.id(), TargetKind::Overlay(owner, fid, founder_vk));
    }
    key
}

pub fn is_mod_overlay_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    INSTANCE_TARGETS
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&id))
}

fn ensure_instance_loaded(key: ContractKey) {
    let cid = *key.id();
    #[cfg(feature = "no-sync")]
    {
        let _ = cid;
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if let Ok(mut p) = PROBED_INSTANCES.lock() {
            if !p.insert(cid) {
                return;
            }
        }
        crate::util::safe_spawn_local(async move {
            let req = ClientRequest::ContractOp(ContractRequest::Get {
                key: cid,
                return_contract_code: false,
                subscribe: true,
                blocking_subscribe: false,
            });
            if send_client_request(req).await.is_err() {
                if let Ok(mut p) = PROBED_INSTANCES.lock() {
                    p.remove(&cid);
                }
            }
        });
    }
}

pub fn ensure_directory_loaded(owner: KeySetId) {
    ensure_instance_loaded(directory_key(owner));
}

pub fn ensure_overlay_loaded(owner: KeySetId, founder_vk: OverlayVk) {
    ensure_instance_loaded(overlay_key(owner, founder_vk));
}

/// Also ensure any subscribed overlay whose full `VerifyingKeySet` is listed
/// in `MOD_DIRECTORIES` starts syncing automatically when the board opens.
pub fn ensure_subscribed_overlays_loaded(owner: KeySetId) {
    ensure_directory_loaded(owner);
    let bid = owner.to_base58();
    let subs: Vec<String> = MOD_OVERLAY_PREFS
        .peek()
        .get(&bid)
        .map(|p| p.subscribed_founders.clone())
        .unwrap_or_default();
    if subs.is_empty() {
        return;
    }
    let dir_listings = MOD_DIRECTORIES
        .peek()
        .get(&owner)
        .map(|d| d.registered_overlays.clone())
        .unwrap_or_default();
    for fid_b58 in subs {
        if let Ok(bytes) = bs58::decode(&fid_b58).into_vec() {
            if let Ok(fid) = <[u8; 32]>::try_from(bytes) {
                if let Some(listing) = dir_listings.get(&fid) {
                    ensure_overlay_loaded(owner, listing.founder_vk.clone());
                }
            }
        }
    }
}

fn merge_incoming_bytes(cid: ContractInstanceId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_STATE_BYTES {
        return;
    }
    let target = {
        let Ok(m) = INSTANCE_TARGETS.lock() else {
            return;
        };
        m.get(&cid).cloned()
    };
    let Some(target) = target else {
        return;
    };
    let Ok(incoming) = crate::util::try_from_cbor_slice::<ModOverlayContractStateV1>(raw) else {
        return;
    };

    match (target, incoming) {
        (TargetKind::Directory(owner), ModOverlayContractStateV1::Directory(inc)) => {
            if inc.verify(owner.to_bytes()).is_err() {
                return;
            }
            if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                pubd.insert(cid);
            }
            let mut dirs = MOD_DIRECTORIES.write();
            let entry = dirs.entry(owner).or_default();
            let _ = entry.merge(owner.to_bytes(), &inc);
        }
        (TargetKind::Overlay(owner, fid, founder_vk), ModOverlayContractStateV1::Overlay(inc)) => {
            if inc.verify(owner.to_bytes(), &founder_vk).is_err() {
                return;
            }
            if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                pubd.insert(cid);
            }
            let mut ovs = MOD_OVERLAYS.write();
            let entry = ovs.entry((owner, fid)).or_default();
            let _ = entry.merge(owner.to_bytes(), &founder_vk, &inc);
        }
        _ => {}
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            merge_incoming_bytes(*key.id(), state.as_ref());
        }
        ContractResponse::UpdateNotification { key, update } => {
            let cid = *key.id();
            match update {
                UpdateData::State(b) => merge_incoming_bytes(cid, b.as_ref()),
                UpdateData::Delta(b) => merge_incoming_bytes(cid, b.as_ref()),
                UpdateData::StateAndDelta { state, delta } => {
                    merge_incoming_bytes(cid, state.as_ref());
                    merge_incoming_bytes(cid, delta.as_ref());
                }
                _ => {}
            }
        }
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                pubd.insert(*key.id());
            }
        }
        _ => {}
    }
    Ok(())
}

fn seal_text(board_data: &BoardData, plain: &str) -> Result<OverlayTextV1, String> {
    let trimmed = plain.trim();
    if board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Public {
        return Ok(OverlayTextV1::Plain(trimmed.to_string()));
    }
    let (key, ver) = board_data
        .get_secret()
        .ok_or_else(|| "Missing private forum encryption key.".to_string())?;
    let (ciphertext, nonce) = encrypt_with_symmetric_key(key, trimmed.as_bytes(), ver);
    Ok(OverlayTextV1::Sealed {
        ciphertext,
        nonce,
        secret_version: ver,
    })
}

pub fn decode_overlay_text(board_data: &BoardData, text: &OverlayTextV1) -> String {
    match text {
        OverlayTextV1::Plain(s) => s.clone(),
        OverlayTextV1::Sealed {
            ciphertext,
            nonce,
            secret_version: _,
        } => {
            for (candidate, ver) in board_data.image_secret_candidates() {
                if let Ok(bytes) = decrypt_with_symmetric_key(&candidate, ciphertext, nonce, ver) {
                    if let Ok(s) = String::from_utf8(bytes) {
                        return s;
                    }
                }
            }
            "[Encrypted]".to_string()
        }
    }
}

async fn push_contract_state(
    key: ContractKey,
    params: ModOverlayParametersV1,
    state: ModOverlayContractStateV1,
) -> Result<(), String> {
    state.verify(&params)?;
    let cid = *key.id();

    match (&params.scope, &state) {
        (ModOverlayScopeV1::BoardDirectory, ModOverlayContractStateV1::Directory(inc)) => {
            let owner = KeySetId::from_bytes(params.board_owner);
            let mut dirs = MOD_DIRECTORIES.write();
            let entry = dirs.entry(owner).or_default();
            entry.merge(params.board_owner, inc)?;
        }
        (
            ModOverlayScopeV1::Overlay { founder_vk },
            ModOverlayContractStateV1::Overlay(inc),
        ) => {
            let owner = KeySetId::from_bytes(params.board_owner);
            let fid = identity_key_set_id(founder_vk);
            let mut ovs = MOD_OVERLAYS.write();
            let entry = ovs.entry((owner, fid)).or_default();
            entry.merge(params.board_owner, founder_vk, inc)?;
        }
        _ => return Err("Scope/state mismatch".to_string()),
    }

    #[cfg(feature = "no-sync")]
    {
        let _ = cid;
        return Ok(());
    }

    #[cfg(not(feature = "no-sync"))]
    {
        let merged = match &params.scope {
            ModOverlayScopeV1::BoardDirectory => {
                let owner = KeySetId::from_bytes(params.board_owner);
                ModOverlayContractStateV1::Directory(
                    MOD_DIRECTORIES.peek().get(&owner).cloned().unwrap_or_default(),
                )
            }
            ModOverlayScopeV1::Overlay { founder_vk } => {
                let owner = KeySetId::from_bytes(params.board_owner);
                let fid = identity_key_set_id(founder_vk);
                ModOverlayContractStateV1::Overlay(
                    MOD_OVERLAYS
                        .peek()
                        .get(&(owner, fid))
                        .cloned()
                        .unwrap_or_default(),
                )
            }
        };
        let bytes = to_cbor_vec(&merged);
        if bytes.len() > MAX_STATE_BYTES {
            return Err("Moderation overlay state exceeds limit.".to_string());
        }
        let already_published = PUBLISHED_INSTANCES
            .lock()
            .ok()
            .is_some_and(|p| p.contains(&cid));

        if already_published {
            let upd = ClientRequest::ContractOp(ContractRequest::Update {
                key: key.clone(),
                data: UpdateData::State(bytes.clone().into()),
            });
            if send_client_request(upd).await.is_ok() {
                return Ok(());
            }
        }

        let wasm_bytes = load_contract_code(WasmAsset::ModOverlayContract).await?;
        let container = ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(
            wasm_bytes.as_ref().clone().into(),
            Parameters::from(to_cbor_vec(&params)),
        )));
        let put = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::from(bytes.clone()),
            related_contracts: Default::default(),
            subscribe: true,
            blocking_subscribe: false,
        });
        match send_client_request(put).await {
            Ok(_) => {
                if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                    pubd.insert(cid);
                }
                Ok(())
            }
            Err(put_err) => {
                let upd = ClientRequest::ContractOp(ContractRequest::Update {
                    key,
                    data: UpdateData::State(bytes.into()),
                });
                send_client_request(upd)
                    .await
                    .map(|_| ())
                    .map_err(|_| put_err.to_string())
            }
        }
    }
}

/// Whether public community Moderators & Teams directory browsing is enabled on this board.
/// Default: ON for public boards, OFF for private boards (always overridable by owner).
pub fn is_public_directory_enabled(board_data: &BoardData) -> bool {
    let default_val =
        board_data.board_state.configuration.configuration.privacy_mode == PrivacyMode::Public;
    MOD_DIRECTORIES
        .read()
        .get(&board_data.owner_vk)
        .and_then(|d| d.owner_settings.as_ref())
        .and_then(|s| s.payload.public_directory_enabled)
        .unwrap_or(default_val)
}

pub fn recommended_founder_ids(owner: KeySetId) -> Vec<[u8; 32]> {
    MOD_DIRECTORIES
        .read()
        .get(&owner)
        .and_then(|d| d.owner_settings.as_ref())
        .map(|s| s.payload.recommended_founders.clone())
        .unwrap_or_default()
}

pub async fn set_directory_settings(
    owner: KeySetId,
    public_directory_enabled: Option<bool>,
    recommended_founders: Vec<[u8; 32]>,
) -> Result<(), String> {
    let owner_sk = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        root_owner_signing_key(bd, owner)
            .ok_or_else(|| "Only the board owner key can update directory settings.".to_string())?
    };
    let hsk = hybrid_sk(&owner_sk)?;
    let signed = SignedDirectorySettingsV1::sign(
        DirectorySettingsPayloadV1 {
            board_owner: owner.to_bytes(),
            public_directory_enabled,
            recommended_founders,
            updated_at: now_ms(),
        },
        &hsk,
    )?;
    let state = ModOverlayContractStateV1::Directory(ModDirectoryStateV1 {
        owner_settings: Some(signed),
        official_actions: BTreeMap::new(),
        registered_overlays: BTreeMap::new(),
    });
    push_contract_state(directory_key(owner), directory_params(owner), state).await
}

pub fn is_official_moderator(board_data: &BoardData, signer_id: MemberId, scope_chain: &[MessageId]) -> bool {
    let current_owner = board_data.current_owner_id();
    let root_owner = MemberId::from(&board_data.owner_vk);
    if signer_id == current_owner || signer_id == root_owner {
        return true;
    }
    if board_data
        .board_state
        .admin
        .admins
        .iter()
        .any(|a| a.admin.member_id == signer_id)
    {
        return true;
    }
    has_moderation_power(&board_data.board_state, signer_id, ModerationPower::Delete, scope_chain)
}

pub async fn publish_official_action(
    owner: KeySetId,
    kind: OverlayActionKindV1,
    active: bool,
    reason: Option<String>,
) -> Result<(), String> {
    let (signer_sk, sealed_kind, sealed_reason) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if !bd.can_moderate(&[]) {
            let has_any_mod = bd
                .board_state
                .sections
                .sections
                .iter()
                .any(|s| bd.can_moderate(&[s.section.id]));
            if !has_any_mod {
                return Err("Only Owner, Admins, or Official Moderators can publish official redactions or notes.".to_string());
            }
        }
        let sk = bd.owner_key().clone();
        let sealed_kind = seal_action_kind(bd, kind)?;
        let sealed_reason = match reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()) {
            Some(r) => Some(seal_text(bd, &r)?),
            None => None,
        };
        (sk, sealed_kind, sealed_reason)
    };

    let hsk = hybrid_sk(&signer_sk)?;
    let key_hash = sealed_kind.canonical_action_key();
    let entry = OverlayActionEntryV1::sign(
        OverlayActionPayloadV1 {
            board_owner: owner.to_bytes(),
            scope_overlay_id: [0u8; 32],
            kind: sealed_kind,
            active,
            reason: sealed_reason,
            updated_at: now_ms(),
        },
        &hsk,
    )?;
    let state = ModOverlayContractStateV1::Directory(ModDirectoryStateV1 {
        owner_settings: None,
        official_actions: BTreeMap::from([(key_hash, entry)]),
        registered_overlays: BTreeMap::new(),
    });
    push_contract_state(directory_key(owner), directory_params(owner), state).await
}

fn seal_action_kind(bd: &BoardData, kind: OverlayActionKindV1) -> Result<OverlayActionKindV1, String> {
    match kind {
        OverlayActionKindV1::RedactMessage {
            topic_id,
            message_id,
            rule,
        } => {
            let mut sealed_phrases = Vec::with_capacity(rule.phrases.len());
            for ph in rule.phrases {
                let raw = match ph {
                    OverlayTextV1::Plain(s) => s,
                    other @ OverlayTextV1::Sealed { .. } => {
                        sealed_phrases.push(other);
                        continue;
                    }
                };
                if !raw.trim().is_empty() {
                    sealed_phrases.push(seal_text(bd, &raw)?);
                }
            }
            Ok(OverlayActionKindV1::RedactMessage {
                topic_id,
                message_id,
                rule: RedactionRuleV1 {
                    spans: rule.spans,
                    phrases: sealed_phrases,
                    content_hash: rule.content_hash,
                },
            })
        }
        OverlayActionKindV1::ModNote {
            topic_id,
            message_id,
            note,
        } => {
            let s = match note {
                OverlayTextV1::Plain(p) => seal_text(bd, &p)?,
                other => other,
            };
            Ok(OverlayActionKindV1::ModNote {
                topic_id,
                message_id,
                note: s,
            })
        }
        OverlayActionKindV1::EndorseTopic { topic_id, label } => Ok(OverlayActionKindV1::EndorseTopic {
            topic_id,
            label: match label {
                Some(OverlayTextV1::Plain(p)) if !p.trim().is_empty() => Some(seal_text(bd, &p)?),
                _ => None,
            },
        }),
        OverlayActionKindV1::EndorseMessage {
            topic_id,
            message_id,
            label,
        } => Ok(OverlayActionKindV1::EndorseMessage {
            topic_id,
            message_id,
            label: match label {
                Some(OverlayTextV1::Plain(p)) if !p.trim().is_empty() => Some(seal_text(bd, &p)?),
                _ => None,
            },
        }),
        other => Ok(other),
    }
}

/// Derive the user's own hybrid `VerifyingKeySet` for a board's `self_sk`.
pub fn self_overlay_vk_and_id(board_data: &BoardData) -> Result<(OverlayVk, [u8; 32]), String> {
    let hsk = hybrid_sk(&board_data.self_sk)?;
    let vk = hsk.verifying_keys();
    let id = identity_key_set_id(&vk);
    Ok((vk, id))
}

/// Look up any member's hybrid `VerifyingKeySet` from the forum's member list or
/// profile contract (falls back to None if their hybrid key isn't available locally).
pub fn member_vk_for_id(board_data: &BoardData, member_id: MemberId) -> Option<OverlayVk> {
    if member_id == MemberId::from(&board_data.self_sk.verifying_key()) {
        return self_overlay_vk_and_id(board_data).ok().map(|(vk, _)| vk);
    }
    if let Some(auth) = board_data
        .board_state
        .members
        .members
        .iter()
        .find(|m| MemberId::from(&m.member.member_vk) == member_id)
    {
        if let Ok(bytes) = crate::util::try_from_cbor_slice::<OverlayVk>(&crate::util::to_cbor_vec(&auth.member.member_vk)) {
            return Some(bytes);
        }
    }
    None
}

/// Create or update the user's own Moderator (1 person) / Moderation Team (2+ persons) overlay,
/// and publish/update its listing in `BoardDirectory` if `list_in_directory == true`.
pub async fn save_my_overlay_profile(
    owner: KeySetId,
    display_name: String,
    manifesto: String,
    co_moderator_vks: Vec<OverlayVk>,
    list_in_directory: bool,
) -> Result<[u8; 32], String> {
    let trimmed_name = display_name.trim().to_string();
    if trimmed_name.is_empty() {
        return Err("Display name cannot be empty.".to_string());
    }
    let now = now_ms();
    let (self_sk, name_text, manifesto_text, stats_30d, existing_profile) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if bd.spectator {
            return Err("Join the forum first to create a moderator profile.".to_string());
        }
        let hsk = hybrid_sk(&bd.self_sk)?;
        let fid = identity_key_set_id(&hsk.verifying_keys());
        let existing = MOD_OVERLAYS.peek().get(&(owner, fid)).cloned();
        let stats = existing
            .as_ref()
            .map(|o| o.stats_last_30d(now))
            .unwrap_or_default();
        (
            bd.self_sk.clone(),
            seal_text(bd, &trimmed_name)?,
            seal_text(bd, &manifesto)?,
            stats,
            existing.and_then(|o| o.profile),
        )
    };

    let hsk = hybrid_sk(&self_sk)?;
    let founder_vk = hsk.verifying_keys();
    let founder_id = identity_key_set_id(&founder_vk);

    let prev_added: HashMap<[u8; 32], i64> = existing_profile
        .map(|p| {
            p.payload
                .co_moderators
                .into_iter()
                .map(|c| (identity_key_set_id(&c.member_vk), c.added_at))
                .collect()
        })
        .unwrap_or_default();

    let mut co_moderators = Vec::new();
    let mut seen = HashSet::new();
    for vk in co_moderator_vks {
        let mid = identity_key_set_id(&vk);
        if mid == founder_id || !seen.insert(mid) {
            continue;
        }
        let added_at = prev_added.get(&mid).copied().unwrap_or(now);
        co_moderators.push(CoModeratorRecordV1 {
            member_vk: vk,
            added_at,
            active: true,
        });
    }

    let profile = SignedOverlayProfileV1::sign(
        OverlayProfilePayloadV1 {
            board_owner: owner.to_bytes(),
            display_name: name_text.clone(),
            manifesto: manifesto_text.clone(),
            co_moderators: co_moderators.clone(),
            updated_at: now,
        },
        &hsk,
    )?;

    let ov_state = ModOverlayStateV1 {
        profile: Some(profile),
        self_leaves: BTreeMap::new(),
        actions: BTreeMap::new(),
    };
    let params = overlay_params(owner, founder_vk.clone());
    let key = overlay_key(owner, founder_vk.clone());
    push_contract_state(key, params, ModOverlayContractStateV1::Overlay(ov_state)).await?;

    let active_mod_count = MOD_OVERLAYS
        .peek()
        .get(&(owner, founder_id))
        .map(|s| s.active_member_count(founder_id) as u16)
        .unwrap_or((1 + co_moderators.len()) as u16);

    let listing = SignedOverlayListingV1::sign(
        OverlayListingPayloadV1 {
            board_owner: owner.to_bytes(),
            display_name: name_text,
            manifesto: manifesto_text,
            active_mod_count,
            stats_30d,
            active: list_in_directory,
            updated_at: now,
        },
        &hsk,
    )?;
    let dir_state = ModOverlayContractStateV1::Directory(ModDirectoryStateV1 {
        owner_settings: None,
        official_actions: BTreeMap::new(),
        registered_overlays: BTreeMap::from([(founder_id, listing)]),
    });
    push_contract_state(directory_key(owner), directory_params(owner), dir_state).await?;

    Ok(founder_id)
}

/// Allow any co-moderator added to a team to remove themselves in 1 click.
pub async fn leave_overlay_team(owner: KeySetId, founder_vk: OverlayVk) -> Result<(), String> {
    let founder_id = identity_key_set_id(&founder_vk);
    let self_sk = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        bd.self_sk.clone()
    };
    let hsk = hybrid_sk(&self_sk)?;
    let leave = SignedSelfLeaveV1::sign(
        SelfLeavePayloadV1 {
            board_owner: owner.to_bytes(),
            founder_id,
            left_at: now_ms(),
        },
        &hsk,
    )?;
    let mid = leave.member_id();
    let ov_state = ModOverlayStateV1 {
        profile: None,
        self_leaves: BTreeMap::from([(mid, leave)]),
        actions: BTreeMap::new(),
    };
    push_contract_state(
        overlay_key(owner, founder_vk.clone()),
        overlay_params(owner, founder_vk),
        ModOverlayContractStateV1::Overlay(ov_state),
    )
    .await
}

pub async fn publish_overlay_action(
    owner: KeySetId,
    founder_vk: OverlayVk,
    kind: OverlayActionKindV1,
    active: bool,
    reason: Option<String>,
) -> Result<(), String> {
    let founder_id = identity_key_set_id(&founder_vk);
    let (self_sk, sealed_kind, sealed_reason) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        let sealed_kind = seal_action_kind(bd, kind)?;
        let sealed_reason = match reason.map(|r| r.trim().to_string()).filter(|r| !r.is_empty()) {
            Some(r) => Some(seal_text(bd, &r)?),
            None => None,
        };
        (bd.self_sk.clone(), sealed_kind, sealed_reason)
    };
    let hsk = hybrid_sk(&self_sk)?;
    let my_id = identity_key_set_id(&hsk.verifying_keys());
    let allowed = MOD_OVERLAYS
        .peek()
        .get(&(owner, founder_id))
        .map(|s| s.is_authorized_actor(founder_id, my_id))
        .unwrap_or(my_id == founder_id);
    if !allowed {
        return Err("You are not an active moderator in this overlay.".to_string());
    }

    let action_key = sealed_kind.canonical_action_key();
    let entry = OverlayActionEntryV1::sign(
        OverlayActionPayloadV1 {
            board_owner: owner.to_bytes(),
            scope_overlay_id: founder_id,
            kind: sealed_kind,
            active,
            reason: sealed_reason,
            updated_at: now_ms(),
        },
        &hsk,
    )?;
    let ov_state = ModOverlayStateV1 {
        profile: None,
        self_leaves: BTreeMap::new(),
        actions: BTreeMap::from([(action_key, entry)]),
    };
    push_contract_state(
        overlay_key(owner, founder_vk.clone()),
        overlay_params(owner, founder_vk),
        ModOverlayContractStateV1::Overlay(ov_state),
    )
    .await
}

/// Check which overlays (solo moderator or team) the current user can actively post actions for.
pub fn my_writable_overlays(board_data: &BoardData) -> Vec<(OverlayVk, [u8; 32], String, bool, usize)> {
    let owner = board_data.owner_vk;
    let Ok((_, my_id)) = self_overlay_vk_and_id(board_data) else {
        return Vec::new();
    };
    let dir = MOD_DIRECTORIES.read().get(&owner).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();
    let mut out = Vec::new();
    for ((o_owner, fid), ov) in ovs.iter() {
        if *o_owner != owner {
            continue;
        }
        if !ov.is_authorized_actor(*fid, my_id) {
            continue;
        }
        let founder_vk = ov
            .profile
            .as_ref()
            .map(|p| p.founder_vk.clone())
            .or_else(|| dir.registered_overlays.get(fid).map(|l| l.founder_vk.clone()));
        let Some(fvk) = founder_vk else {
            continue;
        };
        let count = ov.active_member_count(*fid);
        let is_team = count >= 2;
        let name = ov
            .profile
            .as_ref()
            .map(|p| decode_overlay_text(board_data, &p.payload.display_name))
            .unwrap_or_else(|| bs58::encode(fid).into_string());
        out.push((fvk, *fid, name, is_team, count));
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedRedaction {
    pub spans: Vec<(u32, u32)>,
    pub phrases: Vec<String>,
    pub content_hash: Option<[u8; 32]>,
    pub actor_name: String,
    pub reason: Option<String>,
    pub is_official: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedModNote {
    pub actor_name: String,
    pub overlay_name: Option<String>,
    pub is_team: bool,
    pub note: String,
    pub is_official: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoftModAttribution {
    pub founder_id_b58: String,
    pub overlay_name: String,
    pub is_team: bool,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoftEndorsement {
    pub founder_id_b58: String,
    pub overlay_name: String,
    pub is_team: bool,
    pub label: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluatedMessageOverlays {
    pub official_redactions: Vec<ResolvedRedaction>,
    pub soft_redactions: Vec<ResolvedRedaction>,
    pub notes: Vec<ResolvedModNote>,
    pub hidden_signals: Vec<SoftModAttribution>,
    pub is_soft_hidden: bool,
    pub hide_stubs: bool,
    pub endorsements: Vec<SoftEndorsement>,
}

pub fn overlay_display_and_team_flag(
    board_data: &BoardData,
    owner: KeySetId,
    fid: &[u8; 32],
    dir: &ModDirectoryStateV1,
    ovs: &HashMap<(KeySetId, [u8; 32]), ModOverlayStateV1>,
) -> (String, bool, usize) {
    if let Some(ov) = ovs.get(&(owner, *fid)) {
        let count = ov.active_member_count(*fid);
        let name = ov
            .profile
            .as_ref()
            .map(|p| decode_overlay_text(board_data, &p.payload.display_name))
            .or_else(|| {
                dir.registered_overlays
                    .get(fid)
                    .map(|l| decode_overlay_text(board_data, &l.payload.display_name))
            })
            .unwrap_or_else(|| bs58::encode(&fid[..6]).into_string());
        return (name, count >= 2, count);
    }
    if let Some(listing) = dir.registered_overlays.get(fid) {
        let count = listing.payload.active_mod_count.max(1) as usize;
        return (
            decode_overlay_text(board_data, &listing.payload.display_name),
            count >= 2,
            count,
        );
    }
    (bs58::encode(&fid[..6]).into_string(), false, 1)
}

fn resolve_actor_name(board_data: &BoardData, actor_id: MemberId) -> String {
    if let Some(nick) = board_data.display_nickname(actor_id) {
        if !nick.trim().is_empty() {
            return nick;
        }
    }
    bs58::encode(&actor_id.as_bytes()[..6]).into_string()
}

/// Compute BLAKE3 content hash of a post body to detect whether text changed
/// after a positional redaction was issued.
pub fn post_content_hash(body: &str) -> [u8; 32] {
    *blake3::hash(body.as_bytes()).as_bytes()
}

/// Apply UTF-8-safe redactions (both character/byte spans when content hash matches
/// and case-insensitive phrase redactions) replacing each matched slice with `[redacted]`.
pub fn apply_redactions(text: &str, rules: &[ResolvedRedaction], placeholder: &str) -> String {
    if rules.is_empty() || text.is_empty() {
        return text.to_string();
    }
    let cur_hash = post_content_hash(text);
    let mut ranges: Vec<(usize, usize)> = Vec::new();

    for rule in rules {
        let hash_matches = rule.content_hash.is_none_or(|h| h == cur_hash);
        if hash_matches {
            for &(s, e) in &rule.spans {
                let s = s as usize;
                let e = (e as usize).min(text.len());
                if s < e && text.is_char_boundary(s) && text.is_char_boundary(e) {
                    ranges.push((s, e));
                }
            }
        }
        let lower_text = text.to_ascii_lowercase();
        for phrase in &rule.phrases {
            let trimmed = phrase.trim();
            if trimmed.is_empty() {
                continue;
            }
            let needle = trimmed.to_ascii_lowercase();
            let mut offset = 0usize;
            while let Some(pos) = lower_text[offset..].find(&needle) {
                let start = offset + pos;
                let end = start + needle.len();
                if end <= text.len() && text.is_char_boundary(start) && text.is_char_boundary(end) {
                    ranges.push((start, end));
                    offset = end;
                } else {
                    break;
                }
            }
        }
    }

    if ranges.is_empty() {
        return text.to_string();
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (s, e) in merged {
        out.push_str(&text[cursor..s]);
        out.push_str(placeholder);
        cursor = e;
    }
    out.push_str(&text[cursor..]);
    out
}

pub fn evaluate_message_overlays(
    board_data: &BoardData,
    topic_id: MessageId,
    message_id: MessageId,
    author_id: Option<MemberId>,
    scope_chain: &[MessageId],
) -> EvaluatedMessageOverlays {
    let owner = board_data.owner_vk;
    let bid = owner.to_base58();
    let prefs: BoardModOverlayPrefsV1 = MOD_OVERLAY_PREFS
        .read()
        .get(&bid)
        .cloned()
        .unwrap_or_default();

    let dir = MOD_DIRECTORIES.read().get(&owner).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();

    let tid_bytes = *topic_id.as_bytes();
    let mid_bytes = *message_id.as_bytes();
    let auth_bytes = author_id.map(|m| *m.as_bytes());

    let mut result = EvaluatedMessageOverlays {
        hide_stubs: prefs.hide_stubs,
        ..Default::default()
    };

    // 1. Official Redactions & Mod Notes from `BoardDirectory.official_actions`
    for entry in dir.official_actions.values() {
        if !entry.payload.active {
            continue;
        }
        let actor_mid = MemberId::from_bytes(entry.actor_id());
        if !is_official_moderator(board_data, actor_mid, scope_chain) {
            continue;
        }
        let actor_name = resolve_actor_name(board_data, actor_mid);
        match &entry.payload.kind {
            OverlayActionKindV1::RedactMessage {
                topic_id: t,
                message_id: m,
                rule,
            } if *t == tid_bytes && *m == mid_bytes => {
                result.official_redactions.push(ResolvedRedaction {
                    spans: rule.spans.clone(),
                    phrases: rule
                        .phrases
                        .iter()
                        .map(|p| decode_overlay_text(board_data, p))
                        .collect(),
                    content_hash: rule.content_hash,
                    actor_name,
                    reason: entry
                        .payload
                        .reason
                        .as_ref()
                        .map(|r| decode_overlay_text(board_data, r)),
                    is_official: true,
                });
            }
            OverlayActionKindV1::ModNote {
                topic_id: t,
                message_id: m,
                note,
            } if *t == tid_bytes && *m == mid_bytes => {
                result.notes.push(ResolvedModNote {
                    actor_name,
                    overlay_name: None,
                    is_team: false,
                    note: decode_overlay_text(board_data, note),
                    is_official: true,
                });
            }
            _ => {}
        }
    }

    // 2. Subscribed Soft Moderation Overlays (Solo Moderators & Teams)
    for fid_b58 in &prefs.subscribed_founders {
        let Ok(bytes) = bs58::decode(fid_b58).into_vec() else {
            continue;
        };
        let Ok(fid) = <[u8; 32]>::try_from(bytes) else {
            continue;
        };
        let Some(ov) = ovs.get(&(owner, fid)) else {
            continue;
        };
        let (ov_name, is_team, _) =
            overlay_display_and_team_flag(board_data, owner, &fid, &dir, &ovs);
        let mut hidden_reason: Option<Option<String>> = None;

        for entry in ov.actions.values() {
            if !entry.payload.active {
                continue;
            }
            let actor_mid = MemberId::from_bytes(entry.actor_id());
            let actor_name = resolve_actor_name(board_data, actor_mid);
            let reason = entry
                .payload
                .reason
                .as_ref()
                .map(|r| decode_overlay_text(board_data, r));
            match &entry.payload.kind {
                OverlayActionKindV1::HideMessage {
                    topic_id: t,
                    message_id: m,
                } if *t == tid_bytes && *m == mid_bytes => {
                    hidden_reason = Some(reason);
                }
                OverlayActionKindV1::MuteMember { member_id }
                    if auth_bytes == Some(*member_id) =>
                {
                    if hidden_reason.is_none() {
                        hidden_reason = Some(reason);
                    }
                }
                OverlayActionKindV1::RedactMessage {
                    topic_id: t,
                    message_id: m,
                    rule,
                } if *t == tid_bytes && *m == mid_bytes => {
                    result.soft_redactions.push(ResolvedRedaction {
                        spans: rule.spans.clone(),
                        phrases: rule
                            .phrases
                            .iter()
                            .map(|p| decode_overlay_text(board_data, p))
                            .collect(),
                        content_hash: rule.content_hash,
                        actor_name,
                        reason,
                        is_official: false,
                    });
                }
                OverlayActionKindV1::ModNote {
                    topic_id: t,
                    message_id: m,
                    note,
                } if *t == tid_bytes && *m == mid_bytes => {
                    result.notes.push(ResolvedModNote {
                        actor_name,
                        overlay_name: Some(ov_name.clone()),
                        is_team,
                        note: decode_overlay_text(board_data, note),
                        is_official: false,
                    });
                }
                OverlayActionKindV1::EndorseMessage {
                    topic_id: t,
                    message_id: m,
                    label,
                } if *t == tid_bytes && *m == mid_bytes => {
                    result.endorsements.push(SoftEndorsement {
                        founder_id_b58: fid_b58.clone(),
                        overlay_name: ov_name.clone(),
                        is_team,
                        label: label
                            .as_ref()
                            .map(|l| decode_overlay_text(board_data, l))
                            .filter(|s| !s.trim().is_empty()),
                    });
                }
                OverlayActionKindV1::EndorseTopic { topic_id: t, label }
                    if *t == tid_bytes && tid_bytes == mid_bytes =>
                {
                    result.endorsements.push(SoftEndorsement {
                        founder_id_b58: fid_b58.clone(),
                        overlay_name: ov_name.clone(),
                        is_team,
                        label: label
                            .as_ref()
                            .map(|l| decode_overlay_text(board_data, l))
                            .filter(|s| !s.trim().is_empty()),
                    });
                }
                _ => {}
            }
        }
        if let Some(hr) = hidden_reason {
            result.hidden_signals.push(SoftModAttribution {
                founder_id_b58: fid_b58.clone(),
                overlay_name: ov_name,
                is_team,
                reason: hr,
            });
        }
    }

    let quorum = prefs.quorum.max(1) as usize;
    result.is_soft_hidden = result.hidden_signals.len() >= quorum;
    result
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvaluatedTopicOverlays {
    pub is_soft_hidden: bool,
    pub hidden_by: Vec<SoftModAttribution>,
    pub endorsements: Vec<SoftEndorsement>,
}

pub fn evaluate_topic_overlays(
    board_data: &BoardData,
    topic_id: MessageId,
    author_id: Option<MemberId>,
) -> EvaluatedTopicOverlays {
    let owner = board_data.owner_vk;
    let bid = owner.to_base58();
    let prefs = MOD_OVERLAY_PREFS
        .read()
        .get(&bid)
        .cloned()
        .unwrap_or_default();
    if prefs.subscribed_founders.is_empty() {
        return EvaluatedTopicOverlays::default();
    }
    let dir = MOD_DIRECTORIES.read().get(&owner).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();
    let tid_bytes = *topic_id.as_bytes();
    let auth_bytes = author_id.map(|a| *a.as_bytes());

    let mut out = EvaluatedTopicOverlays::default();
    for fid_b58 in &prefs.subscribed_founders {
        let Ok(bytes) = bs58::decode(fid_b58).into_vec() else {
            continue;
        };
        let Ok(fid) = <[u8; 32]>::try_from(bytes) else {
            continue;
        };
        let Some(ov) = ovs.get(&(owner, fid)) else {
            continue;
        };
        let (ov_name, is_team, _) =
            overlay_display_and_team_flag(board_data, owner, &fid, &dir, &ovs);
        let mut hidden_reason: Option<Option<String>> = None;
        for entry in ov.actions.values() {
            if !entry.payload.active {
                continue;
            }
            match &entry.payload.kind {
                OverlayActionKindV1::HideTopic { topic_id: t } if *t == tid_bytes => {
                    hidden_reason = Some(
                        entry
                            .payload
                            .reason
                            .as_ref()
                            .map(|r| decode_overlay_text(board_data, r)),
                    );
                }
                OverlayActionKindV1::MuteMember { member_id }
                    if auth_bytes == Some(*member_id) =>
                {
                    if hidden_reason.is_none() {
                        hidden_reason = Some(
                            entry
                                .payload
                                .reason
                                .as_ref()
                                .map(|r| decode_overlay_text(board_data, r)),
                        );
                    }
                }
                OverlayActionKindV1::EndorseTopic { topic_id: t, label } if *t == tid_bytes => {
                    out.endorsements.push(SoftEndorsement {
                        founder_id_b58: fid_b58.clone(),
                        overlay_name: ov_name.clone(),
                        is_team,
                        label: label
                            .as_ref()
                            .map(|l| decode_overlay_text(board_data, l))
                            .filter(|s| !s.trim().is_empty()),
                    });
                }
                _ => {}
            }
        }
        if let Some(hr) = hidden_reason {
            out.hidden_by.push(SoftModAttribution {
                founder_id_b58: fid_b58.clone(),
                overlay_name: ov_name,
                is_team,
                reason: hr,
            });
        }
    }
    let quorum = prefs.quorum.max(1) as usize;
    out.is_soft_hidden = out.hidden_by.len() >= quorum;
    out
}

// ── Public-scope helpers (used by Imageboards without a Forum `BoardData`) ───

pub fn overlay_sk_from_seed(seed: &[u8; 32]) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(seed, IDENTITY_KEY_ALGS)
        .map_err(|e| format!("Failed to derive moderation overlay signing key: {e:?}"))
}

pub fn overlay_vk_and_id_from_seed(seed: &[u8; 32]) -> Result<(OverlayVk, [u8; 32]), String> {
    let hsk = overlay_sk_from_seed(seed)?;
    let vk = hsk.verifying_keys();
    let id = identity_key_set_id(&vk);
    Ok((vk, id))
}

pub fn decode_plain_overlay_text(text: &OverlayTextV1) -> String {
    match text {
        OverlayTextV1::Plain(s) => s.clone(),
        OverlayTextV1::Sealed { .. } => "[Encrypted]".to_string(),
    }
}

pub fn resolve_public_overlay_vk(scope: KeySetId, fid: [u8; 32]) -> Option<OverlayVk> {
    if let Some(ov) = MOD_OVERLAYS.peek().get(&(scope, fid)) {
        if let Some(p) = &ov.profile {
            return Some(p.founder_vk.clone());
        }
    }
    if let Some(dir) = MOD_DIRECTORIES.peek().get(&scope) {
        if let Some(l) = dir.registered_overlays.get(&fid) {
            return Some(l.founder_vk.clone());
        }
    }
    None
}

fn plain_overlay_display_and_team_flag(
    scope: KeySetId,
    fid: &[u8; 32],
    dir: &ModDirectoryStateV1,
    ovs: &HashMap<(KeySetId, [u8; 32]), ModOverlayStateV1>,
) -> (String, bool, usize) {
    if let Some(ov) = ovs.get(&(scope, *fid)) {
        let count = ov.active_member_count(*fid);
        let name = ov
            .profile
            .as_ref()
            .map(|p| decode_plain_overlay_text(&p.payload.display_name))
            .or_else(|| {
                dir.registered_overlays
                    .get(fid)
                    .map(|l| decode_plain_overlay_text(&l.payload.display_name))
            })
            .unwrap_or_else(|| bs58::encode(&fid[..6]).into_string());
        return (name, count >= 2, count);
    }
    if let Some(listing) = dir.registered_overlays.get(fid) {
        let count = listing.payload.active_mod_count.max(1) as usize;
        return (
            decode_plain_overlay_text(&listing.payload.display_name),
            count >= 2,
            count,
        );
    }
    (bs58::encode(&fid[..6]).into_string(), false, 1)
}

/// Create or update a Moderator (1 person) / Moderation Team (2+ persons) overlay
/// on a public scope (such as an Imageboard) using a persistent device moderation seed.
pub async fn save_public_overlay_profile_with_seed(
    scope: KeySetId,
    seed: &[u8; 32],
    display_name: String,
    manifesto: String,
    co_moderator_vks: Vec<OverlayVk>,
    list_in_directory: bool,
) -> Result<[u8; 32], String> {
    let trimmed_name = display_name.trim().to_string();
    if trimmed_name.is_empty() {
        return Err("Display name cannot be empty.".to_string());
    }
    let now = now_ms();
    let hsk = overlay_sk_from_seed(seed)?;
    let founder_vk = hsk.verifying_keys();
    let founder_id = identity_key_set_id(&founder_vk);

    let existing = MOD_OVERLAYS.peek().get(&(scope, founder_id)).cloned();
    let stats_30d = existing
        .as_ref()
        .map(|o| o.stats_last_30d(now))
        .unwrap_or_default();
    let prev_added: HashMap<[u8; 32], i64> = existing
        .and_then(|o| o.profile)
        .map(|p| {
            p.payload
                .co_moderators
                .into_iter()
                .map(|c| (identity_key_set_id(&c.member_vk), c.added_at))
                .collect()
        })
        .unwrap_or_default();

    let mut co_moderators = Vec::new();
    let mut seen = HashSet::new();
    for vk in co_moderator_vks {
        let mid = identity_key_set_id(&vk);
        if mid == founder_id || !seen.insert(mid) {
            continue;
        }
        let added_at = prev_added.get(&mid).copied().unwrap_or(now);
        co_moderators.push(CoModeratorRecordV1 {
            member_vk: vk,
            added_at,
            active: true,
        });
    }

    let name_text = OverlayTextV1::Plain(trimmed_name);
    let manifesto_text = OverlayTextV1::Plain(manifesto.trim().to_string());

    let profile = SignedOverlayProfileV1::sign(
        OverlayProfilePayloadV1 {
            board_owner: scope.to_bytes(),
            display_name: name_text.clone(),
            manifesto: manifesto_text.clone(),
            co_moderators: co_moderators.clone(),
            updated_at: now,
        },
        &hsk,
    )?;

    let ov_state = ModOverlayStateV1 {
        profile: Some(profile),
        self_leaves: BTreeMap::new(),
        actions: BTreeMap::new(),
    };
    push_contract_state(
        overlay_key(scope, founder_vk.clone()),
        overlay_params(scope, founder_vk),
        ModOverlayContractStateV1::Overlay(ov_state),
    )
    .await?;

    let active_mod_count = MOD_OVERLAYS
        .peek()
        .get(&(scope, founder_id))
        .map(|s| s.active_member_count(founder_id) as u16)
        .unwrap_or((1 + co_moderators.len()) as u16);

    let listing = SignedOverlayListingV1::sign(
        OverlayListingPayloadV1 {
            board_owner: scope.to_bytes(),
            display_name: name_text,
            manifesto: manifesto_text,
            active_mod_count,
            stats_30d,
            active: list_in_directory,
            updated_at: now,
        },
        &hsk,
    )?;
    let dir_state = ModOverlayContractStateV1::Directory(ModDirectoryStateV1 {
        owner_settings: None,
        official_actions: BTreeMap::new(),
        registered_overlays: BTreeMap::from([(founder_id, listing)]),
    });
    push_contract_state(directory_key(scope), directory_params(scope), dir_state).await?;

    Ok(founder_id)
}

pub async fn leave_public_overlay_team_with_seed(
    scope: KeySetId,
    seed: &[u8; 32],
    founder_vk: OverlayVk,
) -> Result<(), String> {
    let founder_id = identity_key_set_id(&founder_vk);
    let hsk = overlay_sk_from_seed(seed)?;
    let leave = SignedSelfLeaveV1::sign(
        SelfLeavePayloadV1 {
            board_owner: scope.to_bytes(),
            founder_id,
            left_at: now_ms(),
        },
        &hsk,
    )?;
    let mid = leave.member_id();
    let ov_state = ModOverlayStateV1 {
        profile: None,
        self_leaves: BTreeMap::from([(mid, leave)]),
        actions: BTreeMap::new(),
    };
    push_contract_state(
        overlay_key(scope, founder_vk.clone()),
        overlay_params(scope, founder_vk),
        ModOverlayContractStateV1::Overlay(ov_state),
    )
    .await
}

pub async fn publish_public_overlay_action_with_seed(
    scope: KeySetId,
    seed: &[u8; 32],
    founder_vk: OverlayVk,
    kind: OverlayActionKindV1,
    active: bool,
    reason: Option<String>,
) -> Result<(), String> {
    let founder_id = identity_key_set_id(&founder_vk);
    let hsk = overlay_sk_from_seed(seed)?;
    let my_id = identity_key_set_id(&hsk.verifying_keys());
    let allowed = MOD_OVERLAYS
        .peek()
        .get(&(scope, founder_id))
        .map(|s| s.is_authorized_actor(founder_id, my_id))
        .unwrap_or(my_id == founder_id);
    if !allowed {
        return Err("You are not an active moderator in this overlay.".to_string());
    }
    let plain_reason = reason
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .map(OverlayTextV1::Plain);
    let action_key = kind.canonical_action_key();
    let entry = OverlayActionEntryV1::sign(
        OverlayActionPayloadV1 {
            board_owner: scope.to_bytes(),
            scope_overlay_id: founder_id,
            kind,
            active,
            reason: plain_reason,
            updated_at: now_ms(),
        },
        &hsk,
    )?;
    let ov_state = ModOverlayStateV1 {
        profile: None,
        self_leaves: BTreeMap::new(),
        actions: BTreeMap::from([(action_key, entry)]),
    };
    push_contract_state(
        overlay_key(scope, founder_vk.clone()),
        overlay_params(scope, founder_vk),
        ModOverlayContractStateV1::Overlay(ov_state),
    )
    .await
}

/// Overlays on a public scope (Imageboard) where `seed` is the founder or an active co-moderator.
pub fn my_writable_public_overlays(
    scope: KeySetId,
    seed: &[u8; 32],
) -> Vec<(OverlayVk, [u8; 32], String, bool, usize)> {
    let Ok((_, my_id)) = overlay_vk_and_id_from_seed(seed) else {
        return Vec::new();
    };
    let dir = MOD_DIRECTORIES.read().get(&scope).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();
    let mut out = Vec::new();
    for ((o_scope, fid), ov) in ovs.iter() {
        if *o_scope != scope || !ov.is_authorized_actor(*fid, my_id) {
            continue;
        }
        let founder_vk = ov
            .profile
            .as_ref()
            .map(|p| p.founder_vk.clone())
            .or_else(|| dir.registered_overlays.get(fid).map(|l| l.founder_vk.clone()));
        let Some(fvk) = founder_vk else {
            continue;
        };
        let count = ov.active_member_count(*fid);
        let name = ov
            .profile
            .as_ref()
            .map(|p| decode_plain_overlay_text(&p.payload.display_name))
            .unwrap_or_else(|| bs58::encode(&fid[..6]).into_string());
        out.push((fvk, *fid, name, count >= 2, count));
    }
    out
}

pub fn evaluate_public_topic_overlays(
    scope: KeySetId,
    topic_id: [u8; 32],
) -> (EvaluatedTopicOverlays, bool) {
    let bid = scope.to_base58();
    let prefs = MOD_OVERLAY_PREFS
        .read()
        .get(&bid)
        .cloned()
        .unwrap_or_default();
    if prefs.subscribed_founders.is_empty() {
        return (EvaluatedTopicOverlays::default(), prefs.hide_stubs);
    }
    let dir = MOD_DIRECTORIES.read().get(&scope).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();
    let mut out = EvaluatedTopicOverlays::default();

    for fid_b58 in &prefs.subscribed_founders {
        let Ok(bytes) = bs58::decode(fid_b58).into_vec() else {
            continue;
        };
        let Ok(fid) = <[u8; 32]>::try_from(bytes) else {
            continue;
        };
        let Some(ov) = ovs.get(&(scope, fid)) else {
            continue;
        };
        let (ov_name, is_team, _) = plain_overlay_display_and_team_flag(scope, &fid, &dir, &ovs);
        let mut hidden_reason: Option<Option<String>> = None;
        for entry in ov.actions.values() {
            if !entry.payload.active {
                continue;
            }
            match &entry.payload.kind {
                OverlayActionKindV1::HideTopic { topic_id: t } if *t == topic_id => {
                    hidden_reason = Some(
                        entry
                            .payload
                            .reason
                            .as_ref()
                            .map(decode_plain_overlay_text),
                    );
                }
                OverlayActionKindV1::EndorseTopic { topic_id: t, label } if *t == topic_id => {
                    out.endorsements.push(SoftEndorsement {
                        founder_id_b58: fid_b58.clone(),
                        overlay_name: ov_name.clone(),
                        is_team,
                        label: label
                            .as_ref()
                            .map(decode_plain_overlay_text)
                            .filter(|s| !s.trim().is_empty()),
                    });
                }
                _ => {}
            }
        }
        if let Some(hr) = hidden_reason {
            out.hidden_by.push(SoftModAttribution {
                founder_id_b58: fid_b58.clone(),
                overlay_name: ov_name,
                is_team,
                reason: hr,
            });
        }
    }
    let quorum = prefs.quorum.max(1) as usize;
    out.is_soft_hidden = out.hidden_by.len() >= quorum;
    (out, prefs.hide_stubs)
}

pub fn evaluate_public_message_overlays(
    scope: KeySetId,
    topic_id: [u8; 32],
    message_id: [u8; 32],
) -> EvaluatedMessageOverlays {
    let bid = scope.to_base58();
    let prefs = MOD_OVERLAY_PREFS
        .read()
        .get(&bid)
        .cloned()
        .unwrap_or_default();
    let mut result = EvaluatedMessageOverlays {
        hide_stubs: prefs.hide_stubs,
        ..Default::default()
    };
    if prefs.subscribed_founders.is_empty() {
        return result;
    }
    let dir = MOD_DIRECTORIES.read().get(&scope).cloned().unwrap_or_default();
    let ovs = MOD_OVERLAYS.read();

    for fid_b58 in &prefs.subscribed_founders {
        let Ok(bytes) = bs58::decode(fid_b58).into_vec() else {
            continue;
        };
        let Ok(fid) = <[u8; 32]>::try_from(bytes) else {
            continue;
        };
        let Some(ov) = ovs.get(&(scope, fid)) else {
            continue;
        };
        let (ov_name, is_team, _) = plain_overlay_display_and_team_flag(scope, &fid, &dir, &ovs);
        let mut hidden_reason: Option<Option<String>> = None;
        for entry in ov.actions.values() {
            if !entry.payload.active {
                continue;
            }
            let reason = entry
                .payload
                .reason
                .as_ref()
                .map(decode_plain_overlay_text);
            match &entry.payload.kind {
                OverlayActionKindV1::HideMessage {
                    topic_id: t,
                    message_id: m,
                } if *t == topic_id && *m == message_id => {
                    hidden_reason = Some(reason);
                }
                OverlayActionKindV1::EndorseMessage {
                    topic_id: t,
                    message_id: m,
                    label,
                } if *t == topic_id && *m == message_id => {
                    result.endorsements.push(SoftEndorsement {
                        founder_id_b58: fid_b58.clone(),
                        overlay_name: ov_name.clone(),
                        is_team,
                        label: label
                            .as_ref()
                            .map(decode_plain_overlay_text)
                            .filter(|s| !s.trim().is_empty()),
                    });
                }
                OverlayActionKindV1::EndorseTopic { topic_id: t, label }
                    if *t == topic_id && topic_id == message_id =>
                {
                    result.endorsements.push(SoftEndorsement {
                        founder_id_b58: fid_b58.clone(),
                        overlay_name: ov_name.clone(),
                        is_team,
                        label: label
                            .as_ref()
                            .map(decode_plain_overlay_text)
                            .filter(|s| !s.trim().is_empty()),
                    });
                }
                _ => {}
            }
        }
        if let Some(hr) = hidden_reason {
            result.hidden_signals.push(SoftModAttribution {
                founder_id_b58: fid_b58.clone(),
                overlay_name: ov_name,
                is_team,
                reason: hr,
            });
        }
    }
    let quorum = prefs.quorum.max(1) as usize;
    result.is_soft_hidden = result.hidden_signals.len() >= quorum;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_redactions_masks_phrases_and_utf8_spans_safely() {
        let body = "Ciao àòè, questa parolaBad è da coprire; Parolabad!";
        let rule = ResolvedRedaction {
            spans: vec![(5, 11)], // Invalid UTF-8 end or valid span test
            phrases: vec!["parolabad".to_string()],
            content_hash: Some(post_content_hash(body)),
            actor_name: "Mod".to_string(),
            reason: None,
            is_official: true,
        };
        let masked = apply_redactions(body, &[rule], "[redacted]");
        assert!(!masked.to_ascii_lowercase().contains("parolabad"), "{masked}");
        assert!(masked.contains("[redacted]"), "{masked}");
        assert!(masked.contains("Ciao "), "{masked}");
    }
}
