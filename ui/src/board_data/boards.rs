//! Multi-board collection, identity profiles, and board lifecycle helpers.

use fora_core::sort::CompactSort;
use super::*;
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};

/// Placeholder written into `BoardData.self_sk`, `BoardData.owner_sk`, and
/// `IdentityProfile.signing_key` when `Boards` is persisted to `boards_data`
/// after the real private keys have been safely stored in the dedicated
/// `SigningKeyVault`.
pub const SCRUBBED_KEY_SENTINEL: [u8; 32] = [0u8; 32];

/// Current serialization format version for `SigningKeyVault`.
pub const SIGNING_KEY_VAULT_VERSION: u8 = 1;

fn default_vault_version() -> u8 {
    SIGNING_KEY_VAULT_VERSION
}

fn is_scrubbed_signing_key(sk: &ForaSigningKey) -> bool {
    sk.to_bytes() == SCRUBBED_KEY_SENTINEL
}

/// Dedicated private signing key vault persisted under its own delegate key
/// (`signing_keys_vault_v1`) so raw Ed25519 private keys are kept out of the
/// main `boards_data` blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyVault {
    #[serde(default = "default_vault_version")]
    pub version: u8,
    /// Maps `board_owner_vk.to_bytes()` -> `self_sk.to_bytes()`.
    #[serde(default)]
    pub board_self_keys: BTreeMap<[u8; 32], [u8; 32]>,
    /// Maps `board_owner_vk.to_bytes()` -> `owner_sk.to_bytes()`.
    #[serde(default)]
    pub board_owner_keys: BTreeMap<[u8; 32], [u8; 32]>,
    /// Maps `profile.id` -> `profile.signing_key.to_bytes()`.
    #[serde(default)]
    pub profile_keys: BTreeMap<String, [u8; 32]>,
}

impl Default for SigningKeyVault {
    fn default() -> Self {
        Self {
            version: SIGNING_KEY_VAULT_VERSION,
            board_self_keys: BTreeMap::new(),
            board_owner_keys: BTreeMap::new(),
            profile_keys: BTreeMap::new(),
        }
    }
}

impl SigningKeyVault {
    pub fn is_empty(&self) -> bool {
        self.board_self_keys.is_empty()
            && self.board_owner_keys.is_empty()
            && self.profile_keys.is_empty()
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut buffer = Vec::new();
        ciborium::ser::into_writer(self, &mut buffer)
            .map_err(|e| format!("Failed to serialize signing key vault: {e}"))?;
        Ok(buffer)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut vault = fora_core::cbor_de::decode_slice::<Self>(bytes).ok()?;
        if vault.version == 0 {
            vault.version = SIGNING_KEY_VAULT_VERSION;
        }
        // Sanitize any accidental sentinel bytes so they can never pollute lookups.
        vault
            .board_self_keys
            .retain(|_, key| *key != SCRUBBED_KEY_SENTINEL);
        vault
            .board_owner_keys
            .retain(|_, key| *key != SCRUBBED_KEY_SENTINEL);
        vault
            .profile_keys
            .retain(|_, key| *key != SCRUBBED_KEY_SENTINEL);
        Some(vault)
    }

    /// Never-clobber additive merge: inserts missing keys from `other` without
    /// overwriting existing non-sentinel entries, and ignores `[0u8; 32]`.
    pub fn merge_from(&mut self, other: &SigningKeyVault) {
        if self.version == 0 {
            self.version = other.version.max(SIGNING_KEY_VAULT_VERSION);
        }
        for (&board_vk, &sk_bytes) in &other.board_self_keys {
            if sk_bytes == SCRUBBED_KEY_SENTINEL {
                continue;
            }
            match self.board_self_keys.get_mut(&board_vk) {
                Some(existing) if *existing == SCRUBBED_KEY_SENTINEL => {
                    *existing = sk_bytes;
                }
                Some(_) => {}
                None => {
                    self.board_self_keys.insert(board_vk, sk_bytes);
                }
            }
        }
        for (&board_vk, &sk_bytes) in &other.board_owner_keys {
            if sk_bytes == SCRUBBED_KEY_SENTINEL {
                continue;
            }
            match self.board_owner_keys.get_mut(&board_vk) {
                Some(existing) if *existing == SCRUBBED_KEY_SENTINEL => {
                    *existing = sk_bytes;
                }
                Some(_) => {}
                None => {
                    self.board_owner_keys.insert(board_vk, sk_bytes);
                }
            }
        }
        for (profile_id, &sk_bytes) in &other.profile_keys {
            if sk_bytes == SCRUBBED_KEY_SENTINEL {
                continue;
            }
            match self.profile_keys.get_mut(profile_id) {
                Some(existing) if *existing == SCRUBBED_KEY_SENTINEL => {
                    *existing = sk_bytes;
                }
                Some(_) => {}
                None => {
                    self.profile_keys.insert(profile_id.clone(), sk_bytes);
                }
            }
        }
    }
}

/// In-memory cache of the latest `SigningKeyVault` loaded from or saved to the
/// active delegate. `None` means the vault has not been fetched yet in this
/// session; `Some(vault)` means the delegate answered (even if empty).
static CACHED_KEY_VAULT: LazyLock<Mutex<Option<SigningKeyVault>>> =
    LazyLock::new(|| Mutex::new(None));

pub struct CurrentBoard {
    pub owner_key: Option<KeySetId>,
}

impl CurrentBoard {
    pub fn owner_id(&self) -> Option<MemberId> {
        self.owner_key.map(|vk| vk.into())
    }

    pub fn owner_key(&self) -> Option<&KeySetId> {
        self.owner_key.as_ref()
    }
}

impl PartialEq for CurrentBoard {
    fn eq(&self, other: &Self) -> bool {
        self.owner_key == other.owner_key
    }
}

/// A reusable identity: a display name and a signing key. Stored only on this
/// device; it is never published. Reusing a profile on several boards makes
/// the same member id appear on each; using another profile keeps them apart.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IdentityProfile {
    pub id: String,
    pub name: String,
    pub signing_key: ForaSigningKey,
    /// Optional Freenet Mail address. Kept on this device and published only
    /// on boards where the user enables visibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_address: Option<String>,
    /// Last local rename, in milliseconds since the epoch. The merge keeps the
    /// newest name when two tabs saved different ones.
    #[serde(default)]
    pub updated_at: u64,
    /// Upgradable global BLAKE3 identity Proof-of-Work bound to `signing_key.member_id()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_pow: Option<fora_core::board_state::identity_proof::IdentityPowV1>,
    /// Linked Viso persona public key (from `connect=v1&key=v1` or `wd1`).
    /// External Viso keys remain Ed25519.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viso_pk: Option<ed25519_dalek::VerifyingKey>,
    /// On-chain verifiable Viso delegation + `ante` proof bound to this profile's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viso_proof: Option<fora_core::board_state::identity_proof::VisoIdentityProofV1>,
    /// Cached verified Viso `ante` PoW bit strength.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viso_ante_bits: Option<u8>,
    /// Cached verified Viso `poh:github` presence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub viso_poh_github: bool,
    /// Verified Freenet GhostKey certificate binding for this profile's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_proof: Option<fora_core::board_state::identity_proof::GhostKeyProofV1>,
    /// Cached GhostKey base58 fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_fingerprint: Option<String>,
    /// Cached GhostKey USD donation amount parsed from `notary_info`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_amount_usd: Option<u32>,
    /// Opt-in (default: false) to attach this identity's linked GhostKey to
    /// Public Directory daily activity pings when posting as this identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub directory_ping_ghostkey: bool,
    /// HD derivation index if this profile was derived from the Master Seed HD.
    /// `None` for legacy or explicitly standalone keys (excluded from Personal Vault).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hd_index: Option<u32>,
}

impl IdentityProfile {
    pub fn new(name: String, signing_key: ForaSigningKey) -> Self {
        let id = signing_key.key_set_id().to_base58();
        Self {
            id,
            name,
            signing_key,
            mail_address: None,
            updated_at: profile_stamp(),
            identity_pow: None,
            viso_pk: None,
            viso_proof: None,
            viso_ante_bits: None,
            viso_poh_github: false,
            ghostkey_proof: None,
            ghostkey_fingerprint: None,
            ghostkey_amount_usd: None,
            directory_ping_ghostkey: false,
            hd_index: None,
        }
    }

    pub fn new_hd(name: String, signing_key: ForaSigningKey, hd_index: u32) -> Self {
        let mut p = Self::new(name, signing_key);
        p.hd_index = Some(hd_index);
        p
    }

    /// Native BLAKE3 identity PoW bits achieved on this profile's identity.
    pub fn native_pow_bits(&self) -> u8 {
        let member_id = self.signing_key.member_id();
        self.identity_pow
            .as_ref()
            .map(|p| {
                fora_core::board_state::identity_proof::identity_pow_bits(&member_id, p.nonce)
            })
            .unwrap_or(0)
    }

    /// Verified Viso `ante` PoW bits usable on-chain (only when `viso_proof` is bound).
    pub fn verified_viso_ante_bits(&self) -> u8 {
        let member_id = self.signing_key.member_id();
        self.viso_proof
            .as_ref()
            .and_then(|vp| vp.verify(&member_id).ok().flatten())
            .unwrap_or(0)
    }

    /// Best on-chain PoW bit level currently available on this profile.
    pub fn effective_pow_bits(&self) -> u8 {
        self.native_pow_bits().max(self.verified_viso_ante_bits())
    }

    /// Build an `OpenJoinCredentialV1` from the proofs currently attached to this profile.
    pub fn build_open_join_credential(
        &self,
        include_ghostkey: bool,
        include_viso: bool,
        joined_at: i64,
    ) -> fora_core::board_state::identity_proof::OpenJoinCredentialV1 {
        fora_core::board_state::identity_proof::OpenJoinCredentialV1 {
            pow: self.identity_pow.clone(),
            viso: if include_viso {
                self.viso_proof.clone()
            } else {
                None
            },
            ghostkey: if include_ghostkey {
                self.ghostkey_proof.clone()
            } else {
                None
            },
            joined_at,
            ..Default::default()
        }
    }

    /// A board-scoped signing key for this profile. The result is deterministic
    /// per board and cannot be turned back into the root key, so two boards
    /// that use different derived keys are not cryptographically linked.
    pub fn derive_for_board(&self, board_owner_vk: &KeySetId) -> ForaSigningKey {
        let material =
            [self.signing_key.to_bytes().as_slice(), board_owner_vk.as_bytes()].concat();
        let bytes = blake3::derive_key("fora-profile-board-v1", &material);
        ForaSigningKey::from_bytes(&bytes)
    }
}

/// How a new board treats the chosen profile. Public boards always use the
/// root key; on a private board the default derives a board-specific key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BoardIdentityMode {
    /// Use a key derived from the profile, keeping this board unlinkable.
    #[default]
    Derived,
    /// Use the profile's root key, linking this board to the others.
    Same,
}

/// Which boards a profile signs on, split by what that reveals.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileLinkability {
    /// Public boards signed with the profile's root key.
    pub public_boards: Vec<KeySetId>,
    /// Private boards signed with the profile's root key.
    pub private_boards: Vec<KeySetId>,
    /// Private boards signed with a key derived from the profile.
    pub derived_boards: Vec<KeySetId>,
    /// The same root key is visible on a public and on a private board.
    pub linked_across: bool,
}

pub(super) fn profile_stamp() -> u64 {
    crate::util::get_current_system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Boards {
    pub map: HashMap<KeySetId, BoardData>,
    #[serde(default)]
    pub current_board_key: Option<KeySetId>,
    /// Reusable identities created on this device.
    #[serde(default)]
    pub profiles: Vec<IdentityProfile>,
    /// Identities explicitly forgotten on this device (profile ID -> epoch-ms),
    /// so stale tabs or older delegate/vault snapshots never resurrect them.
    #[serde(default)]
    pub forgotten_profiles: BTreeMap<String, i64>,
    /// HD profile indices explicitly forgotten/archived on this device (hd_index -> epoch-ms),
    /// mirrored into `VaultPayloadV1.removed_profiles` so synced devices agree.
    #[serde(default)]
    pub forgotten_hd_profiles: BTreeMap<u32, i64>,
    /// Last-known display label for each archived HD profile index so the
    /// Archived HD identities list can display and restore it cleanly.
    #[serde(default)]
    pub archived_hd_profile_names: BTreeMap<u32, String>,
    /// Boards the user left on this device. A stale tab must not resurrect
    /// them when its save merges the stored map.
    #[serde(default)]
    pub removed: Vec<KeySetId>,
    /// Epoch-ms timestamps when each board in `removed` was removed locally,
    /// used to order removals vs. later re-joins across synced HD vaults.
    #[serde(default)]
    pub removed_at: HashMap<KeySetId, i64>,
    /// Epoch-ms timestamps when each board was created/joined/imported locally,
    /// used to order re-joins vs. earlier vault removals.
    #[serde(default)]
    pub joined_at: HashMap<KeySetId, i64>,
    /// Local display order for the board switcher.
    #[serde(default)]
    pub board_order: Vec<KeySetId>,
    /// Boards hidden from the main switcher but kept on this device.
    #[serde(default)]
    pub archived: Vec<KeySetId>,
    /// Per-device UI feature flags.
    #[serde(default)]
    pub client_features: ClientFeatures,
    /// Boards whose contract key changed due to WASM update.
    /// Each entry is (owner_vk, old_contract_key) for boards where the owner
    /// should send an upgrade pointer to the old contract.
    #[serde(skip)]
    pub migrated_boards: Vec<(KeySetId, ContractKey)>,
    /// Image hashes this device refuses to download or show, independent of
    /// any board.
    #[serde(default)]
    pub blocked_image_hashes: Vec<[u8; 32]>,
    /// Renew old uploaded images automatically. Off by default; at most a
    /// small batch per day when on.
    #[serde(default)]
    pub auto_renew_images: bool,
    /// Last automatic renewal pass, in ms since the Unix epoch.
    #[serde(default)]
    pub last_auto_renew_at: i64,
    /// Images this device uploaded, used for renewal and reuse.
    ///
    /// Kept in memory only: the entries carry raw blob state up to 24 MiB and
    /// are stored under their own delegate key, so loading the board list does
    /// not wait for them. The field still deserializes so a blob written by an
    /// older version can be migrated; new saves omit it.
    #[serde(default, skip_serializing)]
    pub owned_images: Vec<OwnedImage>,
}

impl PartialEq for Boards {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
            && self.current_board_key == other.current_board_key
            && self.profiles == other.profiles
            && self.forgotten_profiles == other.forgotten_profiles
            && self.forgotten_hd_profiles == other.forgotten_hd_profiles
            && self.archived_hd_profile_names == other.archived_hd_profile_names
            && self.removed == other.removed
            && self.removed_at == other.removed_at
            && self.joined_at == other.joined_at
            && self.board_order == other.board_order
            && self.archived == other.archived
            && self.client_features == other.client_features
            && self.blocked_image_hashes == other.blocked_image_hashes
            && self.auto_renew_images == other.auto_renew_images
            && self.last_auto_renew_at == other.last_auto_renew_at
            && self.owned_images == other.owned_images
    }
}

/// Lightweight pre-PQ profile schema used by `Boards::decode` to rescue local
/// identity seeds from legacy Ed25519 `boards_data` blobs on cutover.
#[derive(Deserialize)]
struct LegacyIdentityProfileV1 {
    id: String,
    name: String,
    signing_key: ed25519_dalek::SigningKey,
    #[serde(default)]
    mail_address: Option<String>,
    #[serde(default)]
    updated_at: u64,
    #[serde(default)]
    viso_pk: Option<ed25519_dalek::VerifyingKey>,
    #[serde(default)]
    viso_ante_bits: Option<u8>,
    #[serde(default)]
    viso_poh_github: bool,
    #[serde(default)]
    ghostkey_fingerprint: Option<String>,
    #[serde(default)]
    ghostkey_amount_usd: Option<u32>,
}

/// Lightweight pre-PQ `boards_data` schema used as a fallback rescue path.
#[derive(Deserialize)]
struct LegacyBoardsV1 {
    #[serde(default)]
    profiles: Vec<LegacyIdentityProfileV1>,
    #[serde(default)]
    client_features: ClientFeatures,
    #[serde(default)]
    blocked_image_hashes: Vec<[u8; 32]>,
    #[serde(default)]
    auto_renew_images: bool,
    #[serde(default)]
    last_auto_renew_at: i64,
    #[serde(default)]
    owned_images: Vec<OwnedImage>,
}

fn convert_legacy_profile(legacy: LegacyIdentityProfileV1) -> IdentityProfile {
    let seed = legacy.signing_key.to_bytes();
    let sk = ForaSigningKey::from_bytes(&seed);
    let mut profile = IdentityProfile::new(legacy.name, sk);
    // Preserve the legacy profile id when scrubbed so vault hydration can
    // look up the real 32-byte seed by its stored key in `SigningKeyVault`.
    if seed == SCRUBBED_KEY_SENTINEL {
        profile.id = legacy.id;
    }
    profile.mail_address = legacy.mail_address;
    profile.updated_at = legacy.updated_at;
    profile.viso_pk = legacy.viso_pk;
    profile.viso_ante_bits = legacy.viso_ante_bits;
    profile.viso_poh_github = legacy.viso_poh_github;
    profile.ghostkey_fingerprint = legacy.ghostkey_fingerprint;
    profile.ghostkey_amount_usd = legacy.ghostkey_amount_usd;
    profile
}

fn decode_profiles_lenient(value: &ciborium::value::Value) -> Vec<IdentityProfile> {
    if let Ok(profiles) = value.deserialized::<Vec<IdentityProfile>>() {
        return profiles;
    }
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if let Ok(profile) = item.deserialized::<IdentityProfile>() {
            out.push(profile);
        } else if let Ok(legacy) = item.deserialized::<LegacyIdentityProfileV1>() {
            out.push(convert_legacy_profile(legacy));
        }
    }
    out
}

impl Boards {
    /// Decode the stored blob even when one board is incompatible. A board
    /// written by an older schema (the ids changed before v95) must not take
    /// the whole device's board list down with it: keep every board that
    /// still decodes and report the rest.
    /// A board present in the map was re-added (import or rejoin); its old
    /// removal tombstone must not drop it on the next load.
    pub fn clear_removed_for_present(&mut self) {
        self.removed.retain(|key| !self.map.contains_key(key));
        self.removed_at.retain(|key, _| !self.map.contains_key(key));
    }

    /// Record a deliberate local board removal with a timestamp so synced
    /// HD vaults honor the deletion instead of resurrecting the board.
    pub fn mark_board_removed(&mut self, board_key: KeySetId, at_ms: i64) {
        self.map.remove(&board_key);
        if !self.removed.contains(&board_key) {
            self.removed.push(board_key);
        }
        let entry = self.removed_at.entry(board_key).or_insert(at_ms);
        if at_ms > *entry {
            *entry = at_ms;
        }
        self.joined_at.remove(&board_key);
    }

    /// Record a local board creation/join/import timestamp and clear any older
    /// removal tombstone for the same board.
    pub fn mark_board_joined(&mut self, board_key: KeySetId, at_ms: i64) {
        self.removed.retain(|key| *key != board_key);
        self.removed_at.remove(&board_key);
        let entry = self.joined_at.entry(board_key).or_insert(at_ms);
        if at_ms > *entry {
            *entry = at_ms;
        }
    }

    /// Display order for the switcher. Keys missing from the saved order keep
    /// the map's deterministic order at the end.
    pub fn ordered_keys(&self) -> Vec<KeySetId> {
        let mut keys: Vec<KeySetId> = self
            .board_order
            .iter()
            .copied()
            .filter(|key| self.map.contains_key(key))
            .collect();
        let mut extra: Vec<KeySetId> = self
            .map
            .keys()
            .copied()
            .filter(|key| !keys.contains(key))
            .collect();
        extra.compact_sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        keys.extend(extra);
        keys
    }

    /// Move one visible board one slot up (`delta = -1`) or down (`delta = 1`).
    pub fn move_board(&mut self, key: KeySetId, delta: isize) {
        let mut keys: Vec<KeySetId> = self
            .ordered_keys()
            .into_iter()
            .filter(|candidate| !self.is_archived(*candidate))
            .collect();
        let Some(index) = keys.iter().position(|candidate| *candidate == key) else {
            return;
        };
        let target = index as isize + delta;
        if target < 0 || target >= keys.len() as isize {
            return;
        }
        keys.swap(index, target as usize);
        self.board_order = keys;
    }

    /// Move one visible (non-archived) board directly to `to_index`.
    pub fn reorder_board(&mut self, key: KeySetId, to_index: usize) {
        let mut keys: Vec<KeySetId> = self
            .ordered_keys()
            .into_iter()
            .filter(|candidate| !self.is_archived(*candidate))
            .collect();
        let Some(from_index) = keys.iter().position(|candidate| *candidate == key) else {
            return;
        };
        let clamped = to_index.min(keys.len().saturating_sub(1));
        if from_index == clamped {
            return;
        }
        let item = keys.remove(from_index);
        keys.insert(clamped, item);
        self.board_order = keys;
    }

    pub fn set_archived(&mut self, key: KeySetId, archived: bool) {
        if archived {
            if !self.archived.contains(&key) {
                self.archived.push(key);
            }
        } else {
            self.archived.retain(|candidate| *candidate != key);
        }
    }

    pub fn is_archived(&self, key: KeySetId) -> bool {
        self.archived.contains(&key)
    }

    /// Recompute each board contract key from the bundled wasm. A mismatch
    /// means the board was built with an older contract: remember the old key
    /// for the upgrade pointer and use the new key from now on.
    pub fn refresh_contract_keys(&mut self) {
        let mut changed = 0usize;
        let mut queued = 0usize;
        let expected: Vec<(KeySetId, ContractKey)> = self
            .map
            .keys()
            .map(|owner| (*owner, crate::util::owner_vk_to_contract_key(owner)))
            .collect();
        for (owner, expected) in expected {
            if let Some(board) = self.map.get_mut(&owner) {
                // Defer contract-key refresh and owner-profile backfill for scrubbed
                // boards until their real signing keys are hydrated from the vault.
                if is_scrubbed_signing_key(&board.self_sk)
                    || board.owner_sk.as_ref().is_some_and(is_scrubbed_signing_key)
                {
                    continue;
                }
                board.backfill_owner_profile();
                if board.contract_key != expected {
                    changed += 1;
                    // Only the owner can sign the upgrade pointer; other
                    // clients update the key silently.
                    if board.is_current_owner() {
                        self.migrated_boards.push((owner, board.contract_key));
                        queued += 1;
                    }
                    board.contract_key = expected;
                }
            }
        }
        if changed > 0 {
            dioxus::logger::tracing::info!(
                "Rekey refresh: {changed} changed, {queued} queued"
            );
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Boards> {
        use dioxus::logger::tracing::warn;

        if let Ok(mut boards) = fora_core::cbor_de::decode_slice::<Boards>(bytes) {
            boards.clear_removed_for_present();
            boards.refresh_contract_keys();
            return Some(boards);
        }
        let value: ciborium::value::Value = match ciborium::de::from_reader(bytes) {
            Ok(v) => v,
            Err(_) => {
                // Fallback: try direct LegacyBoardsV1 profile rescue.
                let legacy = fora_core::cbor_de::decode_slice::<LegacyBoardsV1>(bytes).ok()?;
                return Some(Boards {
                    map: HashMap::new(),
                    current_board_key: None,
                    profiles: legacy
                        .profiles
                        .into_iter()
                        .map(convert_legacy_profile)
                        .collect(),
                    forgotten_profiles: BTreeMap::new(),
                    forgotten_hd_profiles: BTreeMap::new(),
                    archived_hd_profile_names: BTreeMap::new(),
                    removed: Vec::new(),
                    removed_at: HashMap::new(),
                    joined_at: HashMap::new(),
                    board_order: Vec::new(),
                    archived: Vec::new(),
                    client_features: legacy.client_features,
                    migrated_boards: Vec::new(),
                    blocked_image_hashes: legacy.blocked_image_hashes,
                    auto_renew_images: legacy.auto_renew_images,
                    last_auto_renew_at: legacy.last_auto_renew_at,
                    owned_images: legacy.owned_images,
                });
            }
        };
        let entries = value.as_map()?;
        let mut boards = Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: BTreeMap::new(),
            forgotten_hd_profiles: BTreeMap::new(),
            archived_hd_profile_names: BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        };
        let mut dropped = 0usize;
        for (key, value) in entries {
            match key.as_text() {
                Some("map") => {
                    let Some(map) = value.as_map() else { continue };
                    for (board_key, board_value) in map {
                        let Ok(owner) = board_key.deserialized::<KeySetId>() else {
                            dropped += 1;
                            continue;
                        };
                        match board_value.deserialized::<BoardData>() {
                            Ok(board) => {
                                boards.map.insert(owner, board);
                            }
                            Err(error) => {
                                dropped += 1;
                                warn!(
                                    "Dropping stored board {}: {error}",
                                    MemberId::from(&owner)
                                );
                            }
                        }
                    }
                }
                Some("current_board_key") => {
                    boards.current_board_key = value.deserialized().ok();
                }
                Some("removed") => {
                    boards.removed = value.deserialized().unwrap_or_default();
                }
                Some("removed_at") => {
                    boards.removed_at = value.deserialized().unwrap_or_default();
                }
                Some("joined_at") => {
                    boards.joined_at = value.deserialized().unwrap_or_default();
                }
                Some("profiles") => {
                    boards.profiles = decode_profiles_lenient(value);
                }
                Some("forgotten_profiles") => {
                    boards.forgotten_profiles = value.deserialized().unwrap_or_default();
                }
                Some("forgotten_hd_profiles") => {
                    boards.forgotten_hd_profiles = value.deserialized().unwrap_or_default();
                }
                Some("archived_hd_profile_names") => {
                    boards.archived_hd_profile_names = value.deserialized().unwrap_or_default();
                }
                Some("board_order") => {
                    boards.board_order = value.deserialized().unwrap_or_default();
                }
                Some("archived") => {
                    boards.archived = value.deserialized().unwrap_or_default();
                }
                Some("owned_images") => {
                    boards.owned_images = value.deserialized().unwrap_or_default();
                }
                Some("client_features") => {
                    boards.client_features = value.deserialized().unwrap_or_default();
                }
                Some("blocked_image_hashes") => {
                    boards.blocked_image_hashes = value.deserialized().unwrap_or_default();
                }
                Some("auto_renew_images") => {
                    boards.auto_renew_images = value.deserialized().unwrap_or(false);
                }
                Some("last_auto_renew_at") => {
                    boards.last_auto_renew_at = value.deserialized().unwrap_or(0);
                }
                _ => {}
            }
        }
        if dropped > 0 {
            warn!("Dropped {dropped} stored board(s) written by an incompatible version");
        }
        boards.clear_removed_for_present();
        boards.refresh_contract_keys();
        Some(boards)
    }

    pub fn create_new_board_with_name(
        &mut self,
        self_sk: ForaSigningKey,
        name: String,
        nickname: String,
        is_private: bool,
    ) -> KeySetId {
        // Old callers use one key for ownership and posts. New boards can
        // choose a separate owner key and a reusable profile.
        let profile = IdentityProfile::new(nickname.clone(), self_sk.clone());
        // The key is freshly made for this board, so reusing it links nothing.
        self.create_new_board_with_identity(
            self_sk,
            profile,
            BoardIdentityMode::Same,
            name,
            nickname,
            is_private,
        )
    }

    /// Merge cryptographic identity proofs (BLAKE3 Identity PoW, Viso persona/ante/PoH,
    /// and GhostKey bindings) from `incoming` onto `existing`, filling missing fields and
    /// keeping whichever proof has higher work bits or USD tier.
    fn merge_profile_proofs(existing: &mut IdentityProfile, incoming: &IdentityProfile) {
        let member_id = if !is_scrubbed_signing_key(&existing.signing_key) {
            Some(existing.signing_key.member_id())
        } else if !is_scrubbed_signing_key(&incoming.signing_key) {
            Some(incoming.signing_key.member_id())
        } else {
            KeySetId::from_base58(&existing.id)
                .ok()
                .map(|id| id.to_member_id())
        };

        if let Some(ref inc_pow) = incoming.identity_pow {
            let take = match (&existing.identity_pow, member_id) {
                (None, _) => true,
                (Some(ex_pow), Some(mid)) => {
                    let ex_bits =
                        fora_core::board_state::identity_proof::identity_pow_bits(&mid, ex_pow.nonce);
                    let inc_bits = fora_core::board_state::identity_proof::identity_pow_bits(
                        &mid,
                        inc_pow.nonce,
                    );
                    inc_bits > ex_bits
                }
                (Some(_), None) => false,
            };
            if take {
                existing.identity_pow = Some(inc_pow.clone());
            }
        }

        if existing.viso_pk.is_none() && incoming.viso_pk.is_some() {
            existing.viso_pk = incoming.viso_pk;
        }
        if let Some(ref inc_proof) = incoming.viso_proof {
            let take = match &existing.viso_proof {
                None => true,
                Some(ex_proof) => {
                    let inc_has_ante = inc_proof.ante.is_some();
                    let ex_has_ante = ex_proof.ante.is_some();
                    let inc_bits = incoming.viso_ante_bits.unwrap_or(0);
                    let ex_bits = existing.viso_ante_bits.unwrap_or(0);
                    (inc_has_ante && !ex_has_ante) || inc_bits > ex_bits
                }
            };
            if take {
                existing.viso_proof = Some(inc_proof.clone());
                existing.viso_pk = Some(inc_proof.viso_pk);
            }
        }
        if let Some(inc_bits) = incoming.viso_ante_bits {
            if existing.viso_ante_bits.is_none_or(|ex| inc_bits > ex) {
                existing.viso_ante_bits = Some(inc_bits);
            }
        }
        existing.viso_poh_github |= incoming.viso_poh_github;

        if let Some(ref inc_gk) = incoming.ghostkey_proof {
            let take = existing.ghostkey_proof.is_none()
                || incoming.ghostkey_amount_usd.unwrap_or(0)
                    > existing.ghostkey_amount_usd.unwrap_or(0);
            if take {
                existing.ghostkey_proof = Some(inc_gk.clone());
                if incoming.ghostkey_fingerprint.is_some() {
                    existing.ghostkey_fingerprint = incoming.ghostkey_fingerprint.clone();
                }
                if incoming.ghostkey_amount_usd.is_some() {
                    existing.ghostkey_amount_usd = incoming.ghostkey_amount_usd;
                }
            }
        }
        if existing.ghostkey_fingerprint.is_none() && incoming.ghostkey_fingerprint.is_some() {
            existing.ghostkey_fingerprint = incoming.ghostkey_fingerprint.clone();
        }
        if let Some(inc_usd) = incoming.ghostkey_amount_usd {
            if existing.ghostkey_amount_usd.is_none_or(|ex| inc_usd > ex) {
                existing.ghostkey_amount_usd = Some(inc_usd);
            }
        }
        if existing.hd_index.is_none() && incoming.hd_index.is_some() {
            existing.hd_index = incoming.hd_index;
        }
    }

    /// Store a profile once, keyed by its verifying key. When two tabs know
    /// the same key, the newer rename wins; a tie is broken by the name so
    /// both tabs converge. Scrubbed sentinel keys never overwrite real keys.
    pub fn remember_profile(&mut self, profile: IdentityProfile) {
        if is_scrubbed_signing_key(&profile.signing_key) {
            if let Some(existing) = self
                .profiles
                .iter_mut()
                .find(|existing| existing.id == profile.id)
            {
                let newer = profile.updated_at > existing.updated_at
                    || (profile.updated_at == existing.updated_at && profile.name > existing.name);
                if newer {
                    existing.name = profile.name.clone();
                    existing.updated_at = profile.updated_at;
                    existing.directory_ping_ghostkey = profile.directory_ping_ghostkey;
                }
                if profile.mail_address.is_some() {
                    existing.mail_address = profile.mail_address.clone();
                }
                Self::merge_profile_proofs(existing, &profile);
            }
            return;
        }
        let key_id = profile.signing_key.key_set_id();
        if let Some(existing) = self.profiles.iter_mut().find(|existing| {
            (!is_scrubbed_signing_key(&existing.signing_key)
                && existing.signing_key.key_set_id() == key_id)
                || existing.id == profile.id
        }) {
            if is_scrubbed_signing_key(&existing.signing_key) {
                existing.signing_key = profile.signing_key.clone();
            }
            let newer = profile.updated_at > existing.updated_at
                || (profile.updated_at == existing.updated_at && profile.name > existing.name);
            if newer {
                existing.name = profile.name.clone();
                existing.updated_at = profile.updated_at;
                existing.directory_ping_ghostkey = profile.directory_ping_ghostkey;
            }
            if profile.mail_address.is_some() {
                existing.mail_address = profile.mail_address.clone();
            }
            Self::merge_profile_proofs(existing, &profile);
            return;
        }
        if let Some(hd_idx) = profile.hd_index {
            self.forgotten_hd_profiles.remove(&hd_idx);
            self.archived_hd_profile_names.remove(&hd_idx);
        }
        self.forgotten_profiles.remove(&profile.id);
        self.profiles.push(profile);
    }

    /// Rename a stored profile. Signing keys do not change, so the member id
    /// stays the same on every board.
    pub fn rename_profile(&mut self, id: &str, name: String) -> bool {
        let Some(profile) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        profile.name = name;
        profile.updated_at = profile_stamp();
        true
    }

    /// Store or clear the profile's Freenet Mail address. Publishing it on a
    /// board is a separate, explicit action.
    pub fn set_profile_mail_address(&mut self, id: &str, address: Option<String>) -> bool {
        let Some(profile) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        profile.mail_address = address;
        profile.updated_at = profile_stamp();
        true
    }

    /// Enable or disable attaching this identity's linked GhostKey to Public
    /// Directory daily activity pings when posting as this identity.
    pub fn set_profile_directory_ping_ghostkey(&mut self, id: &str, enabled: bool) -> bool {
        let Some(profile) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        profile.directory_ping_ghostkey = enabled;
        profile.updated_at = profile_stamp();
        true
    }

    /// Drop a profile from this device and record a timestamped tombstone so
    /// reloads, stale tabs, and synced HD vaults never resurrect it.
    /// Boards already using its key keep working.
    pub fn forget_profile(&mut self, id: &str) -> bool {
        let hd_index = self
            .profiles
            .iter()
            .find(|p| p.id == id)
            .and_then(|p| p.hd_index);
        let at_ms = profile_stamp() as i64;
        self.forget_profile_with_timestamp(id, hd_index, at_ms)
    }

    /// Drop a profile and record a tombstone with an explicit epoch-ms timestamp.
    pub fn forget_profile_with_timestamp(
        &mut self,
        id: &str,
        hd_index: Option<u32>,
        at_ms: i64,
    ) -> bool {
        let existing_meta = self
            .profiles
            .iter()
            .find(|p| p.id == id)
            .map(|p| (p.hd_index, p.name.clone()));
        let matched_hd = hd_index.or_else(|| existing_meta.as_ref().and_then(|(idx, _)| *idx));
        let existing_name = existing_meta.map(|(_, name)| name);
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != id);
        let entry = self.forgotten_profiles.entry(id.to_string()).or_insert(at_ms);
        if at_ms > *entry {
            *entry = at_ms;
        }
        if let Some(idx) = matched_hd {
            let hd_entry = self.forgotten_hd_profiles.entry(idx).or_insert(at_ms);
            if at_ms > *hd_entry {
                *hd_entry = at_ms;
            }
            if let Some(name) = existing_name.filter(|n| !n.trim().is_empty()) {
                self.archived_hd_profile_names.insert(idx, name);
            }
        }
        before != self.profiles.len()
    }

    /// True if `id` / `hd_index` has a tombstone at least as recent as `updated_at_ms`.
    pub fn is_profile_forgotten(
        &self,
        id: &str,
        hd_index: Option<u32>,
        updated_at_ms: u64,
    ) -> bool {
        let ts = updated_at_ms as i64;
        if let Some(&rem_ts) = self.forgotten_profiles.get(id) {
            if rem_ts >= ts {
                return true;
            }
        }
        if let Some(idx) = hd_index {
            if let Some(&rem_ts) = self.forgotten_hd_profiles.get(&idx) {
                if rem_ts >= ts {
                    return true;
                }
            }
        }
        false
    }

    /// The stored profile a board posts as. Newer boards name it; boards from
    /// before the link fall back to a key match.
    pub fn profile_for_board(&self, board: &BoardData) -> Option<&IdentityProfile> {
        if let Some(id) = board.profile_id.as_deref() {
            if let Some(profile) = self.profiles.iter().find(|profile| profile.id == id) {
                return Some(profile);
            }
        }
        self.profiles
            .iter()
            .find(|profile| profile.signing_key == board.self_sk)
    }

    /// Where a profile is visible: root key on public or private boards, and
    /// derived keys on private boards. The root key on a public board and on
    /// a private board links the same person across both.
    pub fn profile_linkability(&self, profile: &IdentityProfile) -> ProfileLinkability {
        let root_id = profile.signing_key.key_set_id();
        let mut linkability = ProfileLinkability::default();
        for (owner, board) in &self.map {
            let uses_root = board.self_sk.key_set_id() == root_id;
            let named_here = board.profile_id.as_deref() == Some(profile.id.as_str());
            if !uses_root && !named_here {
                continue;
            }
            if uses_root {
                if board.is_private() {
                    linkability.private_boards.push(*owner);
                } else {
                    linkability.public_boards.push(*owner);
                }
            } else if board.self_sk.key_set_id()
                == profile.derive_for_board(&board.owner_vk).key_set_id()
            {
                linkability.derived_boards.push(*owner);
            }
        }
        linkability.public_boards.compact_sort_by_key(|vk| vk.to_bytes());
        linkability.private_boards.compact_sort_by_key(|vk| vk.to_bytes());
        linkability.derived_boards.compact_sort_by_key(|vk| vk.to_bytes());
        linkability.linked_across =
            !linkability.public_boards.is_empty() && !linkability.private_boards.is_empty();
        linkability
    }

    /// Root profile to publish with an identity export, when this board names
    /// one and it is still stored here.
    pub fn export_root_profile(&self, board: &BoardData) -> Option<IdentityProfile> {
        let id = board.profile_id.as_deref()?;
        self.profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
    }

    /// Register the root profile carried by an identity export. Returns the
    /// id the imported board should record, or `None` for older exports that
    /// only carry the board key.
    pub fn register_imported_profile(
        &mut self,
        export: &fora_core::board_state::identity::IdentityExport,
    ) -> Option<String> {
        let id = export.profile_id.clone()?;
        let signing_key = export.profile_signing_key.clone()?;
        let name = export
            .profile_name
            .clone()
            .unwrap_or_else(|| "Imported identity".to_string());
        let mut profile = IdentityProfile::new(name, signing_key);
        // Keep the exported id so `profile_for_board` resolves the link even
        // if the key bytes were produced by another client.
        profile.id = id.clone();
        self.remember_profile(profile);
        Some(id)
    }

    /// Create a board owned by `owner_sk`, with `profile` as its member and
    /// administrator. Reusing a profile on several boards links their member
    /// ids; a new profile keeps them apart. A private board in the default
    /// mode signs with a key derived from the profile instead.
    pub fn create_new_board_with_identity(
        &mut self,
        owner_sk: ForaSigningKey,
        profile: IdentityProfile,
        identity_mode: BoardIdentityMode,
        name: String,
        nickname: String,
        is_private: bool,
    ) -> KeySetId {
        use dioxus::logger::tracing::info;
        info!(
            "🟢 create_new_board_with_identity called: name='{}', nickname='{}', is_private={}",
            name, nickname, is_private
        );

        let owner_vks = owner_sk.verifying_key();
        let owner_vk = owner_sk.key_set_id();
        let self_sk = if is_private
            && identity_mode == BoardIdentityMode::Derived
            && profile.signing_key.key_set_id() != owner_vk
        {
            profile.derive_for_board(&owner_vk)
        } else {
            profile.signing_key.clone()
        };
        let profile_vk = self_sk.verifying_key();
        let profile_key_id = self_sk.key_set_id();
        let has_separate_profile = profile_key_id != owner_vk;
        let mut board_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_vks),
            ..Default::default()
        };
        if self.client_features.topic_boards {
            // Topic boards are section-sharded by default. The older
            // `sectioned_boards` flag stays in the stored features so a
            // device that predates this change still deserializes.
            board_state.mode = fora_core::board_state::BoardModeV1::SectionedTopicIndex;
        }

        // Generate board secret if private
        info!("🟢 Creating privacy mode and secrets...");
        let (privacy_mode, board_secret, board_secret_version) = if is_private {
            info!("🟢 Generating private board secret...");
            // Generate a random 32-byte secret.
            // Do NOT emit a legacy X25519-only EncryptedSecretForMemberV1 blob
            // for the owner/profile: below we publish their ML-KEM-768 key and
            // seal version 0 exclusively via hybrid X25519 + ML-KEM-768
            // (`PqSecretsV1`), preventing harvest-now-decrypt-later exposure.
            let secret = crate::util::ecies::generate_board_secret();

            // Create the secret version record
            let secret_version = SecretVersionRecordV1 {
                version: 0,
                cipher_spec: BoardCipherSpec::Aes256Gcm,
                created_at: get_current_system_time(),
                category_id: None,
            };

            let authorized_version =
                AuthorizedSecretVersionRecord::new(secret_version, &owner_sk);

            // Add version metadata to board state (hybrid PQ blobs added below)
            board_state.secrets.versions.push(authorized_version);
            board_state.secrets.current_version = 0;

            info!("🟢 Private board secret generated (hybrid PQ only)");
            (PrivacyMode::Private, Some(secret), Some(0u32))
        } else {
            info!("🟢 Public board, no secret needed");
            (PrivacyMode::Public, None, None)
        };

        // New boards start with no default sections so the owner defines the
        // board structure from scratch.

        // Set initial configuration with privacy mode
        info!("🟢 Creating configuration...");
        let config = Configuration {
            owner_member_id: owner_vk.into(),
            privacy_mode,
            display: BoardDisplayMetadata {
                name: if let Some(ref secret) = board_secret {
                    // Encrypt board name for private boards
                    use crate::util::ecies::encrypt_with_symmetric_key;
                    let (ciphertext, nonce) =
                        encrypt_with_symmetric_key(secret, name.as_bytes(), 0);
                    SealedBytes::Private {
                        ciphertext,
                        nonce,
                        secret_version: 0,
                        declared_len_bytes: name.len() as u32,
                    }
                } else {
                    SealedBytes::public(name.into_bytes())
                },
                description: None,
            },
            updated_at: get_current_system_time(),
            open_join_enabled: !is_private,
            min_identity_pow_bits: if !is_private { 16 } else { 0 },
            ghostkey_bypass_min_usd: if !is_private { Some(1) } else { None },
            owner_display_badge: if has_separate_profile {
                fora_core::board_state::configuration::OwnerDisplayBadge::Member(
                    profile_key_id.into(),
                )
            } else {
                fora_core::board_state::configuration::OwnerDisplayBadge::Unset
            },
            ..Configuration::default()
        };
        board_state.configuration = AuthorizedConfigurationV1::new(config, &owner_sk);

        // Add the profile to member_info; the owner key is not a member.
        let owner_info = MemberInfo {
            member_id: profile_key_id.into(),
            version: 0,
            preferred_nickname: if let Some(ref secret) = board_secret {
                // Encrypt nickname for private boards
                use crate::util::ecies::encrypt_with_symmetric_key;
                let (ciphertext, nonce) =
                    encrypt_with_symmetric_key(secret, nickname.as_bytes(), 0);
                SealedBytes::Private {
                    ciphertext,
                    nonce,
                    secret_version: 0,
                    declared_len_bytes: nickname.len() as u32,
                }
            } else {
                SealedBytes::public(nickname.into_bytes())
            },
        };
        let authorized_profile_info = AuthorizedMemberInfo::new(owner_info, &self_sk);
        board_state
            .member_info
            .member_info
            .push(authorized_profile_info.clone());

        let self_authorized_member = if has_separate_profile {
            // The contract keeps the owner out of the members list. The chosen
            // profile becomes a member and an administrator.
            let member = Member {
                owner_member_id: owner_vk.into(),
                invited_by: owner_vk.into(),
                member_vk: profile_vk,
                join_proof: None,
                open_join: None,
            };
            let authorized = AuthorizedMember::new(member, &owner_sk);
            board_state.members.members.push(authorized.clone());
            let admin = Admin {
                member_id: profile_key_id.into(),
                generation: 0,
                signed_at: get_current_system_time(),
                appointed_at: None,
                can_edit_news: false,
            };
            board_state
                .admin
                .admins
                .push(AuthorizedAdmin::new(admin, &owner_sk));
            Some(authorized)
        } else {
            None
        };

        // Remember the root profile so it can be reused on another board. A
        // derived board key is never stored as a profile of its own.
        let profile_id = profile.id.clone();
        self.remember_profile(profile);

        // Generate contract key for the board
        info!("🟢 Generating contract key...");
        let parameters = ChatBoardParametersV1 { owner: owner_vk };
        let params_bytes = to_cbor_vec(&parameters);
        // Use the full ContractKey constructor that includes the code hash
        let contract_key =
            contract_key_for(WasmAsset::BoardContract, Parameters::from(params_bytes));
        info!("🟢 Contract key generated: {:?}", contract_key);

        info!("🟢 Creating BoardData struct...");
        let secrets = if let Some(secret) = board_secret {
            let mut map = HashMap::new();
            map.insert(0, secret);
            map
        } else {
            HashMap::new()
        };
        let mut board_data = BoardData {
            owner_vk,
            board_state,
            self_sk,
            owner_sk: Some(owner_sk),
            owner_profile_id: Some(profile_id.clone()),
            profile_id: Some(profile_id),
            contract_key,
            secrets,
            current_secret_version: board_secret_version,
            last_secret_rotation: if board_secret_version.is_some() {
                Some(get_current_system_time())
            } else {
                None
            },
            key_migrated_to_delegate: false, // Will be checked/migrated on startup
            self_authorized_member,
            invite_chain: vec![],
            self_member_info: Some(authorized_profile_info),
            self_avatar: None,
            self_stats: None,
            spectator: false,
            owner_hd_index: None,
            standalone: false,
            category_secrets: HashMap::new(),
            old_category_secrets: HashMap::new(),
            collapsed_groups: Vec::new(),
            last_visit: 0,
            topic_read: HashMap::new(),
            topic_read_replies: HashMap::new(),
            read_all_before: 0,
            participated_topics: std::collections::HashSet::new(),
            topic_drafts: HashMap::new(),
            pending_uploads: Vec::new(),
            subscribed_categories: Vec::new(),
            notification_mode: NotificationMode::All,
            notification_mode_updated_at: 0,
            mail_visibility: MailVisibility::Hidden,
            nickname_requests: Vec::new(),
        };

        if board_data.is_private() {
            board_data.ensure_pq_key();
            board_data.generate_missing_pq_secrets();
        }
        board_data.refresh_authority_root();

        info!("🟢 Inserting board into map...");
        let joined_ms = fora_core::board_state::rate_limit::system_time_ms(
            crate::util::get_current_system_time(),
        );
        self.mark_board_joined(owner_vk, joined_ms);
        self.map.insert(owner_vk, board_data);
        info!("🟢 create_new_board_with_name completed successfully, returning owner_vk");
        owner_vk
    }

    /// Merge the other Boards into this Boards (eg. when Boards are loaded from storage)
    pub fn merge(&mut self, other: Boards) -> Result<(), String> {
        // Top-level UI preferences live on this device. When the in-memory
        // copy has no value yet (initial delegate load), take the stored one.
        if self.board_order.is_empty() {
            self.board_order = other.board_order.clone();
        }
        if self.archived.is_empty() {
            self.archived = other.archived.clone();
        }
        // Merge removal and join timestamps first (newest timestamp wins) so we
        // never retain stale `removed` tombstones for boards already present in
        // `self.map` with a newer `joined_at`.
        for (key, ts) in other.removed_at {
            let entry = self.removed_at.entry(key).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        for (key, ts) in other.joined_at {
            let entry = self.joined_at.entry(key).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        // A board the user left stays gone even when an older snapshot still
        // carries it, unless it is present locally with a strictly newer join.
        for key in other.removed {
            let rejoined_locally = self.map.contains_key(&key)
                && self.joined_at.get(&key).copied().unwrap_or(0)
                    > self.removed_at.get(&key).copied().unwrap_or(0);
            if !rejoined_locally && !self.removed.contains(&key) {
                self.removed.push(key);
            }
        }
        self.removed.retain(|key| {
            if !self.map.contains_key(key) {
                return true;
            }
            let joined = self.joined_at.get(key).copied().unwrap_or(0);
            let removed = self.removed_at.get(key).copied().unwrap_or(0);
            removed >= joined
        });
        self.removed_at.retain(|key, removed| {
            if !self.map.contains_key(key) {
                return true;
            }
            let joined = self.joined_at.get(key).copied().unwrap_or(0);
            *removed >= joined
        });
        // The device denylist follows the union rule: a hash blocked on
        // another tab or in an older snapshot stays blocked here.
        for hash in other.blocked_image_hashes {
            if !self.blocked_image_hashes.contains(&hash) {
                self.blocked_image_hashes.push(hash);
            }
        }
        // Merge profile tombstones (newest timestamp wins) and prune any
        // locally held profile superseded by a newer/equal tombstone.
        for (pid, ts) in other.forgotten_profiles {
            let entry = self.forgotten_profiles.entry(pid).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        for (idx, ts) in other.forgotten_hd_profiles {
            let entry = self.forgotten_hd_profiles.entry(idx).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        for (idx, name) in other.archived_hd_profile_names {
            if !name.trim().is_empty() {
                self.archived_hd_profile_names.entry(idx).or_insert(name);
            }
        }
        self.profiles.retain(|p| {
            self
                .forgotten_profiles
                .get(&p.id).is_none_or(|&rem_ts| rem_ts < p.updated_at as i64)
                && !p.hd_index.is_some_and(|idx| {
                    self.forgotten_hd_profiles
                        .get(&idx)
                        .is_some_and(|&rem_ts| rem_ts >= p.updated_at as i64)
                })
        });
        // Profiles are local and merge by signing key, newest rename first,
        // respecting forgotten tombstones so stale tabs never resurrect them.
        for profile in other.profiles {
            if self.is_profile_forgotten(&profile.id, profile.hd_index, profile.updated_at) {
                continue;
            }
            self.remember_profile(profile);
        }
        // Carry contract-key migrations found while decoding; otherwise the
        // upgrade pointer is lost between the load and the synchronizer.
        let _incoming_migrations = other.migrated_boards.len();
        for entry in other.migrated_boards {
            if !self
                .migrated_boards
                .iter()
                .any(|(owner, key)| *owner == entry.0 && key.id() == entry.1.id())
            {
                self.migrated_boards.push(entry);
            }
        }
        // Own uploads follow the union rule too; keep the fresher copy when
        // both sides know the same blob.
        for entry in other.owned_images {
            match self
                .owned_images
                .iter_mut()
                .find(|existing| existing.image.instance == entry.image.instance)
            {
                Some(existing) => {
                    let was_published = existing.published || entry.published;
                    if entry.renewed_at > existing.renewed_at {
                        *existing = entry;
                    }
                    existing.published = was_published;
                }
                None => self.owned_images.push(entry),
            }
        }
        for (vk, mut board_data) in other.map {
            if self.removed.contains(&vk) {
                continue;
            }
            // Signing paths use owner_vk as the delegate board key. An entry whose
            // field disagrees with its map key signs with the wrong key, and the
            // contract rejects every update. Repair it when the stored state
            // confirms that the entry belongs to the map key.
            if board_data.owner_vk != vk {
                let state_owner = board_data
                    .board_state
                    .configuration
                    .configuration
                    .owner_member_id;
                if state_owner == MemberId::from(&vk) {
                    dioxus::logger::tracing::error!(
                        "Board entry {:?} carries a stale owner_vk; repairing it from the map key",
                        MemberId::from(&vk)
                    );
                    board_data.owner_vk = vk;
                } else {
                    dioxus::logger::tracing::error!(
                        "Board entry {:?} belongs to a different owner {:?}; updates would be signed with the wrong key",
                        MemberId::from(&vk),
                        MemberId::from(&board_data.owner_vk)
                    );
                }
            }

            // Capture the old contract key before regeneration
            let old_contract_key = board_data.contract_key;

            // Regenerate contract_key to ensure it matches the current bundled WASM
            // This handles the case where boards were stored with an older WASM version
            board_data.regenerate_contract_key();
            // Stored state carries category keys; open them on load so the UI can
            // show restricted categories without waiting for a network round trip.
            board_data.decrypt_board_secrets();
            board_data.decrypt_category_secrets();

            // If the contract key changed (WASM was updated), track for upgrade pointer
            if old_contract_key != board_data.contract_key
                && board_data.is_current_owner() {
                    self.migrated_boards.push((vk, old_contract_key));
                    dioxus::logger::tracing::info!(
                        "Rekey merge: board +1, {} total queued",
                        self.migrated_boards.len()
                    );
                }

            // If not already in the map, add the board
            if let std::collections::hash_map::Entry::Vacant(e) = self.map.entry(vk) {
                e.insert(board_data);
            } else {
                // If the board is already in the map, merge in the new data
                let self_board_data = self.map.get_mut(&vk).unwrap();
                let incoming_self_scrubbed = is_scrubbed_signing_key(&board_data.self_sk);
                let incoming_owner_scrubbed = board_data
                    .owner_sk
                    .as_ref()
                    .is_some_and(is_scrubbed_signing_key);

                let self_is_placeholder = self_board_data.is_placeholder_state();
                let incoming_is_placeholder = board_data.is_placeholder_state();

                if self_board_data.spectator && !board_data.spectator {
                    // Upgrading a read-only preview into a real joined board.
                    self_board_data.spectator = false;
                    if !incoming_self_scrubbed {
                        self_board_data.self_sk = board_data.self_sk.clone();
                        self_board_data.profile_id = board_data.profile_id.clone();
                        self_board_data.self_authorized_member =
                            board_data.self_authorized_member.clone();
                        self_board_data.self_member_info = board_data.self_member_info.clone();
                    }
                    if board_data.owner_profile_id.is_some() {
                        self_board_data.owner_profile_id = board_data.owner_profile_id.clone();
                    }
                    if !incoming_owner_scrubbed {
                        if let Some(ref incoming_owner_sk) = board_data.owner_sk {
                            self_board_data.owner_sk = Some(incoming_owner_sk.clone());
                        }
                    }
                    merge_local_board_fields(self_board_data, &board_data, true, !incoming_self_scrubbed);
                    if self_is_placeholder && !incoming_is_placeholder {
                        self_board_data.board_state = board_data.board_state;
                    } else if !self_is_placeholder && !incoming_is_placeholder {
                        let mut candidate = self_board_data.board_state.clone();
                        if let Err(e) = candidate.merge(
                            &self_board_data.board_state,
                            &ChatBoardParametersV1 { owner: vk },
                            &board_data.board_state,
                        ) {
                            dioxus::logger::tracing::warn!(
                                "Replacing spectator board state after merge error for {:?}: {e}",
                                MemberId::from(&vk)
                            );
                            self_board_data.board_state = board_data.board_state;
                        } else {
                            self_board_data.board_state = candidate;
                        }
                    }
                } else if !self_board_data.spectator && board_data.spectator {
                    // Never downgrade a joined board to spectator or overwrite its
                    // signing key with an ephemeral preview key.
                    if self_is_placeholder && !incoming_is_placeholder {
                        self_board_data.board_state = board_data.board_state;
                    } else if !self_is_placeholder && !incoming_is_placeholder {
                        let mut candidate = self_board_data.board_state.clone();
                        if candidate
                            .merge(
                                &self_board_data.board_state,
                                &ChatBoardParametersV1 { owner: vk },
                                &board_data.board_state,
                            )
                            .is_ok()
                        {
                            self_board_data.board_state = candidate;
                        }
                    }
                } else {
                    let switched_identity =
                        !incoming_self_scrubbed && self_board_data.self_sk != board_data.self_sk;
                    if switched_identity {
                        // The visible identity is a local choice and can be
                        // switched; keep the incoming profile and its membership
                        // data, and keep an owner key from either side.
                        self_board_data.self_sk = board_data.self_sk.clone();
                        self_board_data.profile_id = board_data.profile_id.clone();
                        if board_data.owner_profile_id.is_some() {
                            self_board_data.owner_profile_id =
                                board_data.owner_profile_id.clone();
                        }
                        self_board_data.self_authorized_member =
                            board_data.self_authorized_member.clone();
                        self_board_data.self_member_info = board_data.self_member_info.clone();
                    }
                    if !incoming_owner_scrubbed {
                        if let Some(ref incoming_owner_sk) = board_data.owner_sk {
                            self_board_data.owner_sk = Some(incoming_owner_sk.clone());
                        }
                    }
                    merge_local_board_fields(self_board_data, &board_data, false, switched_identity);
                    if self_is_placeholder && !incoming_is_placeholder {
                        self_board_data.board_state = board_data.board_state;
                    } else if !self_is_placeholder && !incoming_is_placeholder {
                        let mut candidate = self_board_data.board_state.clone();
                        candidate.merge(
                            &self_board_data.board_state,
                            &ChatBoardParametersV1 { owner: vk },
                            &board_data.board_state,
                        )?;
                        self_board_data.board_state = candidate;
                    }
                }
            }
        }
        Ok(())
    }

    /// Strip bulky, re-fetchable topic caches from already-synced boards before
    /// persisting `b"boards"` to the active delegate so the delegate secret
    /// stays small on hosted-mode nodes with per-user secret quotas.
    ///
    /// Unsynced boards (present in `unsynced_owners`) are left untouched so no
    /// local edits can be dropped before they reach the network.
    pub fn compact_for_delegate_storage(
        &mut self,
        unsynced_owners: &std::collections::HashSet<KeySetId>,
    ) {
        for (vk, board_data) in self.map.iter_mut() {
            if unsynced_owners.contains(vk) {
                continue;
            }
            board_data.board_state.topics = Default::default();
        }
    }

    /// Strip bulky re-fetchable network state from an older legacy delegate
    /// generation while preserving every unrecoverable secret, key, profile,
    /// configuration, ownership chain, encryption secret, and local preference.
    pub fn compact_for_legacy_archive(&mut self) {
        for board_data in self.map.values_mut() {
            let st = &mut board_data.board_state;
            st.topics = Default::default();
            st.bans = Default::default();
            st.ban_revocations = Default::default();
            st.warnings = Default::default();
            st.suspensions = Default::default();
            st.image_retirements = Default::default();
            st.mail_addresses = Default::default();
            st.topic_pages = Default::default();
            st.invites = Default::default();
            st.authority_root = Default::default();
            st.members = Default::default();
            st.member_info = Default::default();
        }
    }

    /// Returns true if `sk` holds the scrubbed storage sentinel `[0u8; 32]`.
    pub fn is_scrubbed_key(sk: &ForaSigningKey) -> bool {
        is_scrubbed_signing_key(sk)
    }

    /// Extract all non-sentinel `self_sk`, `owner_sk`, and `IdentityProfile`
    /// private signing keys into a `SigningKeyVault`.
    pub fn extract_key_vault(&self) -> SigningKeyVault {
        let mut vault = SigningKeyVault::default();
        for (owner_vk, board) in &self.map {
            let board_key = owner_vk.to_bytes();
            let self_bytes = board.self_sk.to_bytes();
            if self_bytes != SCRUBBED_KEY_SENTINEL {
                vault.board_self_keys.insert(board_key, self_bytes);
            }
            if let Some(ref owner_sk) = board.owner_sk {
                let owner_bytes = owner_sk.to_bytes();
                if owner_bytes != SCRUBBED_KEY_SENTINEL {
                    vault.board_owner_keys.insert(board_key, owner_bytes);
                }
            }
        }
        for profile in &self.profiles {
            let key_bytes = profile.signing_key.to_bytes();
            if key_bytes != SCRUBBED_KEY_SENTINEL {
                vault.profile_keys.insert(profile.id.clone(), key_bytes);
            }
        }
        vault
    }

    /// Replace all raw private signing keys in `self` with `SCRUBBED_KEY_SENTINEL`
    /// before encoding `boards_data` for delegate storage. `owner_sk: None` stays `None`.
    pub fn scrub_private_keys_for_storage(&mut self) {
        let sentinel = ForaSigningKey::from_bytes(&SCRUBBED_KEY_SENTINEL);
        for board in self.map.values_mut() {
            board.self_sk = sentinel.clone();
            if board.owner_sk.is_some() {
                board.owner_sk = Some(sentinel.clone());
            }
        }
        for profile in &mut self.profiles {
            profile.signing_key = sentinel.clone();
        }
    }

    /// Restore scrubbed private signing keys from `vault`. Returns the total
    /// number of keys hydrated across profiles and boards.
    pub fn hydrate_private_keys_from_vault(&mut self, vault: &SigningKeyVault) -> usize {
        let mut hydrated = 0usize;

        for profile in &mut self.profiles {
            if is_scrubbed_signing_key(&profile.signing_key) {
                if let Some(&key_bytes) = vault.profile_keys.get(&profile.id) {
                    if key_bytes != SCRUBBED_KEY_SENTINEL {
                        profile.signing_key = ForaSigningKey::from_bytes(&key_bytes);
                        hydrated += 1;
                    }
                }
            }
        }

        for (owner_vk, board) in &mut self.map {
            let board_key = owner_vk.to_bytes();

            if is_scrubbed_signing_key(&board.self_sk) {
                if let Some(&self_bytes) = vault.board_self_keys.get(&board_key) {
                    if self_bytes != SCRUBBED_KEY_SENTINEL {
                        board.self_sk = ForaSigningKey::from_bytes(&self_bytes);
                        hydrated += 1;
                    }
                } else if let Some(pid) = board.profile_id.as_deref() {
                    if let Some(&profile_bytes) = vault.profile_keys.get(pid) {
                        if profile_bytes != SCRUBBED_KEY_SENTINEL {
                            let root_sk = ForaSigningKey::from_bytes(&profile_bytes);
                            let chosen = if board.is_private() {
                                let derived_sk = IdentityProfile::new(String::new(), root_sk.clone())
                                    .derive_for_board(owner_vk);
                                let derived_id = derived_sk.member_id();
                                let matches_derived = board
                                    .self_authorized_member
                                    .as_ref()
                                    .is_some_and(|m| m.member.id() == derived_id)
                                    || board
                                        .self_member_info
                                        .as_ref()
                                        .is_some_and(|i| i.member_info.member_id == derived_id);
                                if matches_derived {
                                    derived_sk
                                } else {
                                    root_sk
                                }
                            } else {
                                root_sk
                            };
                            board.self_sk = chosen;
                            hydrated += 1;
                        }
                    }
                }
            }

            if board
                .owner_sk
                .as_ref()
                .is_some_and(is_scrubbed_signing_key)
            {
                let expected_current = board.current_owner_key();
                let matches_owner = |bytes: &[u8; 32]| -> Option<ForaSigningKey> {
                    if *bytes == SCRUBBED_KEY_SENTINEL {
                        return None;
                    }
                    let sk = ForaSigningKey::from_bytes(bytes);
                    let id = sk.key_set_id();
                    if id == *owner_vk || id == expected_current {
                        Some(sk)
                    } else {
                        None
                    }
                };
                let restored_owner_sk = vault
                    .board_owner_keys
                    .get(&board_key)
                    .and_then(|b| {
                        (*b != SCRUBBED_KEY_SENTINEL).then(|| ForaSigningKey::from_bytes(b))
                    })
                    .or_else(|| {
                        board
                            .owner_profile_id
                            .as_deref()
                            .and_then(|id| vault.profile_keys.get(id))
                            .and_then(matches_owner)
                    })
                    .or_else(|| {
                        board
                            .profile_id
                            .as_deref()
                            .and_then(|id| vault.profile_keys.get(id))
                            .and_then(matches_owner)
                    });
                if let Some(owner_sk) = restored_owner_sk {
                    board.owner_sk = Some(owner_sk);
                    hydrated += 1;
                }
            }
        }

        if hydrated > 0 {
            self.refresh_contract_keys();
        }
        hydrated
    }

    /// Returns true if any board (`self_sk` or `Some(owner_sk)`) or profile
    /// (`signing_key`) still holds `SCRUBBED_KEY_SENTINEL`.
    pub fn has_any_scrubbed_keys(&self) -> bool {
        self.map.values().any(|board| {
            is_scrubbed_signing_key(&board.self_sk)
                || board
                    .owner_sk
                    .as_ref()
                    .is_some_and(is_scrubbed_signing_key)
        }) || self
            .profiles
            .iter()
            .any(|profile| is_scrubbed_signing_key(&profile.signing_key))
    }

    /// Remove any boards or profiles whose signing keys still hold the scrubbed
    /// sentinel after vault hydration. Returns `(dropped_boards, dropped_profiles)`.
    pub fn strip_unhydrated_scrubbed_entries(&mut self) -> (usize, usize) {
        let boards_before = self.map.len();
        self.map.retain(|_, board| {
            !is_scrubbed_signing_key(&board.self_sk)
                && !board
                    .owner_sk
                    .as_ref()
                    .is_some_and(is_scrubbed_signing_key)
        });
        let dropped_boards = boards_before - self.map.len();

        let profiles_before = self.profiles.len();
        self.profiles
            .retain(|profile| !is_scrubbed_signing_key(&profile.signing_key));
        let dropped_profiles = profiles_before - self.profiles.len();
        if self
            .current_board_key
            .is_some_and(|key| !self.map.contains_key(&key))
        {
            self.current_board_key = None;
        }
        (dropped_boards, dropped_profiles)
    }

    pub fn cached_key_vault_loaded() -> bool {
        CACHED_KEY_VAULT
            .lock()
            .ok()
            .is_some_and(|guard| guard.is_some())
    }

    pub fn clear_cached_key_vault() {
        if let Ok(mut guard) = CACHED_KEY_VAULT.lock() {
            *guard = None;
        }
    }

    /// Record a vault payload fetched from the active delegate into the
    /// in-memory cache. Returns true if the payload decoded to a non-empty vault.
    pub fn merge_loaded_key_vault_bytes(bytes: Option<&[u8]>) -> bool {
        let decoded = bytes.and_then(SigningKeyVault::decode);
        let non_empty = decoded.as_ref().is_some_and(|v| !v.is_empty());
        if let Ok(mut guard) = CACHED_KEY_VAULT.lock() {
            match (guard.as_mut(), decoded) {
                (Some(existing), Some(mut incoming)) => {
                    // Delegate's latest copy takes precedence for shared keys,
                    // while retaining any keys only present in the local cache.
                    incoming.merge_from(existing);
                    *existing = incoming;
                }
                (None, Some(incoming)) => {
                    *guard = Some(incoming);
                }
                (None, None) => {
                    *guard = Some(SigningKeyVault::default());
                }
                (Some(_), None) => {}
            }
        }
        non_empty
    }

    /// Hydrate scrubbed keys in `self` from the in-memory cached `SigningKeyVault`.
    pub fn hydrate_from_cached_key_vault(&mut self) -> usize {
        let snapshot = CACHED_KEY_VAULT
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        match snapshot {
            Some(vault) => self.hydrate_private_keys_from_vault(&vault),
            None => 0,
        }
    }

    /// Build the encoded `SigningKeyVault` to store before saving `boards_data`.
    /// Live keys from `self` take precedence (so profile switches are persisted),
    /// while any keys present in the cached vault for other boards/profiles are
    /// merged additively so no key is ever dropped.
    pub fn prepare_key_vault_for_save(&self) -> Result<(Vec<u8>, SigningKeyVault), String> {
        let mut vault = self.extract_key_vault();
        if let Ok(guard) = CACHED_KEY_VAULT.lock() {
            if let Some(cached) = guard.as_ref() {
                vault.merge_from(cached);
            }
        }
        let encoded = vault.encode()?;
        Ok((encoded, vault))
    }

    /// Commit a successfully stored `SigningKeyVault` into the in-memory cache.
    pub fn commit_saved_key_vault(vault: SigningKeyVault) {
        if let Ok(mut guard) = CACHED_KEY_VAULT.lock() {
            *guard = Some(vault);
        }
    }

    /// True ONLY when the live delegate payload (`remote_bytes`) decodes to a
    /// `SigningKeyVault` that is byte-for-byte equal to `vault`. Unlike checking
    /// an in-memory RAM cache alone, this guarantees another tab (or a local
    /// reset) has not wiped or diverged the delegate's vault before
    /// `boards_data` is scrubbed.
    pub fn remote_key_vault_matches(
        remote_bytes: Option<&[u8]>,
        vault: &SigningKeyVault,
    ) -> bool {
        remote_bytes
            .and_then(SigningKeyVault::decode)
            .is_some_and(|remote| remote == *vault)
    }

    /// Merge a legacy delegate's `SigningKeyVault` bytes into the current
    /// delegate's bytes using strict never-clobber semantics. Also populates the
    /// in-memory cache so any scrubbed legacy `boards_data` can hydrate immediately.
    /// Returns `Ok(Some(merged_bytes))` if the current delegate should be updated,
    /// or `Ok(None)` if the legacy vault added nothing new.
    pub fn merge_legacy_key_vault_bytes(
        current_bytes: Option<&[u8]>,
        legacy_bytes: &[u8],
    ) -> Result<Option<Vec<u8>>, String> {
        let legacy_vault = SigningKeyVault::decode(legacy_bytes)
            .ok_or_else(|| "Failed to decode legacy signing_keys_vault_v1".to_string())?;
        if legacy_vault.is_empty() {
            return Ok(None);
        }
        let had_current = current_bytes.is_some();
        let mut current_vault = current_bytes
            .and_then(SigningKeyVault::decode)
            .unwrap_or_default();
        let before = current_vault.clone();
        current_vault.merge_from(&legacy_vault);

        if let Ok(mut guard) = CACHED_KEY_VAULT.lock() {
            match guard.as_mut() {
                Some(cached) => cached.merge_from(&current_vault),
                None => *guard = Some(current_vault.clone()),
            }
        }

        if !had_current || current_vault != before {
            Ok(Some(current_vault.encode()?))
        } else {
            Ok(None)
        }
    }
}

/// Merge per-board local fields from `incoming` into `target` without dropping
/// secrets, drafts, read cursors, subscriptions, or local preferences when
/// upgrading a spectator placeholder or merging stored board state.
fn merge_local_board_fields(
    target: &mut BoardData,
    incoming: &BoardData,
    upgrading_spectator: bool,
    switched_identity: bool,
) {
    if target.profile_id.is_none() && incoming.profile_id.is_some() {
        target.profile_id = incoming.profile_id.clone();
    }
    if target.owner_profile_id.is_none() && incoming.owner_profile_id.is_some() {
        target.owner_profile_id = incoming.owner_profile_id.clone();
    }
    let target_member_id = target.self_sk.member_id();
    if target.self_authorized_member.is_none() {
        if let Some(ref member) = incoming.self_authorized_member {
            if member.member.id() == target_member_id {
                target.self_authorized_member = Some(member.clone());
            }
        }
    }
    if target.self_member_info.is_none() {
        if let Some(ref info) = incoming.self_member_info {
            if info.member_info.member_id == target_member_id {
                target.self_member_info = Some(info.clone());
            }
        }
    }
    if let Some(ref inc_avatar) = incoming.self_avatar {
        if inc_avatar.record.member_id == target_member_id {
            let take = switched_identity
                || target.self_avatar.as_ref().is_none_or(|cur| {
                    cur.record.member_id != target_member_id
                        || inc_avatar.record.version > cur.record.version
                });
            if take {
                target.self_avatar = Some(inc_avatar.clone());
            }
        }
    }
    if let Some(ref inc_stats) = incoming.self_stats {
        if inc_stats.record.member_id == target_member_id {
            let take = switched_identity
                || target.self_stats.as_ref().is_none_or(|cur| {
                    cur.record.member_id != target_member_id
                        || inc_stats.record.version > cur.record.version
                });
            if take {
                target.self_stats = Some(inc_stats.clone());
            }
        }
    }

    for (&ver, &secret) in &incoming.secrets {
        target.secrets.entry(ver).or_insert(secret);
    }
    if let Some(inc_ver) = incoming.current_secret_version {
        if target
            .current_secret_version
            .is_none_or(|cur| inc_ver > cur)
        {
            target.current_secret_version = Some(inc_ver);
        }
    }
    if let Some(inc_rot) = incoming.last_secret_rotation {
        if target.last_secret_rotation.is_none_or(|cur| inc_rot > cur) {
            target.last_secret_rotation = Some(inc_rot);
        }
    }

    for (cat_id, &(inc_ver, inc_key)) in &incoming.category_secrets {
        match target.category_secrets.get(cat_id).copied() {
            None => {
                target
                    .category_secrets
                    .insert(*cat_id, (inc_ver, inc_key));
            }
            Some((cur_ver, cur_key)) if inc_ver > cur_ver => {
                target
                    .old_category_secrets
                    .entry(*cat_id)
                    .or_default()
                    .entry(cur_ver)
                    .or_insert(cur_key);
                target
                    .category_secrets
                    .insert(*cat_id, (inc_ver, inc_key));
            }
            Some((cur_ver, _)) if inc_ver < cur_ver => {
                target
                    .old_category_secrets
                    .entry(*cat_id)
                    .or_default()
                    .entry(inc_ver)
                    .or_insert(inc_key);
            }
            Some(_) => {}
        }
    }
    for (cat_id, versions) in &incoming.old_category_secrets {
        let entry = target
            .old_category_secrets
            .entry(*cat_id)
            .or_default();
        for (&ver, &key) in versions {
            entry.entry(ver).or_insert(key);
        }
    }

    if !incoming.invite_chain.is_empty()
        && (upgrading_spectator || switched_identity || target.invite_chain.is_empty())
    {
        target.invite_chain = incoming.invite_chain.clone();
    }
    if target.owner_hd_index.is_none() {
        target.owner_hd_index = incoming.owner_hd_index;
    }
    target.standalone |= incoming.standalone;

    for (topic_id, &ts) in &incoming.topic_read {
        let entry = target.topic_read.entry(*topic_id).or_insert(ts);
        if ts > *entry {
            *entry = ts;
        }
    }
    for (topic_id, &replies) in &incoming.topic_read_replies {
        let entry = target.topic_read_replies.entry(*topic_id).or_insert(replies);
        if replies > *entry {
            *entry = replies;
        }
    }
    target.read_all_before = target.read_all_before.max(incoming.read_all_before);
    target
        .participated_topics
        .extend(incoming.participated_topics.iter().copied());
    for (topic_id, draft) in &incoming.topic_drafts {
        if !draft.trim().is_empty() {
            target
                .topic_drafts
                .entry(*topic_id)
                .or_insert_with(|| draft.clone());
        }
    }
    target.last_visit = target.last_visit.max(incoming.last_visit);

    for cat_id in &incoming.subscribed_categories {
        if !target.subscribed_categories.contains(cat_id) {
            target.subscribed_categories.push(*cat_id);
        }
    }
    for group_id in &incoming.collapsed_groups {
        if !target.collapsed_groups.contains(group_id) {
            target.collapsed_groups.push(*group_id);
        }
    }

    if incoming.notification_mode_updated_at > target.notification_mode_updated_at {
        target.notification_mode = incoming.notification_mode;
        target.notification_mode_updated_at = incoming.notification_mode_updated_at;
    } else if target.notification_mode_updated_at == 0
        && incoming.notification_mode_updated_at == 0
        && (upgrading_spectator
            || (target.notification_mode == NotificationMode::MentionsAndReplies
                && incoming.notification_mode != NotificationMode::MentionsAndReplies))
    {
        target.notification_mode = incoming.notification_mode;
    }
    if upgrading_spectator
        || (target.mail_visibility == MailVisibility::Hidden
            && incoming.mail_visibility != MailVisibility::Hidden)
    {
        target.mail_visibility = incoming.mail_visibility;
    }

    for upload in &incoming.pending_uploads {
        match target
            .pending_uploads
            .iter_mut()
            .find(|existing| existing.id == upload.id)
        {
            Some(existing) => {
                if existing.image.is_none() && upload.image.is_some() {
                    *existing = upload.clone();
                }
            }
            None => target.pending_uploads.push(upload.clone()),
        }
    }

    for req in &incoming.nickname_requests {
        match target
            .nickname_requests
            .iter_mut()
            .find(|existing| existing.id == req.id)
        {
            Some(existing) => {
                if existing.status == NicknameRequestStatus::Pending
                    && req.status != NicknameRequestStatus::Pending
                {
                    existing.status = req.status;
                }
            }
            None => target.nickname_requests.push(req.clone()),
        }
    }
}

#[cfg(test)]
mod compaction_tests {
    use super::*;
    use fora_core::board_state::message::MessageId;
    use fora_core::board_state::privacy::SealedBytes;
    use fora_core::board_state::topics::{
        AuthorizedTopicEntryV1, TopicEntryV1, TOPIC_PROTOCOL_VERSION,
    };
    use std::collections::HashSet;

    fn make_signing_key(seed: u8) -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[seed; 32])
    }

    fn empty_boards() -> Boards {
        Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: BTreeMap::new(),
            forgotten_hd_profiles: BTreeMap::new(),
            archived_hd_profile_names: BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        }
    }

    fn make_sample_topic(sk: &ForaSigningKey, seed: u8, title: &str) -> AuthorizedTopicEntryV1 {
        let entry = TopicEntryV1 {
            topic_id: MessageId::from_bytes([seed; 32]),
            part: 0,
            protocol_version: TOPIC_PROTOCOL_VERSION,
            author: sk.member_id(),
            section: None,
            section_chain: Vec::new(),
            title: SealedBytes::public(title.as_bytes().to_vec()),
            preview: SealedBytes::public(b"Sample preview".to_vec()),
            header_hash: [seed; 32],
            created_at: 1_700_000_000_000,
            generation: 1,
        };
        AuthorizedTopicEntryV1::new(entry, sk)
    }

    #[test]
    fn compact_for_delegate_storage_strips_synced_topics_and_keeps_unsynced_and_keys() {
        let mut boards = empty_boards();
        let synced_sk = make_signing_key(1);
        let unsynced_sk = make_signing_key(2);

        let synced_vk = boards.create_new_board_with_name(
            synced_sk.clone(),
            "Synced Board".to_string(),
            "Alice".to_string(),
            false,
        );
        let unsynced_vk = boards.create_new_board_with_name(
            unsynced_sk.clone(),
            "Unsynced Board".to_string(),
            "Bob".to_string(),
            true,
        );

        boards
            .map
            .get_mut(&synced_vk)
            .unwrap()
            .board_state
            .topics
            .entries
            .push(make_sample_topic(&synced_sk, 11, "Synced topic"));
        boards
            .map
            .get_mut(&unsynced_vk)
            .unwrap()
            .board_state
            .topics
            .entries
            .push(make_sample_topic(&unsynced_sk, 22, "Unsynced topic"));

        let mut unsynced = HashSet::new();
        unsynced.insert(unsynced_vk);
        boards.compact_for_delegate_storage(&unsynced);

        let synced_board = boards.map.get(&synced_vk).unwrap();
        assert!(
            synced_board.board_state.topics.entries.is_empty(),
            "synced board topic cache should be stripped"
        );
        assert_eq!(synced_board.self_sk.to_bytes(), synced_sk.to_bytes());
        assert_eq!(
            synced_board
                .board_state
                .configuration
                .configuration
                .display
                .name
                .as_public_bytes(),
            Some(b"Synced Board".as_slice())
        );

        let unsynced_board = boards.map.get(&unsynced_vk).unwrap();
        assert_eq!(
            unsynced_board.board_state.topics.entries.len(),
            1,
            "unsynced board topics must be preserved until synced"
        );
        assert_eq!(unsynced_board.self_sk.to_bytes(), unsynced_sk.to_bytes());
        assert!(unsynced_board.is_private());
    }

    #[test]
    fn compact_for_legacy_archive_preserves_keys_profiles_and_config() {
        let mut boards = empty_boards();
        let sk = make_signing_key(7);
        let vk = boards.create_new_board_with_name(
            sk.clone(),
            "Legacy Board".to_string(),
            "Carol".to_string(),
            false,
        );
        boards
            .map
            .get_mut(&vk)
            .unwrap()
            .board_state
            .topics
            .entries
            .push(make_sample_topic(&sk, 33, "Old topic"));

        let profile_count_before = boards.profiles.len();
        boards.compact_for_legacy_archive();

        assert_eq!(boards.profiles.len(), profile_count_before);
        let board = boards.map.get(&vk).unwrap();
        assert!(board.board_state.topics.entries.is_empty());
        assert!(board.board_state.members.members.is_empty());
        assert_eq!(board.self_sk.to_bytes(), sk.to_bytes());
        assert_eq!(
            board
                .board_state
                .configuration
                .configuration
                .display
                .name
                .as_public_bytes(),
            Some(b"Legacy Board".as_slice())
        );
    }
}

#[cfg(test)]
mod key_vault_tests {
    use super::*;

    fn make_signing_key(seed: u8) -> ForaSigningKey {
        let mut bytes = [0u8; 32];
        for (i, slot) in bytes.iter_mut().enumerate() {
            *slot = seed.wrapping_mul(31).wrapping_add(i as u8 + 1);
        }
        ForaSigningKey::from_bytes(&bytes)
    }

    fn empty_boards() -> Boards {
        Boards {
            map: HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: BTreeMap::new(),
            forgotten_hd_profiles: BTreeMap::new(),
            archived_hd_profile_names: BTreeMap::new(),
            removed: Vec::new(),
            removed_at: HashMap::new(),
            joined_at: HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        }
    }

    fn contains_slice(haystack: &[u8], needle: &[u8; 32]) -> bool {
        haystack.windows(32).any(|window| window == needle.as_slice())
    }

    #[test]
    fn scrubbed_cbor_excludes_raw_private_keys_and_hydrates_identically() {
        let mut boards = empty_boards();

        // Board 1: public board with separate owner_sk and reusable root profile.
        let owner1_sk = make_signing_key(10);
        let profile1_sk = make_signing_key(11);
        let profile1 = IdentityProfile::new("Alice".to_string(), profile1_sk.clone());
        let board1_vk = boards.create_new_board_with_identity(
            owner1_sk.clone(),
            profile1.clone(),
            BoardIdentityMode::Same,
            "Public Board".to_string(),
            "Alice".to_string(),
            false,
        );

        // Board 2: private board with derived self_sk + separate owner_sk.
        let owner2_sk = make_signing_key(20);
        let profile2_sk = make_signing_key(21);
        let profile2 = IdentityProfile::new("Bob".to_string(), profile2_sk.clone());
        let board2_vk = boards.create_new_board_with_identity(
            owner2_sk.clone(),
            profile2.clone(),
            BoardIdentityMode::Derived,
            "Private Board".to_string(),
            "Bob".to_string(),
            true,
        );
        let board2_derived_sk = boards.map.get(&board2_vk).unwrap().self_sk.clone();
        assert_ne!(board2_derived_sk.to_bytes(), profile2_sk.to_bytes());

        // Board 3: joined member board where `owner_sk` is None.
        let member_board_owner_sk = make_signing_key(30);
        let board3_vk = boards.create_new_board_with_name(
            member_board_owner_sk.clone(),
            "Member Board".to_string(),
            "Carol".to_string(),
            false,
        );
        boards.map.get_mut(&board3_vk).unwrap().owner_sk = None;
        let board3_self_sk = boards.map.get(&board3_vk).unwrap().self_sk.clone();

        // Extract vault & verify CBOR round-trip.
        let vault = boards.extract_key_vault();
        assert_eq!(vault.version, SIGNING_KEY_VAULT_VERSION);
        assert_eq!(vault.board_self_keys.len(), 3);
        assert_eq!(vault.board_owner_keys.len(), 2);
        assert!(vault.board_self_keys.contains_key(&board1_vk.to_bytes()));
        assert!(vault.board_owner_keys.contains_key(&board1_vk.to_bytes()));
        assert_eq!(vault.profile_keys.len(), boards.profiles.len());
        let vault_bytes = vault.encode().expect("vault encodes to CBOR");
        let decoded_vault = SigningKeyVault::decode(&vault_bytes).expect("vault decodes");
        assert_eq!(decoded_vault, vault);
        assert!(
            Boards::remote_key_vault_matches(Some(&vault_bytes), &vault),
            "live delegate vault bytes matching target should skip redundant write"
        );
        assert!(
            !Boards::remote_key_vault_matches(None, &vault),
            "missing delegate vault (e.g. wiped by another tab) must force rewrite"
        );
        let empty_bytes = SigningKeyVault::default().encode().expect("empty vault encodes");
        assert!(
            !Boards::remote_key_vault_matches(Some(&empty_bytes), &vault),
            "stale/empty delegate vault must force rewrite before scrubbing"
        );

        // Scrub a clone for storage and serialize to CBOR.
        let mut scrubbed = boards.clone();
        scrubbed.scrub_private_keys_for_storage();
        assert!(scrubbed.has_any_scrubbed_keys());
        assert!(
            scrubbed.map.get(&board3_vk).unwrap().owner_sk.is_none(),
            "owner_sk: None must remain None when scrubbed"
        );

        let mut cbor_bytes = Vec::new();
        ciborium::ser::into_writer(&scrubbed, &mut cbor_bytes).expect("scrubbed boards serialize");

        // Verify NO 32-byte private key appears anywhere in serialized CBOR bytes.
        let all_private_keys: Vec<[u8; 32]> = vec![
            owner1_sk.to_bytes(),
            profile1_sk.to_bytes(),
            owner2_sk.to_bytes(),
            profile2_sk.to_bytes(),
            board2_derived_sk.to_bytes(),
            board3_self_sk.to_bytes(),
        ];
        for key_bytes in &all_private_keys {
            assert!(
                !contains_slice(&cbor_bytes, key_bytes),
                "scrubbed boards CBOR must not contain raw private key bytes"
            );
        }
        for profile in &boards.profiles {
            assert!(
                !contains_slice(&cbor_bytes, &profile.signing_key.to_bytes()),
                "scrubbed boards CBOR must not contain profile signing_key bytes"
            );
        }

        // Decode and hydrate from vault; verify 100% identical key restoration.
        let mut restored = Boards::decode(&cbor_bytes).expect("scrubbed boards decode");
        assert!(restored.has_any_scrubbed_keys());
        let hydrated = restored.hydrate_private_keys_from_vault(&decoded_vault);
        assert_eq!(
            hydrated,
            3 + 2 + boards.profiles.len(),
            "expected every self_sk, Some(owner_sk), and profile signing_key to hydrate"
        );
        assert!(!restored.has_any_scrubbed_keys());

        for (vk, orig_board) in &boards.map {
            let restored_board = restored.map.get(vk).expect("board present after decode");
            assert_eq!(
                restored_board.self_sk.to_bytes(),
                orig_board.self_sk.to_bytes(),
                "self_sk mismatch"
            );
            assert_eq!(
                restored_board.owner_sk.as_ref().map(|k| k.to_bytes()),
                orig_board.owner_sk.as_ref().map(|k| k.to_bytes()),
                "owner_sk mismatch"
            );
        }
        assert_eq!(restored.profiles.len(), boards.profiles.len());
        for orig_profile in &boards.profiles {
            let restored_profile = restored
                .profiles
                .iter()
                .find(|p| p.id == orig_profile.id)
                .expect("profile present after decode");
            assert_eq!(
                restored_profile.signing_key.to_bytes(),
                orig_profile.signing_key.to_bytes()
            );
        }
    }

    #[test]
    fn legacy_unscrubbed_boards_decode_cleanly_without_vault() {
        let mut boards = empty_boards();
        let sk = make_signing_key(42);
        let vk = boards.create_new_board_with_name(
            sk.clone(),
            "Old Format Board".to_string(),
            "Dana".to_string(),
            true,
        );

        let mut cbor_bytes = Vec::new();
        ciborium::ser::into_writer(&boards, &mut cbor_bytes).expect("unscrubbed boards serialize");

        let decoded = Boards::decode(&cbor_bytes).expect("unscrubbed blob decodes");
        assert!(!decoded.has_any_scrubbed_keys());
        let board = decoded.map.get(&vk).unwrap();
        assert_eq!(board.self_sk.to_bytes(), sk.to_bytes());
        assert_eq!(
            board.owner_sk.as_ref().map(|k| k.to_bytes()),
            Some(sk.to_bytes())
        );
        assert_eq!(decoded.profiles.len(), 1);
        assert_eq!(decoded.profiles[0].signing_key.to_bytes(), sk.to_bytes());
    }

    #[test]
    fn hydrate_owner_sk_falls_back_to_profile_keys() {
        let mut boards = empty_boards();
        let sk = make_signing_key(55);
        let vk = boards.create_new_board_with_name(
            sk.clone(),
            "Fallback Board".to_string(),
            "Eve".to_string(),
            false,
        );

        let mut vault = boards.extract_key_vault();
        // Remove board_owner_keys entry to exercise profile_keys fallback.
        vault.board_owner_keys.remove(&vk.to_bytes());

        boards.scrub_private_keys_for_storage();
        assert!(boards.has_any_scrubbed_keys());

        let hydrated = boards.hydrate_private_keys_from_vault(&vault);
        assert_eq!(hydrated, 3);
        assert!(!boards.has_any_scrubbed_keys());
        let board = boards.map.get(&vk).unwrap();
        assert_eq!(
            board.owner_sk.as_ref().map(|k| k.to_bytes()),
            Some(sk.to_bytes())
        );
    }

    #[test]
    fn vault_merge_from_never_clobbers_or_writes_sentinels() {
        let mut target = SigningKeyVault::default();
        let board_a = [1u8; 32];
        let board_b = [2u8; 32];
        let board_c = [3u8; 32];
        let key_a_existing = [0xAA; 32];
        let key_a_incoming = [0xBB; 32];
        let key_b_incoming = [0xCC; 32];
        let key_c_incoming = [0xDD; 32];

        target.board_self_keys.insert(board_a, key_a_existing);
        target
            .board_owner_keys
            .insert(board_c, SCRUBBED_KEY_SENTINEL);
        target
            .profile_keys
            .insert("p1".to_string(), key_a_existing);

        let mut other = SigningKeyVault::default();
        other.board_self_keys.insert(board_a, key_a_incoming);
        other.board_self_keys.insert(board_b, key_b_incoming);
        other.board_self_keys.insert(board_c, SCRUBBED_KEY_SENTINEL);
        other.board_owner_keys.insert(board_c, key_c_incoming);
        other
            .profile_keys
            .insert("p1".to_string(), key_a_incoming);
        other
            .profile_keys
            .insert("p2".to_string(), key_b_incoming);
        other
            .profile_keys
            .insert("p3".to_string(), SCRUBBED_KEY_SENTINEL);

        target.merge_from(&other);

        // Existing non-zero keys must NEVER be overwritten.
        assert_eq!(target.board_self_keys.get(&board_a), Some(&key_a_existing));
        assert_eq!(target.profile_keys.get("p1"), Some(&key_a_existing));
        // Missing non-zero keys ARE added.
        assert_eq!(target.board_self_keys.get(&board_b), Some(&key_b_incoming));
        assert_eq!(target.profile_keys.get("p2"), Some(&key_b_incoming));
        // Sentinel entries in `other` are ignored.
        assert!(!target.board_self_keys.contains_key(&board_c));
        assert!(!target.profile_keys.contains_key("p3"));
        // Existing sentinel entry in `target` IS repaired by a real key.
        assert_eq!(target.board_owner_keys.get(&board_c), Some(&key_c_incoming));
    }

    #[test]
    fn boards_merge_never_overwrites_real_keys_with_scrubbed_sentinels() {
        let mut live = empty_boards();
        let owner_sk = make_signing_key(71);
        let profile_sk = make_signing_key(72);
        let profile = IdentityProfile::new("Frank".to_string(), profile_sk.clone());
        let vk = live.create_new_board_with_identity(
            owner_sk.clone(),
            profile,
            BoardIdentityMode::Same,
            "Protected Board".to_string(),
            "Frank".to_string(),
            false,
        );

        let mut scrubbed = live.clone();
        scrubbed.scrub_private_keys_for_storage();
        assert!(scrubbed.has_any_scrubbed_keys());

        live.merge(scrubbed).expect("merge succeeds");
        assert!(!live.has_any_scrubbed_keys());

        let board = live.map.get(&vk).unwrap();
        assert_eq!(board.self_sk.to_bytes(), profile_sk.to_bytes());
        assert_eq!(
            board.owner_sk.as_ref().map(|k| k.to_bytes()),
            Some(owner_sk.to_bytes())
        );
        assert_eq!(live.profiles.len(), 1);
        assert_eq!(live.profiles[0].signing_key.to_bytes(), profile_sk.to_bytes());
    }

    #[test]
    fn fresh_vault_merge_preserves_profile_switch_and_other_boards() {
        let mut boards = empty_boards();
        let owner_a = make_signing_key(80);
        let profile_1 = IdentityProfile::new("One".to_string(), make_signing_key(81));
        let profile_2_sk = make_signing_key(82);
        let vk_a = boards.create_new_board_with_identity(
            owner_a,
            profile_1,
            BoardIdentityMode::Same,
            "Board A".to_string(),
            "One".to_string(),
            false,
        );

        // Simulate older cached vault containing Board A (old self_sk) + Board B.
        let mut cached = boards.extract_key_vault();
        let board_b_vk = [0x99; 32];
        let board_b_sk = [0x88; 32];
        cached.board_self_keys.insert(board_b_vk, board_b_sk);

        // User switches Board A to profile_2_sk.
        boards.map.get_mut(&vk_a).unwrap().self_sk = profile_2_sk.clone();

        // Save extracts fresh keys first, then merges older cached keys additively.
        let mut merged = boards.extract_key_vault();
        merged.merge_from(&cached);

        assert_eq!(
            merged.board_self_keys.get(&vk_a.to_bytes()),
            Some(&profile_2_sk.to_bytes()),
            "newly switched self_sk must win over stale cached entry"
        );
        assert_eq!(
            merged.board_self_keys.get(&board_b_vk),
            Some(&board_b_sk),
            "other boards' cached keys must not be dropped"
        );
    }

    #[test]
    fn merge_spectator_upgrade_and_normal_merge_preserve_local_fields() {
        let mut joined = empty_boards();
        let owner_sk = make_signing_key(90);
        let profile_sk = make_signing_key(91);
        let profile = IdentityProfile::new("Grace".to_string(), profile_sk.clone());
        let vk = joined.create_new_board_with_identity(
            owner_sk.clone(),
            profile,
            BoardIdentityMode::Same,
            "Rich Board".to_string(),
            "Grace".to_string(),
            true,
        );

        let cat_id = MessageId::from_bytes([11u8; 32]);
        let group_id = MessageId::from_bytes([12u8; 32]);
        let topic_id = MessageId::from_bytes([13u8; 32]);
        let topic_id_2 = MessageId::from_bytes([14u8; 32]);
        let invite_member = AuthorizedMember::new(
            Member {
                owner_member_id: MemberId::from(&vk),
                invited_by: MemberId::from(&vk),
                member_vk: profile_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );

        {
            let b = joined.map.get_mut(&vk).unwrap();
            b.secrets.insert(1, [0x11; 32]);
            b.current_secret_version = Some(1);
            b.category_secrets.insert(cat_id, (2, [0x22; 32]));
            b.old_category_secrets
                .entry(cat_id)
                .or_default()
                .insert(1, [0x21; 32]);
            b.invite_chain = vec![invite_member.clone()];
            b.owner_hd_index = Some(3);
            b.standalone = true;
            b.topic_read.insert(topic_id, 500);
            b.topic_drafts
                .insert(topic_id, "saved draft".to_string());
            b.last_visit = 1234;
            b.subscribed_categories.push(cat_id);
            b.collapsed_groups.push(group_id);
            b.notification_mode = NotificationMode::Muted;
            b.mail_visibility = MailVisibility::Board;
            b.pending_uploads.push(PendingUpload {
                id: "up-1".to_string(),
                name: "pic.png".to_string(),
                alt: String::new(),
                nsfw: false,
                mime: "image/png".to_string(),
                width: 10,
                height: 10,
                animated: false,
                bytes: vec![1, 2, 3],
                secret: None,
                image: None,
            });
            b.nickname_requests.push(NicknameRequest {
                id: "nr-1".to_string(),
                member_id: profile_sk.member_id(),
                current_name: "Grace".to_string(),
                requested_name: "Grace2".to_string(),
                created_at: 100,
                status: NicknameRequestStatus::Approved,
            });
        }

        // Case 1: Spectator placeholder upgraded by stored joined board.
        let mut live = empty_boards();
        let mut spectator = joined.map.get(&vk).unwrap().clone();
        spectator.spectator = true;
        spectator.board_state = ChatBoardStateV1::default();
        spectator.self_sk = make_signing_key(99);
        spectator.owner_sk = None;
        spectator.secrets.clear();
        spectator.current_secret_version = None;
        spectator.category_secrets.clear();
        spectator.old_category_secrets.clear();
        spectator.invite_chain.clear();
        spectator.owner_hd_index = None;
        spectator.standalone = false;
        spectator.topic_read.clear();
        spectator.topic_drafts.clear();
        spectator.last_visit = 0;
        spectator.subscribed_categories.clear();
        spectator.collapsed_groups.clear();
        spectator.notification_mode = NotificationMode::MentionsAndReplies;
        spectator.mail_visibility = MailVisibility::Hidden;
        spectator.pending_uploads.clear();
        spectator.nickname_requests.clear();
        live.map.insert(vk, spectator);

        live.merge(joined.clone()).expect("spectator upgrade merge");
        let upgraded = live.map.get(&vk).unwrap();
        assert!(!upgraded.spectator);
        assert_eq!(upgraded.secrets.get(&1), Some(&[0x11; 32]));
        assert_eq!(upgraded.current_secret_version, Some(1));
        assert_eq!(upgraded.category_secrets.get(&cat_id), Some(&(2, [0x22; 32])));
        assert_eq!(
            upgraded
                .old_category_secrets
                .get(&cat_id)
                .and_then(|m| m.get(&1)),
            Some(&[0x21; 32])
        );
        assert_eq!(upgraded.invite_chain.len(), 1);
        assert_eq!(upgraded.owner_hd_index, Some(3));
        assert!(upgraded.standalone);
        assert_eq!(upgraded.topic_read.get(&topic_id), Some(&500));
        assert_eq!(
            upgraded.topic_drafts.get(&topic_id).map(String::as_str),
            Some("saved draft")
        );
        assert_eq!(upgraded.last_visit, 1234);
        assert!(upgraded.subscribed_categories.contains(&cat_id));
        assert!(upgraded.collapsed_groups.contains(&group_id));
        assert_eq!(upgraded.notification_mode, NotificationMode::Muted);
        assert_eq!(upgraded.mail_visibility, MailVisibility::Board);
        assert_eq!(upgraded.pending_uploads.len(), 1);
        assert_eq!(upgraded.nickname_requests.len(), 1);

        // Case 2: Normal merge combines newer read timestamps, drafts, secrets, and category keys.
        let mut incoming = joined.clone();
        {
            let b = incoming.map.get_mut(&vk).unwrap();
            b.secrets.insert(2, [0x12; 32]);
            b.current_secret_version = Some(2);
            b.category_secrets.insert(cat_id, (3, [0x23; 32]));
            b.topic_read.insert(topic_id, 900);
            b.topic_read.insert(topic_id_2, 400);
            b.topic_drafts
                .insert(topic_id_2, "second draft".to_string());
            b.last_visit = 2000;
        }
        live.merge(incoming).expect("normal merge");
        let merged = live.map.get(&vk).unwrap();
        assert_eq!(merged.secrets.get(&1), Some(&[0x11; 32]));
        assert_eq!(merged.secrets.get(&2), Some(&[0x12; 32]));
        assert_eq!(merged.current_secret_version, Some(2));
        assert_eq!(merged.category_secrets.get(&cat_id), Some(&(3, [0x23; 32])));
        assert_eq!(
            merged
                .old_category_secrets
                .get(&cat_id)
                .and_then(|m| m.get(&2)),
            Some(&[0x22; 32]),
            "superseded category key must be archived into old_category_secrets"
        );
        assert_eq!(merged.topic_read.get(&topic_id), Some(&900));
        assert_eq!(merged.topic_read.get(&topic_id_2), Some(&400));
        assert_eq!(
            merged.topic_drafts.get(&topic_id).map(String::as_str),
            Some("saved draft")
        );
        assert_eq!(
            merged.topic_drafts.get(&topic_id_2).map(String::as_str),
            Some("second draft")
        );
        assert_eq!(merged.last_visit, 2000);
    }

    #[test]
    fn merge_does_not_keep_stale_removed_tombstone_for_rejoined_board() {
        let mut live = empty_boards();
        let owner_sk = make_signing_key(95);
        let vk = live.create_new_board_with_name(
            owner_sk,
            "Rejoined".to_string(),
            "Heidi".to_string(),
            false,
        );
        live.mark_board_joined(vk, 200);

        let mut older_removed = empty_boards();
        older_removed.mark_board_removed(vk, 100);

        live.merge(older_removed).expect("merge succeeds");
        assert!(live.map.contains_key(&vk));
        assert!(
            !live.removed.contains(&vk),
            "stale removed tombstone must not linger for a board present with newer joined_at"
        );
        assert!(!live.removed_at.contains_key(&vk));
    }

    #[test]
    fn hydrate_private_keys_rejects_mismatched_profile_fallback_for_owner_sk() {
        let mut boards = empty_boards();
        let owner_sk = make_signing_key(101);
        let profile_sk = make_signing_key(102);
        let profile = IdentityProfile::new("Ivan".to_string(), profile_sk.clone());
        let vk = boards.create_new_board_with_identity(
            owner_sk.clone(),
            profile.clone(),
            BoardIdentityMode::Same,
            "Separate Owner".to_string(),
            "Ivan".to_string(),
            false,
        );
        let mut vault = boards.extract_key_vault();
        // Remove the explicit board_owner_keys entry so hydration falls back to profile_keys.
        vault.board_owner_keys.remove(&vk.to_bytes());
        boards.scrub_private_keys_for_storage();

        boards.hydrate_private_keys_from_vault(&vault);
        let board = boards.map.get(&vk).unwrap();
        assert!(
            is_scrubbed_signing_key(board.owner_sk.as_ref().unwrap()),
            "mismatched profile key must NOT be installed as board.owner_sk"
        );

        // When profile_keys actually matches the board owner, fallback succeeds.
        let mut self_owned = empty_boards();
        let same_owner_vk = self_owned.create_new_board_with_name(
            owner_sk.clone(),
            "Self Owned".to_string(),
            "Owner".to_string(),
            false,
        );
        let mut self_vault = self_owned.extract_key_vault();
        self_vault.board_owner_keys.remove(&same_owner_vk.to_bytes());
        self_owned.scrub_private_keys_for_storage();
        self_owned.hydrate_private_keys_from_vault(&self_vault);
        let restored = self_owned.map.get(&same_owner_vk).unwrap();
        assert_eq!(
            restored.owner_sk.as_ref().unwrap().key_set_id(),
            same_owner_vk
        );
    }

    #[test]
    fn boards_partial_eq_detects_persisted_field_changes() {
        let base = empty_boards();
        let mut changed = base.clone();
        changed.auto_renew_images = true;
        assert!(base != changed);

        let mut changed_ts = base.clone();
        changed_ts.last_auto_renew_at = 42;
        assert!(base != changed_ts);

        let mut changed_profiles = base.clone();
        changed_profiles.remember_profile(IdentityProfile::new(
            "Judy".to_string(),
            make_signing_key(105),
        ));
        assert!(base != changed_profiles);

        let mut changed_forgotten = base.clone();
        changed_forgotten
            .forgotten_profiles
            .insert("p1".to_string(), 10);
        assert!(base != changed_forgotten);
    }

    #[test]
    fn merge_replaces_non_spectator_vault_placeholder_and_preserves_real_state() {
        let owner_sk = make_signing_key(111);

        let mut real_boards = empty_boards();
        let vk = real_boards.create_new_board_with_name(
            owner_sk,
            "Real Forum".to_string(),
            "Alice".to_string(),
            false,
        );
        let real_board = real_boards.map.get(&vk).unwrap().clone();
        assert!(!real_board.is_placeholder_state());

        // Construct an HD-vault placeholder (spectator = false, default unsigned
        // configuration with owner_member_id = [0; 32], plus cached_name and
        // even partially populated owner_keys as observed after a failed merge).
        let mut placeholder_board = real_board.clone();
        let mut placeholder_state = ChatBoardStateV1 {
            owner_keys: real_board.board_state.owner_keys.clone(),
            ..Default::default()
        };
        placeholder_state.configuration.configuration.display.name =
            fora_core::board_state::privacy::SealedBytes::public(b"Real Forum".to_vec());
        placeholder_board.board_state = placeholder_state;
        assert!(placeholder_board.is_placeholder_state());

        // Merging a real board into a non-spectator placeholder replaces the state cleanly.
        let mut target_placeholder = empty_boards();
        target_placeholder.map.insert(vk, placeholder_board.clone());
        target_placeholder
            .merge(real_boards.clone())
            .expect("real board must replace non-spectator placeholder cleanly");
        let healed = target_placeholder.map.get(&vk).unwrap();
        assert!(!healed.is_placeholder_state());
        assert_eq!(
            healed.board_state.configuration.configuration.owner_member_id,
            MemberId::from(&vk)
        );

        // Merging a placeholder into a real board must never overwrite the real state.
        let mut incoming_placeholder = empty_boards();
        incoming_placeholder.map.insert(vk, placeholder_board);
        let mut target_real = real_boards.clone();
        target_real
            .merge(incoming_placeholder)
            .expect("placeholder must not break or overwrite real board");
        let preserved = target_real.map.get(&vk).unwrap();
        assert!(!preserved.is_placeholder_state());
        assert_eq!(
            preserved.board_state.configuration,
            real_board.board_state.configuration
        );
    }
}
