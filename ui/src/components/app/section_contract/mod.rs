//! Unified compact section topic pages (`page == 0` and `page > 0`).
//!
//! A sectioned parent board keeps only the section list and global authority.
//! Every page of a section uses [`SectionPageStateV1`]:
//! - Page 0 (the section manifest page): holds the signed page header, page 0's
//!   topic entries, the owner/admin-signed extra page list (`topic_pages`), and
//!   all section-wide topic flags (`flags`).
//! - Pages `page > 0`: hold only their signed header, topic entries, optional
//!   seal, and (while unsealed) deduplicated author certificates.
//! - There is no board-to-section authority fan-out. Once full, any page
//!   (`page >= 0`) can be sealed by the owner or an active admin, dropping all
//!   duplicated author/invite/role records.

use fora_core::sort::CompactSort;
mod authority;
mod pages;

use authority::{build_compact_page_delta, build_initial_section_page};
#[cfg(any(debug_assertions, feature = "example-data"))]
pub use pages::clear_extra_pages;
pub use pages::{
    active_page, ensure_section_loaded, ensure_section_page_loaded, has_more_pages,
    load_all_section_pages, load_all_section_pages_for_board, load_next_pages, load_section_board,
    load_section_pages,
};
use dioxus::prelude::*;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract, WrappedState,
};
use fora_core::board_state::admin::AdminsV1;
use fora_core::board_state::invites::AuthorizedInviteToken;
use fora_core::board_state::member::{AuthorizedMember, MemberId};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::pages::{
    AuthorizedTopicPageListV1, DEFAULT_TOPIC_PAGE_SIZE, MAX_TOPIC_PAGE_SIZE,
};
use fora_core::board_state::roles::{
    AuthorityProof, AuthorizedRole, AuthorizedRoleAssignment, RolesDelta,
};
use fora_core::board_state::section_pages::{
    ownership_referenced_members, AuthorizedSectionPageHeaderV1, AuthorizedSectionPageSealV1,
    SectionPageDeltaV1, SectionPageHeaderV1, SectionPageStateV1,
};
use fora_core::board_state::sections::{AuthorizedSectionV1, SectionId, SectionParametersV1};
use fora_core::board_state::topics::TopicIndexV1;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1, ChatBoardStateV1Delta};
use fora_core::crypto::{ForaSigningKey, KeySetId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::components::app::chat_delegate::{send_delegate_request, SECTION_BOARDS_STORAGE_KEY};
use crate::components::app::send_client_request;
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::to_cbor_vec;
use fora_core::chat_delegate::{ChatDelegateKey, ChatDelegateRequestMsg, ChatDelegateResponseMsg};

#[derive(Serialize, Deserialize)]
struct PersistedSectionBoard {
    owner: KeySetId,
    section: SectionId,
    #[serde(default)]
    page: u32,
    #[serde(default)]
    last_used: i64,
    state: SectionPageStateV1,
}

/// Number of topics in a page before the owner is asked to create the next.
/// This is the client default for new sections; an existing section uses the
/// page size signed in its manifest.
pub static TOPIC_PAGE_SIZE: GlobalSignal<usize> =
    Global::new(|| DEFAULT_TOPIC_PAGE_SIZE as usize);

/// The client default, clamped to the bound the contract accepts.
pub(crate) fn current_topic_page_size() -> u32 {
    let size = if dioxus::core::Runtime::try_current().is_some() {
        *TOPIC_PAGE_SIZE.peek() as u32
    } else {
        DEFAULT_TOPIC_PAGE_SIZE
    };
    size.clamp(1, MAX_TOPIC_PAGE_SIZE)
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

static SECTION_SAVE_SCHEDULED: AtomicBool = AtomicBool::new(false);
static SECTION_SAVE_DIRTY: AtomicBool = AtomicBool::new(false);
static SECTION_LOAD_STARTED: AtomicBool = AtomicBool::new(false);
static SECTION_LOAD_COMPLETE: AtomicBool = AtomicBool::new(cfg!(feature = "no-sync"));

fn schedule_section_save() {
    if crate::components::app::chat_delegate::LOCAL_RESET.load(Ordering::SeqCst) {
        return;
    }
    SECTION_SAVE_DIRTY.store(true, Ordering::SeqCst);
    if !SECTION_LOAD_COMPLETE.load(Ordering::SeqCst) {
        return;
    }
    if SECTION_SAVE_SCHEDULED.swap(true, Ordering::SeqCst) {
        return;
    }
    crate::util::safe_spawn_local(async {
        struct SaveGuard;
        impl Drop for SaveGuard {
            fn drop(&mut self) {
                SECTION_SAVE_SCHEDULED.store(false, Ordering::SeqCst);
            }
        }
        let mut _guard = Some(SaveGuard);
        loop {
            crate::util::sleep(std::time::Duration::from_secs(1)).await;
            if crate::components::app::chat_delegate::LOCAL_RESET.load(Ordering::SeqCst) {
                return;
            }
            SECTION_SAVE_DIRTY.store(false, Ordering::SeqCst);
            drop(_guard.take());
            if let Err(error) = save_section_boards_now().await {
                dioxus::logger::tracing::warn!("could not save section boards: {error}");
            }
            if !SECTION_SAVE_DIRTY.load(Ordering::SeqCst) {
                return;
            }
            if SECTION_SAVE_SCHEDULED.swap(true, Ordering::SeqCst) {
                return;
            }
            _guard = Some(SaveGuard);
        }
    });
}

/// Extra pages kept in the delegate blob and in RAM (`SECTION_BOARDS`), newest
/// first. Page 0 (the manifest) is always kept so the board list and page lists
/// survive a reload. Evicted extra pages are fetched again on demand.
const MAX_PERSISTED_SECTION_PAGES: usize = 24;
const MAX_CACHED_EXTRA_SECTION_PAGES: usize = 24;
const MAX_PERSISTED_SECTION_BYTES: usize = 4 * 1024 * 1024;

fn evict_extra_section_pages(protect: ContractInstanceId) {
    let mut evicted = Vec::new();
    SECTION_BOARDS.with_mut(|boards| {
        loop {
            let extra_count = boards.values().filter(|b| b.params.page > 0).count();
            if extra_count <= MAX_CACHED_EXTRA_SECTION_PAGES {
                break;
            }
            let victim = boards
                .iter()
                .filter(|(id, board)| **id != protect && board.params.page > 0 && !board.dirty)
                .min_by_key(|(_, board)| board.last_used)
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    boards.remove(&id);
                    evicted.push(id);
                }
                None => break,
            }
        }
    });
    for id in evicted {
        crate::components::app::notify_contract_evicted("section_page", id);
    }
}

fn cbor_len<T: serde::Serialize>(value: &T) -> usize {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes)
        .map(|_| bytes.len())
        .unwrap_or(0)
}

static LAST_PERSISTED_SECTION_HASH: std::sync::LazyLock<std::sync::Mutex<Option<[u8; 32]>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

async fn save_section_boards_now() -> Result<(), String> {
    if crate::components::app::chat_delegate::LOCAL_RESET.load(Ordering::SeqCst) {
        return Ok(());
    }
    let (manifests, mut pages) = {
        let boards = SECTION_BOARDS.peek();
        let mut manifests = Vec::new();
        let mut pages = Vec::new();
        for board in boards.values() {
            // A placeholder inserted by `load_section_page` has a default
            // state; saving it would restore an invalid child on the next load.
            if !board.is_initialized() {
                continue;
            }
            let entry = PersistedSectionBoard {
                owner: board.params.owner,
                section: board.params.section,
                page: board.params.page,
                last_used: board.last_used,
                state: board.state.clone(),
            };
            if board.params.page == 0 {
                manifests.push(entry);
            } else {
                pages.push(entry);
            }
        }
        (manifests, pages)
    };
    pages.compact_sort_by(|left, right| right.last_used.cmp(&left.last_used));
    let mut entries = manifests;
    let mut bytes: usize = entries.iter().map(|entry| cbor_len(&entry.state)).sum();
    let mut kept_pages = 0;
    for entry in pages {
        if kept_pages >= MAX_PERSISTED_SECTION_PAGES || bytes >= MAX_PERSISTED_SECTION_BYTES {
            break;
        }
        let size = cbor_len(&entry.state);
        if bytes + size > MAX_PERSISTED_SECTION_BYTES {
            continue;
        }
        bytes += size;
        kept_pages += 1;
        entries.push(entry);
    }
    if entries.is_empty() {
        return Ok(());
    }
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&entries, &mut bytes)
        .map_err(|error| format!("serialize section boards: {error}"))?;
    let payload_hash = *blake3::hash(&bytes).as_bytes();
    if LAST_PERSISTED_SECTION_HASH
        .lock()
        .ok()
        .and_then(|g| *g)
        .is_some_and(|prev| prev == payload_hash)
    {
        return Ok(());
    }
    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(SECTION_BOARDS_STORAGE_KEY.to_vec()),
        value: bytes,
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::StoreResponse { result, .. }) => {
            if result.is_ok() {
                if let Ok(mut guard) = LAST_PERSISTED_SECTION_HASH.lock() {
                    *guard = Some(payload_hash);
                }
            }
            result
        }
        Ok(other) => Err(format!("unexpected section store response: {other:?}")),
        Err(error) => Err(error),
    }
}

/// Load cached section boards so the UI shows the last known index before the
/// network GET completes. Network state replaces them as soon as it arrives.
pub async fn load_persisted_section_boards() {
    if SECTION_LOAD_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let response = send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(SECTION_BOARDS_STORAGE_KEY.to_vec()),
    })
    .await;
    match response {
        Ok(ChatDelegateResponseMsg::GetResponse {
            value: Some(bytes), ..
        }) => {
            if let Ok(mut guard) = LAST_PERSISTED_SECTION_HASH.lock() {
                *guard = Some(*blake3::hash(bytes.as_slice()).as_bytes());
            }
            match fora_core::cbor_de::decode_slice::<Vec<PersistedSectionBoard>>(bytes.as_slice()) {
                Ok(entries) => {
                    let mut inserted_extra = false;
                    SECTION_BOARDS.with_mut(|boards| {
                        for entry in entries {
                            if entry.state.header.is_none() {
                                continue;
                            }
                            let key = section_page_key(entry.owner, entry.section, entry.page);
                            let contract_id = *key.id();
                            if boards.contains_key(&contract_id) {
                                continue;
                            }
                            if entry.page > 0 {
                                inserted_extra = true;
                            }
                            let last_used = if entry.last_used > 0 {
                                entry.last_used
                            } else {
                                now_ms()
                            };
                            let mut board = SectionBoard::new(
                                SectionParametersV1 {
                                    owner: entry.owner,
                                    section: entry.section,
                                    page: entry.page,
                                },
                                entry.state,
                                false,
                            );
                            board.last_used = last_used;
                            boards.insert(contract_id, board);
                        }
                    });
                    if inserted_extra {
                        evict_extra_section_pages(ContractInstanceId::new([0u8; 32]));
                    }
                }
                Err(error) => {
                    dioxus::logger::tracing::warn!("could not decode section boards: {error}");
                }
            }
            SECTION_LOAD_COMPLETE.store(true, Ordering::SeqCst);
            if SECTION_SAVE_DIRTY.load(Ordering::SeqCst) {
                schedule_section_save();
            }
        }
        Ok(ChatDelegateResponseMsg::GetResponse { value: None, .. }) => {
            SECTION_LOAD_COMPLETE.store(true, Ordering::SeqCst);
            if SECTION_SAVE_DIRTY.load(Ordering::SeqCst) {
                schedule_section_save();
            }
        }
        _ => {
            // Allow retry on reconnect without clobbering persisted pages.
            SECTION_LOAD_STARTED.store(false, Ordering::SeqCst);
        }
    }
}

pub struct SectionBoard {
    pub params: SectionParametersV1,
    pub state: SectionPageStateV1,
    pub synced: bool,
    /// State has arrived and verified (or was created locally).
    pub ready: bool,
    /// Local changes have not been confirmed by the network yet.
    pub dirty: bool,
    /// Last time this page was read or written, for the persistence budget.
    pub last_used: i64,
    /// Last GET sent for this page; avoids duplicate fetches while it is in
    /// flight.
    pub last_fetch: i64,
}

impl SectionBoard {
    fn new(params: SectionParametersV1, state: SectionPageStateV1, dirty: bool) -> Self {
        Self {
            params,
            state,
            synced: false,
            ready: false,
            dirty,
            last_used: now_ms(),
            last_fetch: 0,
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.state.header.is_some()
    }

    pub fn is_sealed(&self) -> bool {
        self.state.is_sealed()
    }

    pub fn entry_count(&self) -> usize {
        self.state.entries.len()
    }

    pub fn contains_topic(&self, topic_id: &MessageId) -> bool {
        self.state
            .entries
            .iter()
            .any(|entry| entry.entry.topic_id == *topic_id)
    }

    pub fn topic_index(&self) -> TopicIndexV1 {
        TopicIndexV1 {
            entries: self.state.effective_entries(),
            flags: self.state.flags.clone(),
            ..Default::default()
        }
    }
}

pub static SECTION_BOARDS: GlobalSignal<HashMap<ContractInstanceId, SectionBoard>> =
    Global::new(HashMap::new);

/// Reset cached sync/subscription flags on all section manifests and pages after
/// a WebSocket disconnect so the next load/view re-subscribes without discarding
/// cached UI state.
pub fn reset_sync_state_on_disconnect() {
    SECTION_BOARDS.with_mut(|boards| {
        for board in boards.values_mut() {
            board.synced = false;
            board.last_fetch = 0;
        }
    });
}

/// Seed a pre-built section page 0 manifest into `SECTION_BOARDS` for the
/// static `example-data` build.
#[cfg(all(feature = "example-data", target_arch = "wasm32"))]
pub fn seed_section_manifest(
    owner: KeySetId,
    section: SectionId,
    state: SectionPageStateV1,
) {
    let key = section_key(owner, section);
    let contract_id = *key.id();
    let now = now_ms();
    SECTION_BOARDS.with_mut(|boards| {
        boards.insert(
            contract_id,
            SectionBoard {
                params: SectionParametersV1 {
                    owner,
                    section,
                    page: 0,
                },
                state,
                synced: true,
                ready: true,
                dirty: false,
                last_used: now,
                last_fetch: now,
            },
        );
    });
}

pub fn section_key(owner: KeySetId, section: SectionId) -> ContractKey {
    section_page_key(owner, section, 0)
}

pub fn section_page_key(owner: KeySetId, section: SectionId, page: u32) -> ContractKey {
    let params = SectionParametersV1 {
        owner,
        section,
        page,
    };
    let parameters = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::SectionContract, parameters)
}

pub fn is_known_section_board(key: &ContractInstanceId) -> bool {
    SECTION_BOARDS.peek().contains_key(key)
}

/// True once persisted section pages have finished hydrating from the local delegate.
pub fn is_section_load_complete() -> bool {
    SECTION_LOAD_COMPLETE.load(Ordering::SeqCst)
}

/// True when page 0 of `section` on `owner` has arrived, verified, and synced
/// with the local node (used by the Time Machine to avoid false-positive
/// mass-deletion alerts while section contracts are still loading after a refresh).
pub fn is_section_page0_ready_and_synced(owner: KeySetId, section: SectionId) -> bool {
    let key = section_page_key(owner, section, 0);
    SECTION_BOARDS.peek().get(key.id()).is_some_and(|sb| {
        #[cfg(feature = "no-sync")]
        {
            sb.ready
        }
        #[cfg(not(feature = "no-sync"))]
        {
            sb.ready && sb.synced
        }
    })
}

/// Topic index slice held by a loaded section page (`page == 0` includes flags, non-reactive).
pub(crate) fn section_page_index_peek(
    owner: KeySetId,
    section: SectionId,
    page: u32,
) -> Option<TopicIndexV1> {
    let key = section_page_key(owner, section, page);
    SECTION_BOARDS
        .peek()
        .get(key.id())
        .map(|board| board.topic_index())
}

/// Page 0 plus the owner/admin-signed extra pages of a section.
pub fn pages_for(owner: KeySetId, section: SectionId) -> Vec<u32> {
    let key = section_page_key(owner, section, 0);
    SECTION_BOARDS
        .read()
        .get(key.id())
        .map(|board| board.state.topic_pages.pages())
        .unwrap_or_else(|| vec![0])
}

/// Non-reactive variant of `pages_for` for async callers.
pub(crate) fn pages_for_peek(owner: KeySetId, section: SectionId) -> Vec<u32> {
    let key = section_page_key(owner, section, 0);
    SECTION_BOARDS
        .peek()
        .get(key.id())
        .map(|board| board.state.topic_pages.pages())
        .unwrap_or_else(|| vec![0])
}

/// Page size signed in the section manifest (page 0, non-reactive).
pub(crate) fn page_size_for_peek(owner: KeySetId, section: SectionId) -> Option<u32> {
    let key = section_page_key(owner, section, 0);
    SECTION_BOARDS
        .peek()
        .get(key.id())
        .and_then(|board| {
            board
                .state
                .topic_pages
                .page_size()
                .or_else(|| board.state.page_size())
        })
        .filter(|size| *size > 0 && *size <= MAX_TOPIC_PAGE_SIZE)
}

/// Merge the parent index with every loaded section page of this owner.
/// The UI reads the union as one index.
pub fn merged_index(owner: KeySetId, parent: &TopicIndexV1) -> TopicIndexV1 {
    let mut merged = parent.clone();
    let boards = SECTION_BOARDS.read();
    for board in boards.values().filter(|board| board.params.owner == owner) {
        let effective = board.state.effective_entries();
        merge_entries(&mut merged.entries, &effective);
        if !board.state.flags.is_empty() {
            merge_flags(&mut merged.flags, &board.state.flags);
        }
    }
    merged
}

/// Non-reactive variant of `merged_index` for async callers.
pub(crate) fn merged_index_peek(owner: KeySetId, parent: &TopicIndexV1) -> TopicIndexV1 {
    let mut merged = parent.clone();
    let boards = SECTION_BOARDS.peek();
    for board in boards.values().filter(|board| board.params.owner == owner) {
        let effective = board.state.effective_entries();
        merge_entries(&mut merged.entries, &effective);
        if !board.state.flags.is_empty() {
            merge_flags(&mut merged.flags, &board.state.flags);
        }
    }
    merged
}

fn merge_entries(
    dst: &mut Vec<fora_core::board_state::topics::AuthorizedTopicEntryV1>,
    src: &[fora_core::board_state::topics::AuthorizedTopicEntryV1],
) {
    if src.is_empty() {
        return;
    }
    let mut index_by_id: HashMap<_, usize> = dst
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.entry.topic_id, idx))
        .collect();
    for entry in src {
        if let Some(&idx) = index_by_id.get(&entry.entry.topic_id) {
            let existing = &mut dst[idx];
            let take = entry.entry.generation > existing.entry.generation
                || (entry.entry.generation == existing.entry.generation
                    && entry.digest() < existing.digest());
            if take {
                *existing = entry.clone();
            }
        } else {
            let idx = dst.len();
            index_by_id.insert(entry.entry.topic_id, idx);
            dst.push(entry.clone());
        }
    }
}

fn merge_flags(
    dst: &mut Vec<fora_core::board_state::topics::AuthorizedTopicFlagV1>,
    src: &[fora_core::board_state::topics::AuthorizedTopicFlagV1],
) {
    if src.is_empty() {
        return;
    }
    let mut index_by_key: HashMap<_, usize> = dst
        .iter()
        .enumerate()
        .map(|(idx, f)| ((f.flag.topic_id, f.flag.kind), idx))
        .collect();
    for entry in src {
        let key = (entry.flag.topic_id, entry.flag.kind);
        if let Some(&idx) = index_by_key.get(&key) {
            let existing = &mut dst[idx];
            let take = entry.flag.generation > existing.flag.generation
                || (entry.flag.generation == existing.flag.generation
                    && !entry.flag.value
                    && existing.flag.value)
                || (entry.flag.generation == existing.flag.generation
                    && entry.flag.value == existing.flag.value
                    && entry.digest() < existing.digest());
            if take {
                *existing = entry.clone();
            }
        } else {
            let idx = dst.len();
            index_by_key.insert(key, idx);
            dst.push(entry.clone());
        }
    }
}

/// Apply a delta to a section page (`page == 0` or `page > 0`) and publish it
/// as a compact [`SectionPageDeltaV1`].
pub async fn apply_section_delta(
    owner: KeySetId,
    section: SectionId,
    page: u32,
    delta: ChatBoardStateV1Delta,
) -> Result<(), String> {
    let key = section_page_key(owner, section, page);
    let contract_id = *key.id();
    if !SECTION_BOARDS
        .peek()
        .get(&contract_id)
        .map(|board| board.synced)
        .unwrap_or(false)
    {
        if page == 0 {
            ensure_section_loaded(owner, section).await?;
        } else {
            ensure_section_page_loaded(owner, section, page).await?;
        }
    }

    let page_state = SECTION_BOARDS
        .peek()
        .get(&contract_id)
        .filter(|board| board.is_initialized())
        .map(|board| board.state.clone())
        .ok_or("the section page is not loaded")?;

    let entries = delta
        .topics
        .as_ref()
        .map(|topics| topics.entries.clone())
        .unwrap_or_default();
    let flags = if page == 0 {
        delta
            .topics
            .as_ref()
            .map(|topics| topics.flags.clone())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let topic_pages = if page == 0 {
        delta.topic_pages.clone()
    } else {
        None
    };

    if entries.is_empty() && flags.is_empty() && topic_pages.is_none() {
        return Ok(());
    }

    let parent_state = {
        let boards = crate::components::app::BOARDS.peek();
        boards.map.get(&owner).map(|board| board.board_state.clone())
    };
    let page_delta = build_compact_page_delta(
        owner,
        parent_state.as_ref(),
        &page_state,
        entries,
        flags,
        topic_pages,
    );
    let section_params = SectionParametersV1 {
        owner,
        section,
        page,
    };
    let mut next = page_state;
    next.apply_delta(&section_params, &page_delta)
        .map_err(|error| format!("apply compact section page delta: {error}"))?;
    SECTION_BOARDS.with_mut(|boards| {
        if let Some(board) = boards.get_mut(&contract_id) {
            board.state = next;
            #[cfg(feature = "no-sync")]
            {
                board.synced = true;
                board.ready = true;
                board.dirty = false;
            }
            #[cfg(not(feature = "no-sync"))]
            {
                board.synced = false;
                board.dirty = true;
            }
            board.last_used = now_ms();
        }
    });
    #[cfg(feature = "no-sync")]
    {
        let _ = (key, page_delta);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        schedule_section_save();
        let bytes = to_cbor_vec(&page_delta);
        crate::components::app::outbox::record_section_sending(
            owner,
            section,
            page,
            contract_id,
            bytes.clone(),
        );
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(bytes.into()),
        }))
        .await
        .map_err(|error| format!("send section page delta: {error}"))
    }
}

pub fn is_section_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => is_known_section_board(key.id()),
        ContractResponse::NotFound { instance_id } => is_known_section_board(instance_id),
        _ => false,
    }
}

/// Build a compact section manifest (`page == 0`) and publish it.
pub async fn create_section_board(
    owner: KeySetId,
    section: &AuthorizedSectionV1,
    parent: &ChatBoardStateV1,
    topic_pages: Option<AuthorizedTopicPageListV1>,
    signer_sk: &ForaSigningKey,
    authority: Option<AuthorityProof>,
) -> Result<ContractKey, String> {
    let section_id = section.section.id;
    let key = section_key(owner, section_id);
    let child_id = *key.id();
    if section.section.contract.is_none() {
        return Err("the section does not point to its child board".to_string());
    }

    let mut sections = parent.sections.clone();
    if !sections
        .sections
        .iter()
        .any(|entry| entry.section.id == section_id)
    {
        sections.sections.push(section.clone());
        sections
            .sections
            .compact_sort_by_key(|entry| (*entry.section.id.as_bytes(), entry.section.generation));
    }
    let section_chain = sections.chain(&section_id);
    let page_size = topic_pages
        .as_ref()
        .map(|list| list.data.page_size)
        .unwrap_or_else(current_topic_page_size);

    let child = build_initial_section_page(
        owner,
        section_id,
        section_chain,
        section.section.allowed_roles.clone(),
        0,
        page_size,
        parent,
        topic_pages,
        signer_sk,
        authority,
    )?;

    let params = SectionParametersV1 {
        owner,
        section: section_id,
        page: 0,
    };
    #[cfg(not(feature = "no-sync"))]
    let contract = {
        let code = load_contract_code(WasmAsset::SectionContract).await?;
        ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code,
            Parameters::from(to_cbor_vec(&params)),
        )))
    };
    let state = WrappedState::new(to_cbor_vec(&child));
    SECTION_BOARDS.with_mut(|boards| {
        let mut entry = SectionBoard::new(params.clone(), child, true);
        #[cfg(feature = "no-sync")]
        {
            entry.synced = true;
            entry.ready = true;
            entry.dirty = false;
        }
        #[cfg(not(feature = "no-sync"))]
        {
            entry.ready = true;
        }
        boards.insert(child_id, entry);
    });
    #[cfg(feature = "no-sync")]
    {
        let _ = state;
        Ok(key)
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if let Err(error) = send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state,
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        {
            SECTION_BOARDS.with_mut(|boards| {
                boards.remove(&child_id);
            });
            return Err(format!("put section board: {error}"));
        }
        schedule_section_save();
        Ok(key)
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let Some((section_params, cached, dirty)) =
                SECTION_BOARDS.peek().get(key.id()).map(|board| {
                    (board.params.clone(), board.state.clone(), board.dirty)
                })
            else {
                return Err("unknown section board".to_string());
            };
            if state.as_ref().is_empty() {
                return Ok(());
            }

            let network = fora_core::cbor_de::decode_slice::<SectionPageStateV1>(state.as_ref())
                .map_err(|error| format!("decode compact section page: {error}"))?;
            network
                .verify(&section_params)
                .map_err(|error| format!("compact section page does not verify: {error}"))?;
            let next = if dirty && cached.header.is_some() {
                let mut merged = cached;
                match merged.merge(&section_params, &network) {
                    Ok(()) => merged,
                    Err(error) => {
                        dioxus::logger::tracing::warn!(
                            "could not merge compact section page: {error}"
                        );
                        network
                    }
                }
            } else {
                network
            };
            SECTION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.state = next;
                    board.synced = true;
                    board.ready = true;
                    board.last_used = now_ms();
                    board.last_fetch = 0;
                    board.dirty = dirty;
                }
            });
            schedule_section_save();
            pages::maybe_precreate_next_section_page(section_params.owner, section_params.section);
        }
        ContractResponse::PutResponse { key } => {
            crate::components::app::outbox::mark_confirmed(*key.id());
            SECTION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                    if board.is_initialized() {
                        board.ready = true;
                    }
                    board.last_used = now_ms();
                    board.last_fetch = 0;
                }
            });
            if let Err(err) = send_client_request(ClientRequest::ContractOp(
                ContractRequest::Subscribe {
                    key: *key.id(),
                    summary: None,
                },
            ))
            .await
            {
                dioxus::logger::tracing::warn!(
                    "Failed to subscribe to section page {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            crate::components::app::outbox::mark_confirmed(*key.id());
            SECTION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                    if board.is_initialized() {
                        board.ready = true;
                    }
                    board.last_used = now_ms();
                    board.last_fetch = 0;
                }
            });
        }
        ContractResponse::SubscribeResponse { key, .. } => {
            SECTION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.last_used = now_ms();
                }
            });
        }
        ContractResponse::UpdateNotification { key, update } => {
            let Some((section_params, mut page_state, dirty)) =
                SECTION_BOARDS.peek().get(key.id()).map(|board| {
                    (board.params.clone(), board.state.clone(), board.dirty)
                })
            else {
                return Err("unknown section board".to_string());
            };

            match update {
                UpdateData::State(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let network: SectionPageStateV1 =
                            fora_core::cbor_de::decode_slice(bytes.as_ref()).map_err(|error| {
                                format!("decode compact section page update: {error}")
                            })?;
                        network.verify(&section_params).map_err(|error| {
                            format!("compact section page update does not verify: {error}")
                        })?;
                        if dirty && page_state.header.is_some() {
                            page_state.merge(&section_params, &network).map_err(|error| {
                                format!("merge compact section page update: {error}")
                            })?;
                        } else {
                            page_state = network;
                        }
                    }
                }
                UpdateData::Delta(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let delta: SectionPageDeltaV1 =
                            fora_core::cbor_de::decode_slice(bytes.as_ref()).map_err(|error| {
                                format!("decode compact section page delta: {error}")
                            })?;
                        page_state
                            .apply_delta(&section_params, &delta)
                            .map_err(|error| {
                                format!("apply compact section page delta: {error}")
                            })?;
                    }
                }
                UpdateData::StateAndDelta { state, delta } => {
                    if !state.as_ref().is_empty() {
                        let network: SectionPageStateV1 =
                            fora_core::cbor_de::decode_slice(state.as_ref()).map_err(|error| {
                                format!("decode compact section page state: {error}")
                            })?;
                        network.verify(&section_params).map_err(|error| {
                            format!("compact section page state does not verify: {error}")
                        })?;
                        page_state.merge(&section_params, &network).map_err(|error| {
                            format!("merge compact section page state: {error}")
                        })?;
                    }
                    if !delta.as_ref().is_empty() {
                        let delta: SectionPageDeltaV1 =
                            fora_core::cbor_de::decode_slice(delta.as_ref()).map_err(|error| {
                                format!("decode compact section page delta: {error}")
                            })?;
                        page_state
                            .apply_delta(&section_params, &delta)
                            .map_err(|error| {
                                format!("apply compact section page delta: {error}")
                            })?;
                    }
                }
                _ => {}
            }
            SECTION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.state = page_state;
                    board.synced = true;
                    board.ready = true;
                    board.last_used = now_ms();
                    board.last_fetch = 0;
                }
            });
            schedule_section_save();
            pages::maybe_precreate_next_section_page(section_params.owner, section_params.section);
        }
        ContractResponse::NotFound { instance_id } => {
            dioxus::logger::tracing::debug!(
                "Section page contract not found on network: {instance_id}"
            );
            let probe_params = SECTION_BOARDS
                .peek()
                .get(&instance_id)
                .map(|b| b.params.clone());
            if let Some(params) = probe_params {
                // Skip legacy probing if the board's section record already
                // explicitly points to this current-generation contract ID
                // (meaning the section was created on the current WASM and can
                // never exist on an older generation).
                let created_on_current = crate::components::app::BOARDS
                    .peek()
                    .map
                    .get(&params.owner)
                    .and_then(|board| {
                        board
                            .board_state
                            .sections
                            .sections
                            .iter()
                            .filter(|e| e.section.id == params.section && !e.section.deleted)
                            .max_by_key(|e| e.section.generation)
                            .and_then(|e| e.section.contract)
                    })
                    .is_some_and(|recorded| params.page == 0 && recorded == instance_id);
                if !created_on_current {
                    crate::components::app::contract_migration::maybe_start_child_probe(
                        crate::components::app::contract_migration::ContractKind::Section,
                        params.owner,
                        instance_id,
                        to_cbor_vec(&params),
                    )
                    .await;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Handle a node-level `HostError` / `ClientError` string that mentions a
/// known section-page contract ID. If the local node lost the cached contract
/// parameters/code (`missing contract parameters` / `not found`) and we hold
/// the initialized page state, re-PUT it so pending topic index entries stick;
/// otherwise surface the error toast instead of swallowing it silently.
pub fn handle_contract_error(err_str: &str) -> bool {
    let matched = SECTION_BOARDS
        .peek()
        .iter()
        .find(|(id, _)| err_str.contains(&id.to_string()))
        .map(|(id, board)| (*id, board.params.clone(), board.state.clone(), board.is_initialized(), board.dirty));
    let Some((contract_id, params, state, initialized, dirty)) = matched else {
        return false;
    };
    let lower = err_str.to_ascii_lowercase();
    let missing_params = lower.contains("missing contract parameters")
        || lower.contains("not found")
        || lower.contains("contract not cached");
    if missing_params && initialized && dirty {
        dioxus::logger::tracing::warn!(
            "Section contract {} failed update with missing params/cache; re-PUTting initialized state",
            contract_id
        );
        crate::util::safe_spawn_local(async move {
            #[cfg(feature = "no-sync")]
            let _ = (&params, &state);
            #[cfg(not(feature = "no-sync"))]
            if let Ok(code) = load_contract_code(WasmAsset::SectionContract).await {
                let contract = ContractContainer::from(ContractWasmAPIVersion::V1(
                    WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
                ));
                let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
                    contract,
                    state: WrappedState::new(to_cbor_vec(&state)),
                    related_contracts: Default::default(),
                    subscribe: true,
                    blocking_subscribe: false,
                }))
                .await;
            }
        });
        return true;
    }
    if dirty {
        let short = err_str.chars().take(240).collect::<String>();
        crate::components::app::outbox::mark_failed(contract_id, short.clone());
        crate::components::app::toasts::show_error(crate::i18n::tf(
            "Section update rejected by node: {error}",
            &[("error", &short)],
        ));
    }
    true
}
