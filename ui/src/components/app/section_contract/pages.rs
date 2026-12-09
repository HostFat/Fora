//! Section page creation, sealing, and on-demand page loading.

use super::*;

/// Resolve the signing key and optional admin proof for creating or sealing a
/// section page: either the current board owner or an active (non-revoked)
/// board admin.
pub(super) fn resolve_section_page_signer(
    parent_state: &ChatBoardStateV1,
    owner_sk: Option<ForaSigningKey>,
    current_owner_id: MemberId,
    self_sk: ForaSigningKey,
) -> Result<(ForaSigningKey, Option<fora_core::board_state::roles::AuthorityProof>), String> {
    if let Some(key) = owner_sk.filter(|key| key.member_id() == current_owner_id) {
        return Ok((key, None));
    }
    if self_sk.member_id() == current_owner_id {
        return Ok((self_sk, None));
    }
    let self_id = self_sk.member_id();
    let active_admin = parent_state
        .admin
        .admins
        .iter()
        .find(|entry| {
            entry.admin.id() == self_id
                && !parent_state.admin.revoked.iter().any(|rev| {
                    rev.id() == self_id && rev.revocation.generation >= entry.admin.generation
                })
        })
        .cloned();
    if let Some(admin_record) = active_admin {
        return Ok((
            self_sk,
            Some(fora_core::board_state::roles::AuthorityProof {
                admin: Some(admin_record),
                grant: None,
            }),
        ));
    }
    Err(crate::i18n::t(
        "This section page is full. Waiting for the forum owner or an admin to open the next page automatically.",
    ))
}

fn populate_ownership_on_delta(
    owner: KeySetId,
    parent_state: &ChatBoardStateV1,
    page_state: Option<&SectionPageStateV1>,
    authority_present: bool,
    delta: &mut SectionPageDeltaV1,
) {
    if !parent_state.ownership.transfers.is_empty() {
        let already_matches =
            page_state.is_some_and(|ps| ps.ownership == parent_state.ownership);
        if !already_matches {
            delta.ownership = Some(parent_state.ownership.clone());
            let transfer_ids = ownership_referenced_members(&parent_state.ownership);
            let known_authors: HashSet<MemberId> = page_state
                .map(|ps| ps.authors.iter().map(|m| m.member.id()).collect())
                .unwrap_or_default();
            let authors = authority::collect_members_with_ancestors(
                owner,
                parent_state,
                &transfer_ids,
                &known_authors,
            );
            let known_tokens: HashSet<[u8; 16]> = page_state
                .map(|ps| ps.invites.iter().map(|t| t.token.id).collect())
                .unwrap_or_default();
            let invites = authority::relevant_invites_for_members(
                owner,
                parent_state,
                &known_tokens,
                &authors,
            );
            if !page_state.is_some_and(|ps| ps.is_sealed()) {
                let mut roles = RolesDelta {
                    roles: Vec::new(),
                    assignments: Vec::new(),
                };
                authority::add_token_roles(parent_state, &invites, &mut roles);
                delta.roles = roles
                    .roles
                    .into_iter()
                    .filter(|role| {
                        !page_state.is_some_and(|ps| {
                            ps.roles.iter().any(|known| {
                                known.role.id == role.role.id
                                    && known.role.generation == role.role.generation
                                    && known.role.deleted == role.role.deleted
                            })
                        })
                    })
                    .collect();
            }
            delta.authors = authors;
            delta.invites = invites;
            delta.admin = Some(parent_state.admin.clone());
        }
    }
    if authority_present && delta.admin.is_none() {
        delta.admin = Some(parent_state.admin.clone());
    }
}

/// Seal a full section page (`page >= 0`) as the board owner or an active admin,
/// compacting away all duplicated author/invite/role records. On page 0,
/// `topic_pages` and `flags` remain updatable after sealing.
pub(super) async fn seal_section_page(
    owner: KeySetId,
    section: SectionId,
    page: u32,
    signer_sk: &ForaSigningKey,
    authority: Option<fora_core::board_state::roles::AuthorityProof>,
    parent_state: &ChatBoardStateV1,
) -> Result<(), String> {
    let key = section_page_key(owner, section, page);
    let contract_id = *key.id();
    let Some(page_state) = SECTION_BOARDS
        .peek()
        .get(&contract_id)
        .filter(|board| board.is_initialized())
        .map(|board| board.state.clone())
    else {
        return Ok(());
    };
    if page_state.is_sealed() || page_state.entries.is_empty() {
        return Ok(());
    }
    let params = SectionParametersV1 {
        owner,
        section,
        page,
    };
    let seal = AuthorizedSectionPageSealV1::new_with_authority(
        &params,
        &page_state.entries,
        signer_sk,
        authority.clone(),
        now_ms(),
    )?;
    let owner_keys = if page_state.owner_keys.is_none() {
        crate::components::app::member_contract::owner_verifying_keys_for(owner)
    } else {
        None
    };
    let mut delta = SectionPageDeltaV1 {
        owner_keys,
        admin: authority.is_some().then(|| parent_state.admin.clone()),
        seal: Some(seal),
        ..Default::default()
    };
    populate_ownership_on_delta(
        owner,
        parent_state,
        Some(&page_state),
        authority.is_some(),
        &mut delta,
    );
    let mut next = page_state;
    next.apply_delta(&params, &delta)?;
    SECTION_BOARDS.with_mut(|boards| {
        if let Some(board) = boards.get_mut(&contract_id) {
            board.state = next;
            board.dirty = true;
            board.last_used = now_ms();
        }
    });
    schedule_section_save();
    send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
        key,
        data: UpdateData::Delta(to_cbor_vec(&delta).into()),
    }))
    .await
    .map_err(|error| format!("seal section page {page}: {error}"))
}

/// Create the next compact topic-entry page (`page > 0`) of a section, seal
/// any full unsealed previous pages (including page 0), and add the new page to
/// page 0's signed `topic_pages` list. Both the current owner and active board
/// admins can add and seal pages.
pub async fn create_section_page(owner: KeySetId, section: SectionId) -> Result<u32, String> {
    let parent = {
        let boards = crate::components::app::BOARDS.peek();
        boards
            .map
            .get(&owner)
            .map(|board| {
                (
                    board.board_state.clone(),
                    board.owner_sk.clone(),
                    board.current_owner_id(),
                    board.self_sk.clone(),
                )
            })
            .ok_or("the board is not loaded")?
    };
    let (parent_state, owner_sk, current_owner, self_sk) = parent;
    let (signer_sk, authority) =
        resolve_section_page_signer(&parent_state, owner_sk, current_owner, self_sk)?;
    ensure_section_loaded(owner, section).await?;
    let existing_pages = pages_for_peek(owner, section);
    let page_size = page_size_for_peek(owner, section).unwrap_or_else(current_topic_page_size);

    // Compact any full, unsealed previous pages (including page 0) before spilling.
    for existing in existing_pages.iter().copied() {
        let should_seal = SECTION_BOARDS
            .peek()
            .get(section_page_key(owner, section, existing).id())
            .map(|board| {
                board.synced
                    && !board.is_sealed()
                    && board.entry_count() >= page_size as usize
            })
            .unwrap_or(false);
        if should_seal {
            if let Err(error) = seal_section_page(
                owner,
                section,
                existing,
                &signer_sk,
                authority.clone(),
                &parent_state,
            )
            .await
            {
                dioxus::logger::tracing::warn!("could not seal section page {existing}: {error}");
            }
        }
    }

    let page = existing_pages.iter().copied().max().unwrap_or(0) + 1;
    let key = section_page_key(owner, section, page);
    let contract_id = *key.id();

    let section_data = parent_state
        .sections
        .section(&section)
        .ok_or("the section does not exist")?;
    let section_chain = parent_state.sections.chain(&section);
    let compact_page = build_initial_section_page(
        owner,
        section,
        section_chain,
        section_data.allowed_roles.clone(),
        page,
        page_size,
        &parent_state,
        None,
        &signer_sk,
        authority.clone(),
    )?;

    let params = SectionParametersV1 {
        owner,
        section,
        page,
    };
    let code = load_contract_code(WasmAsset::SectionContract).await?;
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        Parameters::from(to_cbor_vec(&params)),
    )));
    let encoded_state = WrappedState::new(to_cbor_vec(&compact_page));
    SECTION_BOARDS.with_mut(|boards| {
        let mut board = SectionBoard::new(params.clone(), compact_page, true);
        board.ready = true;
        boards.insert(contract_id, board);
    });
    if let Err(error) = send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
        contract,
        state: encoded_state,
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    }))
    .await
    {
        SECTION_BOARDS.with_mut(|boards| {
            boards.remove(&contract_id);
        });
        return Err(format!("put section page: {error}"));
    }
    evict_extra_section_pages(contract_id);
    schedule_section_save();

    // Page 0 owns the signed extra page list. Ensure page 0 is loaded/synced
    // before reading `pages_for` so we never overwrite previously recorded pages.
    let page0_key = section_page_key(owner, section, 0);
    let page0_id = *page0_key.id();
    if !SECTION_BOARDS
        .peek()
        .get(&page0_id)
        .map(|board| board.synced)
        .unwrap_or(false)
    {
        ensure_section_loaded(owner, section).await?;
        if !SECTION_BOARDS
            .peek()
            .get(&page0_id)
            .map(|board| board.synced)
            .unwrap_or(false)
        {
            let _ = load_section_page(owner, section, 0).await;
            for _ in 0..25 {
                if SECTION_BOARDS
                    .peek()
                    .get(&page0_id)
                    .map(|board| board.synced)
                    .unwrap_or(false)
                {
                    break;
                }
                crate::util::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
    let mut pages = pages_for_peek(owner, section);
    pages.retain(|existing| *existing > 0);
    if !pages.contains(&page) {
        pages.push(page);
    }
    let list = AuthorizedTopicPageListV1::new_with_authority(
        section,
        pages,
        page_size,
        &signer_sk,
        authority.clone(),
        now_ms(),
    );
    let page0_params = SectionParametersV1 {
        owner,
        section,
        page: 0,
    };
    let page0_state = SECTION_BOARDS
        .peek()
        .get(&page0_id)
        .filter(|board| board.is_initialized())
        .map(|board| board.state.clone())
        .ok_or_else(|| "section manifest page 0 is not loaded".to_string())?;
    let owner_keys = if page0_state.owner_keys.is_none() {
        crate::components::app::member_contract::owner_verifying_keys_for(owner)
    } else {
        None
    };
    let mut page0_delta = SectionPageDeltaV1 {
        owner_keys,
        admin: authority.is_some().then(|| parent_state.admin.clone()),
        topic_pages: Some(list),
        ..Default::default()
    };
    populate_ownership_on_delta(
        owner,
        &parent_state,
        Some(&page0_state),
        authority.is_some(),
        &mut page0_delta,
    );
    let mut next_page0 = page0_state;
    next_page0
        .apply_delta(&page0_params, &page0_delta)
        .map_err(|err| format!("local page 0 topic_pages delta failed: {err}"))?;
    SECTION_BOARDS.with_mut(|boards| {
        if let Some(board) = boards.get_mut(&page0_id) {
            board.state = next_page0;
            board.dirty = true;
            board.last_used = now_ms();
        }
    });
    schedule_section_save();
    send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
        key: page0_key,
        data: UpdateData::Delta(to_cbor_vec(&page0_delta).into()),
    }))
    .await
    .map_err(|error| format!("add the section page to its manifest: {error}"))?;
    Ok(page)
}

pub async fn ensure_section_page_loaded(
    owner: KeySetId,
    section: SectionId,
    page: u32,
) -> Result<(), String> {
    if page == 0 {
        return ensure_section_loaded(owner, section).await;
    }
    let key = section_page_key(owner, section, page);
    let contract_id = *key.id();
    for _ in 0..12 {
        if SECTION_BOARDS
            .peek()
            .get(&contract_id)
            .map(|board| board.synced)
            .unwrap_or(false)
        {
            return Ok(());
        }
        let _ = load_section_page(owner, section, page).await;
        for _ in 0..10 {
            crate::util::sleep(std::time::Duration::from_millis(200)).await;
            if SECTION_BOARDS
                .peek()
                .get(&contract_id)
                .map(|board| board.synced)
                .unwrap_or(false)
            {
                return Ok(());
            }
        }
    }
    Err("the section page is not loaded yet".to_string())
}

/// Choose the active page with room for another topic without fetching older
/// sealed pages. Checks the newest page first, creating a new page when the
/// current active page is full or sealed.
pub async fn active_page(owner: KeySetId, section: SectionId) -> Result<u32, String> {
    ensure_section_loaded(owner, section).await?;
    let limit = page_size_for_peek(owner, section).unwrap_or_else(current_topic_page_size) as usize;
    let pages = pages_for_peek(owner, section);

    // Check the newest page first so a section with many sealed archive pages
    // only touches its active tail page.
    if let Some(&last_page) = pages.last() {
        ensure_section_page_loaded(owner, section, last_page).await?;
        let has_room = SECTION_BOARDS
            .peek()
            .get(section_page_key(owner, section, last_page).id())
            .map(|board| !board.is_sealed() && board.entry_count() < limit)
            .unwrap_or(false);
        if has_room {
            return Ok(last_page);
        }
    }
    create_section_page(owner, section).await
}

static AUTO_PAGE_IN_FLIGHT: std::sync::LazyLock<
    std::sync::Mutex<HashSet<(KeySetId, SectionId, u32)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashSet::new()));

/// Automatically pre-create the next section page in the background when the
/// active tail page reaches 75% capacity (e.g. 60/80 topics) and the current
/// user is the forum owner or an active admin, so normal members never hit a
/// full section page.
pub fn maybe_precreate_next_section_page(owner: KeySetId, section: SectionId) {
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, section);
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let can_manage = crate::components::app::BOARDS
            .peek()
            .map
            .get(&owner)
            .is_some_and(|b| !b.spectator && (b.is_active_owner() || b.is_active_admin()));
        if !can_manage {
            return;
        }
        let pages = pages_for_peek(owner, section);
        let Some(&last_page) = pages.last() else {
            return;
        };
        let limit =
            page_size_for_peek(owner, section).unwrap_or_else(current_topic_page_size) as usize;
        let threshold = ((limit * 3) / 4).max(1);
        let tail_key = section_page_key(owner, section, last_page);
        let should_precreate = SECTION_BOARDS
            .peek()
            .get(tail_key.id())
            .is_some_and(|b| {
                b.synced && b.is_initialized() && !b.is_sealed() && b.entry_count() >= threshold
            });
        if !should_precreate {
            return;
        }
        let guard_key = (owner, section, last_page);
        if let Ok(mut in_flight) = AUTO_PAGE_IN_FLIGHT.lock() {
            if !in_flight.insert(guard_key) {
                return;
            }
        }
        dioxus::logger::tracing::info!(
            "Auto-creating next section page for section {} (page {} reached >=75% of {} topics)",
            section,
            last_page,
            limit
        );
        crate::util::safe_spawn_local(async move {
            if let Err(err) = create_section_page(owner, section).await {
                dioxus::logger::tracing::warn!(
                    "Background auto section page creation failed for {}: {err}",
                    section
                );
                if let Ok(mut in_flight) = AUTO_PAGE_IN_FLIGHT.lock() {
                    in_flight.remove(&guard_key);
                }
            }
        });
    }
}

/// Fetch and subscribe to the section manifest (page 0). Safe to call on every
/// render.
pub async fn load_section_board(
    owner: KeySetId,
    section: SectionId,
) -> Result<ContractInstanceId, String> {
    load_section_page(owner, section, 0).await
}

/// Fetch and subscribe to one topic-entry page of a section.
pub async fn load_section_page(
    owner: KeySetId,
    section: SectionId,
    page: u32,
) -> Result<ContractInstanceId, String> {
    let key = section_page_key(owner, section, page);
    let contract_id = *key.id();
    let known = SECTION_BOARDS
        .peek()
        .get(&contract_id)
        .map(|board| board.synced)
        .unwrap_or(false);
    if known {
        return Ok(contract_id);
    }
    let pending = SECTION_BOARDS
        .peek()
        .get(&contract_id)
        .map(|board| !board.synced && now_ms().saturating_sub(board.last_fetch) < 10_000)
        .unwrap_or(false);
    if pending {
        return Ok(contract_id);
    }
    SECTION_BOARDS.with_mut(|boards| {
        boards.entry(contract_id).or_insert_with(|| SectionBoard::new(
                    SectionParametersV1 {
                        owner,
                        section,
                        page,
                    },
                    SectionPageStateV1::default(),
                    false,
                ));
        if let Some(board) = boards.get_mut(&contract_id) {
            board.last_used = now_ms();
            board.last_fetch = now_ms();
        }
    });
    if page > 0 {
        evict_extra_section_pages(contract_id);
    }
    if let Err(error) = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
        key: contract_id,
        return_contract_code: true,
        subscribe: true,
        blocking_subscribe: false,
    }))
    .await
    {
        SECTION_BOARDS.with_mut(|boards| {
            if let Some(board) = boards.get_mut(&contract_id) {
                board.last_fetch = 0;
            }
        });
        return Err(format!("get section board: {error}"));
    }
    Ok(contract_id)
}

/// Load every page listed by the section manifest. Missing pages are fetched
/// with a GET; page 0 is the manifest itself.
pub async fn load_section_pages(owner: KeySetId, section: SectionId) -> Result<(), String> {
    load_section_board(owner, section).await?;
    let pages = pages_for_peek(owner, section);
    for page in pages.into_iter().filter(|page| *page > 0) {
        let _ = load_section_page(owner, section, page).await;
    }
    Ok(())
}

/// Drop every extra page from memory and from the delegate blob. Test hook:
/// lets a reload exercise the on-demand page path instead of the persisted
/// cache. Page 0 and the boards themselves are kept.
#[cfg(any(debug_assertions, feature = "example-data"))]
pub async fn clear_extra_pages() {
    SECTION_BOARDS.with_mut(|boards| {
        boards.retain(|_, board| board.params.page == 0);
    });
    let _ = save_section_boards_now().await;
}

/// Load and wait for every page listed by a section manifest. Views that scan
/// the whole index (search, notifications, moderation) call this explicitly;
/// the board list loads pages on demand.
pub async fn load_all_section_pages(
    owner: KeySetId,
    section: SectionId,
) -> Result<(), String> {
    load_section_pages(owner, section).await?;
    for page in pages_for_peek(owner, section)
        .into_iter()
        .filter(|page| *page > 0)
    {
        ensure_section_page_loaded(owner, section, page).await?;
    }
    Ok(())
}

/// Section ids of a loaded board that point to a child contract (reactive).
pub(super) fn board_sections(owner: KeySetId) -> Vec<SectionId> {
    let boards = crate::components::app::BOARDS.read();
    boards
        .map
        .get(&owner)
        .map(|board| {
            board
                .board_state
                .sections
                .sections
                .iter()
                .filter(|entry| !entry.section.deleted && entry.section.contract.is_some())
                .map(|entry| entry.section.id)
                .collect()
        })
        .unwrap_or_default()
}

/// Non-reactive variant of `board_sections` for async callers.
fn board_sections_peek(owner: KeySetId) -> Vec<SectionId> {
    let boards = crate::components::app::BOARDS.peek();
    boards
        .map
        .get(&owner)
        .map(|board| {
            board
                .board_state
                .sections
                .sections
                .iter()
                .filter(|entry| !entry.section.deleted && entry.section.contract.is_some())
                .map(|entry| entry.section.id)
                .collect()
        })
        .unwrap_or_default()
}

/// Load and wait for every page of every section of a board.
pub async fn load_all_section_pages_for_board(owner: KeySetId) -> Result<(), String> {
    for section in board_sections_peek(owner) {
        let _ = load_all_section_pages(owner, section).await;
    }
    Ok(())
}

/// True when the manifest lists a page that is not loaded yet.
pub fn has_more_pages(owner: KeySetId) -> bool {
    for section in board_sections(owner) {
        for page in pages_for(owner, section)
            .into_iter()
            .filter(|page| *page > 0)
        {
            let loaded = SECTION_BOARDS
                .read()
                .get(section_page_key(owner, section, page).id())
                .map(|board| board.synced)
                .unwrap_or(false);
            if !loaded {
                return true;
            }
        }
    }
    false
}

/// Send a GET for up to `limit` pages that are not loaded yet. The states
/// arrive asynchronously and the list re-renders when they do.
pub async fn load_next_pages(owner: KeySetId, limit: usize) -> Result<usize, String> {
    let mut started = 0;
    for section in board_sections_peek(owner) {
        for page in pages_for_peek(owner, section)
            .into_iter()
            .filter(|page| *page > 0)
        {
            if started >= limit {
                return Ok(started);
            }
            let loaded = SECTION_BOARDS
                .peek()
                .get(section_page_key(owner, section, page).id())
                .map(|board| board.synced)
                .unwrap_or(false);
            if loaded {
                continue;
            }
            load_section_page(owner, section, page).await?;
            started += 1;
        }
    }
    Ok(started)
}

/// Verify that the section's recorded child contract id matches the current
/// `SectionContract` WASM key before waiting on network sync.
pub(super) fn check_section_contract_compatibility(
    recorded: Option<ContractInstanceId>,
    expected: ContractInstanceId,
) -> Result<(), String> {
    match recorded {
        Some(id) if id == expected => Ok(()),
        Some(_) => Err(
            "this section belongs to an older incompatible board version (section contract mismatch)"
                .to_string(),
        ),
        None => Err(
            "this section does not have a compatible section contract (legacy board or group)"
                .to_string(),
        ),
    }
}

pub async fn ensure_section_loaded(owner: KeySetId, section: SectionId) -> Result<(), String> {
    let key = section_key(owner, section);
    let contract_id = *key.id();

    // Fail fast if the parent board's section record points to an older
    // incompatible section-contract hash (or has no child contract at all),
    // rather than spinning for ~24s on a GET that can never succeed.
    let recorded_section_contract = {
        let boards = crate::components::app::BOARDS.peek();
        boards.map.get(&owner).and_then(|board| {
            board
                .board_state
                .sections
                .sections
                .iter()
                .filter(|entry| entry.section.id == section && !entry.section.deleted)
                .max_by_key(|entry| entry.section.generation)
                .map(|entry| entry.section.contract)
        })
    };
    let already_loaded = SECTION_BOARDS
        .peek()
        .get(&contract_id)
        .is_some_and(|board| board.ready || board.synced);
    if !already_loaded {
        if let Some(recorded) = recorded_section_contract {
            let is_known_legacy = recorded.is_some_and(|id| {
                crate::components::app::contract_migration::is_known_legacy_section_contract(
                    owner, section, id,
                )
            });
            if !is_known_legacy {
                check_section_contract_compatibility(recorded, contract_id)?;
            }
        }
    }

    let mut last_error: Option<String> = None;
    let mut reput_tried = false;
    for attempt in 0..12 {
        if SECTION_BOARDS
            .peek()
            .get(&contract_id)
            .map(|board| board.ready || board.synced)
            .unwrap_or(false)
        {
            return Ok(());
        }
        // If an initial section PUT was dropped or not yet accepted by the
        // node, retry putting it once (if we hold owner or admin signing rights).
        // Never race an empty re-PUT against an active legacy carry-forward
        // probe or a section whose parent record points to a legacy contract.
        let legacy_probe_in_flight = crate::components::app::contract_migration::is_probe_active(
            crate::components::app::contract_migration::ContractKind::Section,
            contract_id,
        );
        let recorded_matches_current = recorded_section_contract
            .flatten()
            .is_none_or(|id| id == contract_id);
        if attempt >= 1 && !reput_tried && !legacy_probe_in_flight && recorded_matches_current {
            reput_tried = true;
            let parent_info = {
                let boards = crate::components::app::BOARDS.peek();
                boards.map.get(&owner).and_then(|board| {
                    let auth_sec = board
                        .board_state
                        .sections
                        .sections
                        .iter()
                        .filter(|entry| entry.section.id == section && !entry.section.deleted)
                        .max_by_key(|entry| entry.section.generation)
                        .cloned()?;
                    let (signer_sk, authority) = resolve_section_page_signer(
                        &board.board_state,
                        board.owner_sk.clone(),
                        board.current_owner_id(),
                        board.self_sk.clone(),
                    )
                    .ok()?;
                    let topic_pages = Some(AuthorizedTopicPageListV1::new_with_authority(
                        section,
                        Vec::new(),
                        current_topic_page_size(),
                        &signer_sk,
                        authority.clone(),
                        now_ms(),
                    ));
                    Some((
                        auth_sec,
                        board.board_state.clone(),
                        topic_pages,
                        signer_sk,
                        authority,
                    ))
                })
            };
            if let Some((auth_sec, parent_state, topic_pages, signer_sk, authority)) = parent_info {
                if auth_sec.section.contract.is_some() {
                    if let Err(err) = create_section_board(
                        owner,
                        &auth_sec,
                        &parent_state,
                        topic_pages,
                        &signer_sk,
                        authority,
                    )
                    .await
                    {
                        dioxus::logger::tracing::warn!(
                            "section board re-PUT failed for {section}: {err}"
                        );
                        last_error = Some(err);
                    }
                }
            }
        }
        if let Err(err) = load_section_board(owner, section).await {
            last_error = Some(err);
        }
        for _ in 0..10 {
            crate::util::sleep(std::time::Duration::from_millis(200)).await;
            if SECTION_BOARDS
                .peek()
                .get(&contract_id)
                .map(|board| board.synced || board.ready)
                .unwrap_or(false)
            {
                return Ok(());
            }
        }
    }
    Err(match last_error {
        Some(err) => format!("the section board is not ready yet ({err})"),
        None => {
            "the section board is not ready yet (timed out waiting for Freenet node sync)"
                .to_string()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::check_section_contract_compatibility;
    use freenet_stdlib::prelude::ContractInstanceId;

    #[test]
    fn section_contract_compatibility_checks_match_mismatch_and_missing() {
        let expected = ContractInstanceId::new([1u8; 32]);
        let older = ContractInstanceId::new([2u8; 32]);

        assert!(check_section_contract_compatibility(Some(expected), expected).is_ok());

        let mismatch_err = check_section_contract_compatibility(Some(older), expected)
            .expect_err("mismatched contract id should fail fast");
        assert!(
            mismatch_err.contains("older incompatible board version"),
            "unexpected error: {mismatch_err}"
        );

        let missing_err = check_section_contract_compatibility(None, expected)
            .expect_err("missing contract id should fail fast");
        assert!(
            missing_err.contains("legacy board or group"),
            "unexpected error: {missing_err}"
        );
    }
}
