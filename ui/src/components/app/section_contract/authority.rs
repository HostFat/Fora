//! Compact section-page state and delta builders (`page == 0` and `page > 0`).

use super::*;
use fora_core::board_state::roles::AuthorityProof;
use fora_core::board_state::topics::{AuthorizedTopicEntryV1, AuthorizedTopicFlagV1, TopicFlagKind};

/// Resolve the `AuthorizedMember` records for `ids` plus their invite-chain
/// ancestors from both `parent.members` and loaded `member_contract` shards,
/// skipping any member already in `known`.
pub(super) fn collect_members_with_ancestors(
    owner: KeySetId,
    parent: &ChatBoardStateV1,
    ids: &HashSet<MemberId>,
    known: &HashSet<MemberId>,
) -> Vec<AuthorizedMember> {
    let owner_id = MemberId::from(&owner);
    let mut merged = parent.members.clone();
    crate::components::app::member_contract::apply_to_members(owner, parent, &mut merged);
    let by_id: HashMap<MemberId, AuthorizedMember> = merged
        .members
        .into_iter()
        .map(|m| (m.member.id(), m))
        .collect();

    let cfg = &parent.configuration.configuration;
    let mut added = Vec::new();
    let mut added_ids: HashSet<MemberId> = HashSet::new();
    let mut stack: Vec<MemberId> = ids.iter().copied().collect();

    while let Some(id) = stack.pop() {
        if id == owner_id || known.contains(&id) || !added_ids.insert(id) {
            continue;
        }
        let shard_entry = crate::components::app::member_contract::find_member_entry(owner, id);
        let local_self = crate::components::app::BOARDS
            .peek()
            .map
            .get(&owner)
            .and_then(|board| {
                board
                    .self_authorized_member
                    .as_ref()
                    .filter(|member| member.member.id() == id)
                    .map(|member| (member.clone(), board.invite_chain.clone()))
            });
        let gf_proof = crate::components::app::member_contract::grandfathered_proof_for(owner, id);
        let mut candidates = Vec::new();
        if let Some(member) = by_id.get(&id) {
            candidates.push(member.clone());
        }
        if let Some(ref entry) = shard_entry {
            candidates.push(entry.member.clone());
        }
        if let Some((ref member, _)) = local_self {
            candidates.push(member.clone());
        }
        if let Some(chosen) =
            crate::util::open_join::pick_best_member_record(owner, cfg, gf_proof.as_ref(), candidates)
        {
            if chosen.member.join_proof.is_none()
                && chosen.member.invited_by != owner_id
                && chosen.member.invited_by != id
            {
                stack.push(chosen.member.invited_by);
            }
            added.push(chosen);
        }
        if let Some(entry) = shard_entry {
            for ancestor in entry.invite_chain {
                let anc_id = ancestor.member.id();
                if anc_id != owner_id && !known.contains(&anc_id) && added_ids.insert(anc_id) {
                    added.push(ancestor);
                }
            }
        } else if let Some((_, chain)) = local_self {
            for ancestor in chain {
                let anc_id = ancestor.member.id();
                if anc_id != owner_id && !known.contains(&anc_id) && added_ids.insert(anc_id) {
                    added.push(ancestor);
                }
            }
        }
    }
    added
}

pub(super) fn relevant_roles(parent: &ChatBoardStateV1, ids: &HashSet<MemberId>) -> RolesDelta {
    let mut roles: Vec<AuthorizedRole> = Vec::new();
    let mut assignments: Vec<AuthorizedRoleAssignment> = Vec::new();
    let mut role_ids = HashSet::new();
    for id in ids {
        for role in parent.roles.active_roles_of(id) {
            role_ids.insert(role.id);
        }
        assignments.extend(
            parent
                .roles
                .assignments
                .iter()
                .filter(|assignment| assignment.assignment.member_id == *id)
                .cloned(),
        );
    }
    for entry in &parent.roles.roles {
        if role_ids.contains(&entry.role.id) {
            roles.push(entry.clone());
        }
    }
    RolesDelta { roles, assignments }
}

/// A token-joined member carries the join proof; the section page checks it
/// against the token record, so the token must travel with the member.
pub(super) fn relevant_invites_for_members(
    owner: KeySetId,
    parent: &ChatBoardStateV1,
    known_tokens: &HashSet<[u8; 16]>,
    members: &[AuthorizedMember],
) -> Vec<AuthorizedInviteToken> {
    let mut tokens = Vec::new();
    for member in members {
        let Some(proof) = member.member.join_proof.as_ref() else {
            continue;
        };
        if known_tokens.contains(&proof.token_id) {
            continue;
        }
        let token = parent
            .invites
            .tokens
            .iter()
            .find(|t| t.token.id == proof.token_id)
            .cloned()
            .or_else(|| {
                crate::components::app::member_contract::find_member_entry(owner, member.member.id())
                    .and_then(|entry| entry.invite_token)
            });
        if let Some(token) = token {
            if !tokens
                .iter()
                .any(|existing: &AuthorizedInviteToken| existing.token.id == token.token.id)
            {
                tokens.push(token);
            }
        }
    }
    tokens
}

pub(super) fn add_token_roles(
    parent: &ChatBoardStateV1,
    invites: &[AuthorizedInviteToken],
    roles: &mut RolesDelta,
) {
    for token in invites {
        if let Some(role) = parent
            .roles
            .roles
            .iter()
            .find(|role| role.role.id == token.token.role_id)
        {
            if !roles
                .roles
                .iter()
                .any(|existing| existing.role.id == role.role.id)
            {
                roles.roles.push(role.clone());
            }
        }
    }
}

/// Build an initialized, verified [`SectionPageStateV1`] for any page (`page == 0`
/// manifest or `page > 0` extra page).
#[allow(clippy::too_many_arguments)]
pub(super) fn build_initial_section_page(
    owner: KeySetId,
    section_id: SectionId,
    section_chain: Vec<SectionId>,
    allowed_roles: Vec<fora_core::board_state::roles::RoleId>,
    page: u32,
    page_size: u32,
    parent: &ChatBoardStateV1,
    topic_pages: Option<AuthorizedTopicPageListV1>,
    signer_sk: &ForaSigningKey,
    authority: Option<AuthorityProof>,
) -> Result<SectionPageStateV1, String> {
    let header = AuthorizedSectionPageHeaderV1::new_with_authority(
        SectionPageHeaderV1 {
            board: owner,
            section: section_id,
            section_chain,
            page,
            page_size,
            allowed_roles,
            created_at: now_ms(),
        },
        signer_sk,
        authority.clone(),
    );

    let owner_keys = parent
        .founding_owner_keys(&ChatBoardParametersV1 { owner })
        .ok()
        .or_else(|| crate::components::app::member_contract::owner_verifying_keys_for(owner))
        .or_else(|| (signer_sk.key_set_id() == owner).then(|| signer_sk.verifying_key()));

    let mut page_state = SectionPageStateV1 {
        owner_keys,
        header: Some(header),
        topic_pages: if page == 0 {
            fora_core::board_state::pages::TopicPageListV1(topic_pages)
        } else {
            Default::default()
        },
        ..Default::default()
    };

    if authority.is_some() {
        page_state.admin = parent.admin.clone();
    }
    if !parent.ownership.transfers.is_empty() {
        page_state.ownership = parent.ownership.clone();
        page_state.admin = parent.admin.clone();
        let transfer_ids = ownership_referenced_members(&parent.ownership);
        let authors =
            collect_members_with_ancestors(owner, parent, &transfer_ids, &HashSet::new());
        let invites = relevant_invites_for_members(owner, parent, &HashSet::new(), &authors);
        let mut roles = RolesDelta {
            roles: Vec::new(),
            assignments: Vec::new(),
        };
        add_token_roles(parent, &invites, &mut roles);
        page_state.authors = authors;
        page_state.invites = invites;
        page_state.roles = roles.roles;
    }
    page_state.sort();

    let params = SectionParametersV1 {
        owner,
        section: section_id,
        page,
    };
    page_state
        .verify(&params)
        .map_err(|error| format!("section page does not verify: {error}"))?;
    Ok(page_state)
}

fn collect_missing_admins(
    owner_id: MemberId,
    parent: &ChatBoardStateV1,
    page_state: &SectionPageStateV1,
    needed_admin_ids: &HashSet<MemberId>,
) -> Option<AdminsV1> {
    if needed_admin_ids.is_empty() {
        return None;
    }
    let missing_admins: Vec<_> = parent
        .admin
        .admins
        .iter()
        .filter(|a| {
            let id = a.admin.id();
            id != owner_id
                && needed_admin_ids.contains(&id)
                && !page_state
                    .admin
                    .admins
                    .iter()
                    .any(|known| known.admin.id() == id && known.admin.generation >= a.admin.generation)
        })
        .cloned()
        .collect();
    if missing_admins.is_empty() {
        None
    } else {
        Some(AdminsV1 {
            admins: missing_admins,
            revoked: Vec::new(),
        })
    }
}

/// Build a compact [`SectionPageDeltaV1`] for any page (`page == 0` or `page > 0`)
/// from topic entries, flags (page 0 only), and topic_pages (page 0 only),
/// attaching only the minimal author/invite/role/admin records missing from `page_state`.
pub(super) fn build_compact_page_delta(
    owner: KeySetId,
    parent: Option<&ChatBoardStateV1>,
    page_state: &SectionPageStateV1,
    entries: Vec<AuthorizedTopicEntryV1>,
    flags: Vec<AuthorizedTopicFlagV1>,
    topic_pages: Option<AuthorizedTopicPageListV1>,
) -> SectionPageDeltaV1 {
    let owner_id = MemberId::from(&owner);
    let owner_keys = if page_state.owner_keys.is_none() {
        parent
            .and_then(|p| p.founding_owner_keys(&ChatBoardParametersV1 { owner }).ok())
            .or_else(|| crate::components::app::member_contract::owner_verifying_keys_for(owner))
    } else {
        None
    };
    let mut needed_admin_ids: HashSet<MemberId> = HashSet::new();

    if let Some(list) = &topic_pages {
        if list.signer != owner_id {
            needed_admin_ids.insert(list.signer);
        }
    }
    for flag in &flags {
        if let Some(signer) = flag.signer {
            if signer != owner_id {
                needed_admin_ids.insert(signer);
            }
        }
        if let Some(auth) = flag.authority.as_deref() {
            if let Some(admin) = &auth.admin {
                needed_admin_ids.insert(admin.admin.id());
            }
            if let Some(grant) = &auth.grant {
                if let Some(signer) = grant.role.signer {
                    if signer != owner_id {
                        needed_admin_ids.insert(signer);
                    }
                }
                if let Some(signer) = grant.assignment.signer {
                    if signer != owner_id {
                        needed_admin_ids.insert(signer);
                    }
                }
            }
        }
        for sec in &flag.flag.destination_sections {
            if let Some(signer) = sec.signer {
                if signer != owner_id {
                    needed_admin_ids.insert(signer);
                }
            }
        }
    }

    if page_state.is_sealed() {
        let mut delta = SectionPageDeltaV1 {
            owner_keys,
            topic_pages,
            flags,
            entry_edits: entries,
            ..Default::default()
        };
        if let Some(parent) = parent {
            if parent.ownership != page_state.ownership && !parent.ownership.is_empty() {
                delta.ownership = Some(parent.ownership.clone());
                let transfer_ids = ownership_referenced_members(&parent.ownership);
                let known_authors: HashSet<MemberId> = page_state
                    .authors
                    .iter()
                    .map(|m| m.member.id())
                    .collect();
                let authors =
                    collect_members_with_ancestors(owner, parent, &transfer_ids, &known_authors);
                let known_tokens: HashSet<[u8; 16]> =
                    page_state.invites.iter().map(|t| t.token.id).collect();
                let invites = relevant_invites_for_members(owner, parent, &known_tokens, &authors);
                delta.authors = authors;
                delta.invites = invites;
                needed_admin_ids.extend(transfer_ids);
            }
            delta.admin = collect_missing_admins(owner_id, parent, page_state, &needed_admin_ids);
        }
        return delta;
    }

    let mut author_ids: HashSet<MemberId> = entries
        .iter()
        .map(|entry| entry.entry.author)
        .collect();
    for flag in &flags {
        if flag.flag.kind == TopicFlagKind::Part && flag.proof.is_none() {
            if let Some(signer) = flag.signer {
                author_ids.insert(signer);
            }
        }
    }
    author_ids.remove(&owner_id);

    let mut author_keys = std::collections::BTreeMap::new();
    for entry in &entries {
        if !page_state.author_keys.contains_key(&entry.entry.author) {
            if let Some(vk) = &entry.signer_key {
                author_keys.insert(entry.entry.author, vk.clone());
            }
        }
    }

    let mut delta = SectionPageDeltaV1 {
        owner_keys,
        topic_pages,
        flags,
        entries,
        author_keys,
        ..Default::default()
    };
    let Some(parent) = parent else {
        return delta;
    };

    if parent.ownership != page_state.ownership && !parent.ownership.is_empty() {
        delta.ownership = Some(parent.ownership.clone());
        let transfer_ids = ownership_referenced_members(&parent.ownership);
        author_ids.extend(transfer_ids.iter().copied());
        needed_admin_ids.extend(transfer_ids);
    }

    let known_authors: HashSet<MemberId> = page_state
        .authors
        .iter()
        .map(|m| m.member.id())
        .collect();
    let authors = if author_ids.is_empty() {
        Vec::new()
    } else {
        collect_members_with_ancestors(owner, parent, &author_ids, &known_authors)
    };
    let known_tokens: HashSet<[u8; 16]> = page_state.invites.iter().map(|t| t.token.id).collect();
    let invites = relevant_invites_for_members(owner, parent, &known_tokens, &authors);

    let needs_roles = page_state
        .header
        .as_ref()
        .is_some_and(|h| !h.header.allowed_roles.is_empty());
    let mut roles = if needs_roles && !author_ids.is_empty() {
        relevant_roles(parent, &author_ids)
    } else {
        RolesDelta {
            roles: Vec::new(),
            assignments: Vec::new(),
        }
    };
    add_token_roles(parent, &invites, &mut roles);

    let new_roles: Vec<_> = roles
        .roles
        .into_iter()
        .filter(|role| {
            !page_state.roles.iter().any(|known| {
                known.role.id == role.role.id
                    && known.role.generation == role.role.generation
                    && known.role.deleted == role.role.deleted
            })
        })
        .collect();
    let new_assignments: Vec<_> = roles
        .assignments
        .into_iter()
        .filter(|assignment| {
            !page_state.role_assignments.iter().any(|known| {
                known.assignment.role_id == assignment.assignment.role_id
                    && known.assignment.member_id == assignment.assignment.member_id
                    && known.assignment.generation == assignment.assignment.generation
                    && known.assignment.revoked == assignment.assignment.revoked
            })
        })
        .collect();

    for token in &invites {
        if let Some(signer) = token.signer {
            if signer != owner_id {
                needed_admin_ids.insert(signer);
            }
        }
    }
    for role in &new_roles {
        if let Some(signer) = role.signer {
            if signer != owner_id {
                needed_admin_ids.insert(signer);
            }
        }
    }
    for assignment in &new_assignments {
        if let Some(signer) = assignment.signer {
            if signer != owner_id {
                needed_admin_ids.insert(signer);
            }
        }
    }

    let has_open_join_author = authors
        .iter()
        .any(|m| m.member.invited_by == m.member.id() && m.member.open_join.is_some());
    let needs_board_config = (has_open_join_author
        || parent.configuration.configuration.open_join_enabled
        || !parent
            .configuration
            .configuration
            .open_join_grandfathered_roots
            .is_empty())
        && page_state.board_config.as_ref().is_none_or(|cur| {
            cur.configuration.configuration_version
                < parent.configuration.configuration.configuration_version
        });

    for m in authors.iter().chain(page_state.authors.iter()) {
        if m.member.invited_by == m.member.id()
            && m.member.join_proof.is_none()
            && m.member.open_join.is_some()
        {
            if let Some(proof) =
                crate::components::app::member_contract::grandfathered_proof_for(
                    owner,
                    m.member.id(),
                )
            {
                delta.grandfathered_proofs.insert(m.member.id(), proof);
            }
        }
    }

    // Never upgrade `board_config` on an unsealed section page if doing so
    // would retroactively invalidate an existing open-join author already in
    // `page_state.authors` (which would fail `SectionPageStateV1::verify()` on
    // peers and break sync for the whole section page).
    let existing_authors_compatible_with_new_cfg = page_state.authors.iter().all(|m| {
        if m.member.invited_by != m.member.id() || m.member.join_proof.is_some() {
            return true;
        }
        let Some(cred) = &m.member.open_join else {
            return true;
        };
        let mid = m.member.id();
        let proof = delta
            .grandfathered_proofs
            .get(&mid)
            .or_else(|| page_state.grandfathered_proofs.get(&mid));
        cred.verify_open_join_admission(
            &owner,
            &mid,
            &parent.configuration.configuration,
            proof,
        )
        .is_ok()
    });
    let safe_to_push_board_config =
        needs_board_config && (page_state.board_config.is_none() || existing_authors_compatible_with_new_cfg);

    delta.admin = collect_missing_admins(owner_id, parent, page_state, &needed_admin_ids);
    delta.authors = authors;
    delta.invites = invites;
    if safe_to_push_board_config {
        delta.board_config = Some(parent.configuration.clone());
    }
    delta.roles = new_roles;
    delta.role_assignments = new_assignments;
    delta
}
