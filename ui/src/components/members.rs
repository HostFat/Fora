use fora_core::sort::CompactSort;
use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::sync_info::SYNC_INFO;
use crate::components::app::{
    mark_needs_sync, BOARDS, CURRENT_BOARD, MEMBER_INFO_MODAL,
};
use crate::components::icons::{BackHomeIcons, Ld, StarFilledIcon};
use crate::i18n::{t, tf};
use crate::util::ecies::unseal_bytes_with_secrets;
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArrowDownAZ, LdArrowUpZA, LdAward, LdBan, LdCheck, LdCopy, LdCrown, LdEllipsisVertical,
    LdFilter, LdGlobe, LdInfo, LdKeyRound, LdMail, LdMessageSquare, LdStar, LdTag, LdUserCheck,
    LdUserPlus, LdUsers, LdX,
};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use fora_core::board_state::identity::IdentityExport;
use fora_core::board_state::member::MembersV1;
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub mod invite_member_modal;
pub mod member_info_modal;
use self::invite_member_modal::InviteMemberModal;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Invitation {
    pub board: KeySetId,
    pub invitee_signing_key: ForaSigningKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invitee: Option<AuthorizedMember>,
}

impl Invitation {
    /// Encode as base58 string
    pub fn to_encoded_string(&self) -> String {
        let mut data = Vec::new();
        ciborium::ser::into_writer(self, &mut data).expect("Serialization should not fail");
        bs58::encode(data).into_string()
    }

    /// Decode from base58 string
    pub fn from_encoded_string(s: &str) -> Result<Self, String> {
        let decoded = bs58::decode(s)
            .into_vec()
            .map_err(|e| format!("Base58 decode error: {}", e))?;
        fora_core::cbor_de::decode_slice(&decoded[..]).map_err(|e| format!("Deserialization error: {}", e))
    }
}

struct MemberDisplay {
    nickname: String,
    is_owner: bool,
    is_admin: bool,
    is_self: bool,
    invited_you: bool,
    sponsored_you: bool,
    invited_by_you: bool,
    in_your_network: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum MemberTag {
    Owner,
    Admin,
    SelfUser,
    InvitedByYou,
    InYourNetwork,
    InvitedYou,
    InYourInviteChain,
}

impl MemberTag {
    fn tooltip(self) -> String {
        match self {
            MemberTag::Owner => t("Forum Owner"),
            MemberTag::Admin => t("Admin"),
            MemberTag::SelfUser => t("You"),
            MemberTag::InvitedByYou => t("Invited by You"),
            MemberTag::InYourNetwork => t("In Your Network"),
            MemberTag::InvitedYou => t("Invited You"),
            MemberTag::InYourInviteChain => t("In Your Invite Chain"),
        }
    }
}

#[derive(Clone, PartialEq)]
struct MemberRow {
    nickname: String,
    tags: Vec<MemberTag>,
    member_id: MemberId,
    is_owner: bool,
    is_deactivated: bool,
    is_self: bool,
    can_ban: bool,
    assigned_roles: Vec<fora_core::board_state::roles::RoleId>,
    mail_address: Option<String>,
}

fn member_display_tags(member: &MemberDisplay) -> Vec<MemberTag> {
    let mut tags: Vec<MemberTag> = Vec::new();

    if member.is_owner {
        tags.push(MemberTag::Owner);
    } else if member.is_admin {
        tags.push(MemberTag::Admin);
    }
    if member.is_self {
        tags.push(MemberTag::SelfUser);
    }
    if member.invited_by_you {
        tags.push(MemberTag::InvitedByYou);
    } else if member.in_your_network {
        tags.push(MemberTag::InYourNetwork);
    }
    if member.invited_you {
        tags.push(MemberTag::InvitedYou);
    } else if member.sponsored_you {
        tags.push(MemberTag::InYourInviteChain);
    }

    tags
}

/// Order member IDs by DFS pre-order traversal of the invite tree.
/// Owner is the root; within siblings, order matches `members.members`
/// (sorted by MemberId after CRDT convergence).
/// Members with broken invite chains are appended at the end.
fn invite_tree_order(owner_id: MemberId, members: &MembersV1) -> Vec<MemberId> {
    let mut children_of: HashMap<MemberId, Vec<MemberId>> = HashMap::new();
    for member in members.members.iter() {
        children_of
            .entry(member.member.invited_by)
            .or_default()
            .push(member.member.id());
    }

    let mut ordered = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![owner_id];
    while let Some(current) = stack.pop() {
        if !visited.insert(current) {
            continue;
        }
        ordered.push(current);
        if let Some(kids) = children_of.get(&current) {
            for &kid in kids.iter().rev() {
                stack.push(kid);
            }
        }
    }

    // Append any members not reachable from the owner (orphaned invite chains)
    for member in members.members.iter() {
        let id = member.member.id();
        if !visited.contains(&id) {
            ordered.push(id);
        }
    }

    ordered
}

const FAVORITES_STORAGE_KEY: &str = "fora_member_favorites_v1";

fn load_favorites() -> HashMap<String, HashSet<String>> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(FAVORITES_STORAGE_KEY).ok().flatten())
    else {
        return HashMap::new();
    };
    freenet_stdlib::prelude::serde_json::from_str(&raw).unwrap_or_default()
}

fn save_favorites(map: &HashMap<String, HashSet<String>>) {
    if let Ok(json) = freenet_stdlib::prelude::serde_json::to_string(map) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(FAVORITES_STORAGE_KEY, &json);
        }
    }
}

static MEMBER_FAVORITES: GlobalSignal<HashMap<String, HashSet<String>>> =
    Global::new(load_favorites);
static FAVORITES_LOADED: GlobalSignal<bool> = Global::new(|| cfg!(feature = "no-sync"));
static FAVORITES_DIRTY: GlobalSignal<bool> = Global::new(|| false);

#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub fn is_favorites_loaded() -> bool {
    *FAVORITES_LOADED.peek()
}

fn schedule_persist_favorites() {
    if !*FAVORITES_LOADED.peek() {
        *FAVORITES_DIRTY.write() = true;
        return;
    }
    let snapshot = MEMBER_FAVORITES.peek().clone();
    if let Ok(bytes) = freenet_stdlib::prelude::serde_json::to_vec(&snapshot) {
        crate::util::safe_spawn_local(async move {
            crate::components::app::chat_delegate::store_auxiliary_key(
                crate::components::app::chat_delegate::MEMBER_FAVORITES_STORAGE_KEY,
                bytes,
            )
            .await;
        });
    }
}

/// Apply persisted favorite members restored from the chat delegate (survives
/// reloads inside Freenet's sandboxed iframe where localStorage is unavailable).
#[cfg_attr(feature = "no-sync", allow(dead_code))]
pub fn apply_persisted_favorites(raw: Option<Vec<u8>>) {
    if *FAVORITES_LOADED.peek() {
        return;
    }
    let loaded: HashMap<String, HashSet<String>> = raw
        .and_then(|bytes| freenet_stdlib::prelude::serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let had_dirty = *FAVORITES_DIRTY.peek();
    MEMBER_FAVORITES.with_mut(|map| {
        for (board_id, ids) in loaded {
            let entry = map.entry(board_id).or_default();
            for id in ids {
                entry.insert(id);
            }
        }
        save_favorites(map);
    });
    *FAVORITES_LOADED.write() = true;
    *FAVORITES_DIRTY.write() = false;
    if had_dirty {
        schedule_persist_favorites();
    }
}

fn toggle_favorite(board_id: &str, member_id: MemberId) -> bool {
    let id_str = member_id.to_string();
    let mut added = false;
    MEMBER_FAVORITES.with_mut(|map| {
        let entry = map.entry(board_id.to_string()).or_default();
        if entry.contains(&id_str) {
            entry.remove(&id_str);
            added = false;
        } else {
            entry.insert(id_str);
            added = true;
        }
        save_favorites(map);
    });
    schedule_persist_favorites();
    added
}

fn set_favorites_batch(board_id: &str, member_ids: &[MemberId], add: bool) {
    MEMBER_FAVORITES.with_mut(|map| {
        let entry = map.entry(board_id.to_string()).or_default();
        for mid in member_ids {
            let id_str = mid.to_string();
            if add {
                entry.insert(id_str);
            } else {
                entry.remove(&id_str);
            }
        }
        save_favorites(map);
    });
    schedule_persist_favorites();
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BulkRoleChoice {
    Unchecked,
    Checked,
    Mixed(usize, usize),
}

fn bump_hold_seq(mut sig: Signal<u64>) -> u64 {
    let next = sig.peek().wrapping_add(1);
    sig.set(next);
    next
}

#[component]
pub fn MembersView() -> Element {
    let mut invite_modal_active = use_signal(|| false);
    let mut search_query = use_signal(String::new);
    let mut role_filter = use_signal(|| None::<fora_core::board_state::roles::RoleId>);
    let mut favorites_only = use_signal(|| false);
    let mut sort_name_asc = use_signal(|| true);

    // Selection state (persists across searches; Owner and self are never selectable)
    let mut selected_members = use_signal(HashSet::<MemberId>::new);
    // True when entered via long-press so all members stay visible with checkboxes
    let mut browse_selection_mode = use_signal(|| false);

    // Per-row ⋮ dropdown, top search-bar ⋮ dropdown, and role filter popover
    let mut open_row_menu = use_signal(|| None::<MemberId>);
    let mut top_menu_open = use_signal(|| false);
    let mut role_menu_open = use_signal(|| false);

    // Long-press state for activating browse selection mode
    let hold_seq = use_signal(|| 0u64);
    let mut hold_start_y = use_signal(|| 0.0f64);
    let mut suppress_next_click = use_signal(|| false);

    // Roles modal (used for both single-member and multi-member role editing)
    let mut roles_modal_targets = use_signal(Vec::<MemberId>::new);
    let mut roles_modal_choices =
        use_signal(HashMap::<fora_core::board_state::roles::RoleId, BulkRoleChoice>::new);
    let mut roles_modal_title = use_signal(String::new);

    // Ban modal (single-member or bulk ban with duration selector)
    let mut ban_modal_targets = use_signal(Vec::<MemberId>::new);
    let mut ban_modal_single_name = use_signal(|| None::<String>);
    let mut ban_duration_days = use_signal(|| 0i64);
    let mut ban_busy = use_signal(|| false);

    // Group DM compose modal (for 2+ selected members)
    let mut dm_modal_targets = use_signal(Vec::<(MemberId, String)>::new);
    let mut dm_draft = use_signal(String::new);
    let mut dm_sending = use_signal(|| false);
    let mut tracked_board = use_signal(|| CURRENT_BOARD.peek().owner_key);

    // Load all member and profile shard buckets lazily when the Members list is open,
    // and reset per-board filter, selection, and modal state when switching boards.
    use_effect(move || {
        let current = CURRENT_BOARD.read().owner_key;
        if *tracked_board.peek() != current {
            tracked_board.set(current);
            role_filter.set(None);
            selected_members.write().clear();
            browse_selection_mode.set(false);
            search_query.set(String::new());
            ban_modal_targets.set(Vec::new());
            dm_modal_targets.set(Vec::new());
            roles_modal_targets.set(Vec::new());
            open_row_menu.set(None);
            top_menu_open.set(false);
            role_menu_open.set(false);
        }
        if let Some(owner) = current {
            crate::util::safe_spawn_local(async move {
                crate::components::app::member_contract::load_all_member_shards(owner).await;
                crate::components::app::profile_contract::load_all_profile_shards(owner).await;
            });
        }
    });

    let members = use_memo(move || {
        let board_owner = CURRENT_BOARD.read().owner_key?;

        let boards_read = BOARDS.read();
        let board_data = boards_read
            .map
            .get(&board_owner)?
            .clone()
            .with_merged_topics();
        let board_state = board_data.board_state.clone();
        let self_member_id: MemberId = board_data.self_sk.verifying_key().into();
        let owner_id: MemberId = board_state.ownership.current_owner(
            &fora_core::board_state::ChatBoardParametersV1 { owner: board_owner },
        );

        let member_info = &board_state.member_info;
        let members = &board_state.members;
        let viewing_as_member = crate::components::app::view_as_member();

        let params = ChatBoardParametersV1 { owner: board_owner };

        let mut ordered_ids = invite_tree_order(owner_id, members);

        // Build sets/maps once (O(N)) instead of rescanning the member list per row.
        let admin_ids: HashSet<MemberId> = board_state
            .admin
            .admins
            .iter()
            .map(|a| a.admin.id())
            .collect();

        // Ensure active admins and any publicly designated split-owner profile
        // always appear in the Members list even if their `member-contract`
        // shard has not synced yet.
        {
            let mut seen: HashSet<MemberId> = ordered_ids.iter().copied().collect();
            if let Some(owner_profile) = board_state.public_owner_display_member() {
                if seen.insert(owner_profile) {
                    ordered_ids.push(owner_profile);
                }
            }
            let mut missing_admins: Vec<MemberId> = admin_ids
                .iter()
                .copied()
                .filter(|id| !seen.contains(id))
                .collect();
            missing_admins.sort();
            for admin_id in missing_admins {
                if seen.insert(admin_id) {
                    ordered_ids.push(admin_id);
                }
            }
        }
        let member_info_ids: HashSet<MemberId> = member_info
            .member_info
            .iter()
            .map(|mi| mi.member_info.member_id)
            .collect();
        let member_ids_set: HashSet<MemberId> = members
            .members
            .iter()
            .map(|m| m.member.id())
            .collect();
        let banned_ids: HashSet<MemberId> = board_state
            .bans
            .0
            .iter()
            .map(|b| b.ban.banned_user)
            .collect();

        let sponsor_ids: HashSet<MemberId> = members
            .members
            .iter()
            .find(|m| m.member.id() == self_member_id)
            .and_then(|self_member| members.get_invite_chain(self_member, &board_state, &params).ok())
            .map(|chain| chain.into_iter().map(|m| m.member.id()).collect())
            .unwrap_or_default();

        let mut direct_invitees: HashSet<MemberId> = HashSet::new();
        let mut children_by_inviter: HashMap<MemberId, Vec<MemberId>> = HashMap::new();
        for m in &members.members {
            let mid = m.member.id();
            let inviter = m.member.invited_by;
            if inviter == self_member_id && mid != self_member_id {
                direct_invitees.insert(mid);
            }
            if inviter != mid {
                children_by_inviter.entry(inviter).or_default().push(mid);
            }
        }
        let mut network_ids: HashSet<MemberId> = HashSet::new();
        for &inviter in &direct_invitees {
            if let Some(children) = children_by_inviter.get(&inviter) {
                network_ids.extend(children.iter().copied());
            }
        }
        let mut downstream_ids: HashSet<MemberId> = HashSet::new();
        let mut stack: Vec<MemberId> = vec![self_member_id];
        let mut visited: HashSet<MemberId> = HashSet::from([self_member_id]);
        while let Some(node) = stack.pop() {
            if let Some(children) = children_by_inviter.get(&node) {
                for &child in children {
                    if visited.insert(child) {
                        downstream_ids.insert(child);
                        stack.push(child);
                    }
                }
            }
        }

        let mut roles_by_member: HashMap<MemberId, Vec<fora_core::board_state::roles::RoleId>> =
            HashMap::new();
        for role in board_state.roles.roles.iter().filter(|r| !r.role.deleted) {
            let rid = role.role.id;
            for mid in board_state.roles.members_of_role(&rid) {
                roles_by_member.entry(mid).or_default().push(rid);
            }
        }

        let viewer_is_owner =
            !viewing_as_member && !board_data.spectator && board_data.is_active_owner();
        let viewer_is_admin =
            !viewing_as_member && !board_data.spectator && admin_ids.contains(&self_member_id);

        // Build display list in tree order
        let mut all_members = Vec::new();
        for &member_id in &ordered_ids {
            let is_owner = member_id == owner_id;
            let is_admin = admin_ids.contains(&member_id);
            let is_deactivated = board_state.ownership.is_deactivated_now(&member_id);

            // On boards created with a separate profile key, the founding
            // owner key is an administrative root key (not a human profile in
            // `members` or `member_info`). Keep it as the invite-tree root for
            // traversal, but do not render a phantom "Unknown" row for it.
            if is_owner
                && member_id != self_member_id
                && !member_info_ids.contains(&member_id)
                && !member_ids_set.contains(&member_id)
            {
                continue;
            }

            let nickname = board_data
                .display_nickname(member_id)
                .unwrap_or_else(|| t("Unknown"));

            let effective_is_owner = board_data.is_public_owner_member(member_id);

            let member_display = MemberDisplay {
                nickname,
                is_owner: effective_is_owner,
                is_admin,
                is_self: member_id == self_member_id,
                invited_you: members.is_inviter_of(member_id, self_member_id, &params),
                sponsored_you: !effective_is_owner && sponsor_ids.contains(&member_id),
                invited_by_you: !effective_is_owner && direct_invitees.contains(&member_id),
                in_your_network: !effective_is_owner && network_ids.contains(&member_id),
            };

            let target_is_downstream = !effective_is_owner
                && member_id != self_member_id
                && downstream_ids.contains(&member_id);
            let already_banned = banned_ids.contains(&member_id);
            let can_ban = !board_data.spectator
                && !effective_is_owner
                && member_id != self_member_id
                && !already_banned
                && (viewer_is_owner || viewer_is_admin || target_is_downstream);
            let assigned_roles = roles_by_member.remove(&member_id).unwrap_or_default();

            let tags = member_display_tags(&member_display);
            all_members.push(MemberRow {
                nickname: member_display.nickname,
                tags,
                member_id,
                is_owner: effective_is_owner,
                is_deactivated,
                is_self: member_id == self_member_id,
                can_ban,
                assigned_roles,
                mail_address: board_data.mail_address_for(member_id),
            });
        }
        // Keep the current member at the top; the stable sort preserves the
        // invite-tree order for everyone else.
        all_members.compact_sort_by_key(|row| !row.is_self);

        Some(all_members)
    })()
    .unwrap_or_default();

    // Identities that retired their key and are no longer on the member list.
    let retired_identities = use_memo(move || {
        let board_owner = CURRENT_BOARD.read().owner_key?;
        let boards_read = BOARDS.read();
        let board_data = boards_read
            .map
            .get(&board_owner)?
            .clone()
            .with_merged_topics();
        let board_state = &board_data.board_state;
        let member_ids: HashSet<MemberId> = board_state
            .members
            .members
            .iter()
            .map(|member| member.member.id())
            .collect();
        let names: Vec<(String, MemberId)> = board_state
            .ownership
            .deactivations
            .iter()
            .map(|entry| entry.deactivation.member)
            .filter(|id| !member_ids.contains(id))
            .map(|id| {
                let name = board_data
                    .display_nickname(id)
                    .unwrap_or_else(|| format!("{id}"));
                (name, id)
            })
            .collect();
        Some(names)
    })()
    .unwrap_or_default();

    let handle_member_click = move |member_id| {
        MEMBER_INFO_MODAL.with_mut(|signal| {
            signal.member = Some(member_id);
        });
    };

    // Don't show members panel if no board is selected
    let has_board = CURRENT_BOARD.read().owner_key.is_some();
    if !has_board {
        return rsx! {};
    }

    let viewing_as_member = crate::components::app::view_as_member();
    let (
        viewer_can_assign_roles,
        viewer_is_owner,
        personal_invites_enabled,
        board_roles,
        viewer_is_spectator,
    ) = {
        CURRENT_BOARD
            .read()
            .owner_key
            .and_then(|key| {
                BOARDS.read().map.get(&key).map(|board_data| {
                    let self_id = MemberId::from(&board_data.self_sk.verifying_key());
                    let is_owner = !viewing_as_member
                        && !board_data.spectator
                        && board_data.is_active_owner();
                    let can_assign = !viewing_as_member
                        && !board_data.spectator
                        && (is_owner
                            || crate::board_data::can_manage_access(&board_data.board_state, self_id));
                    let personal_invites = !board_data.spectator
                        && board_data.can_participate().is_ok()
                        && board_data
                            .board_state
                            .configuration
                            .configuration
                            .personal_invites_enabled;
                    let roles: Vec<(fora_core::board_state::roles::RoleId, String)> = board_data
                        .board_state
                        .roles
                        .roles
                        .iter()
                        .filter(|r| !r.role.deleted)
                        .map(|r| (r.role.id, r.role.name.clone()))
                        .collect();
                    (can_assign, is_owner, personal_invites, roles, board_data.spectator)
                })
            })
            .unwrap_or((false, false, false, Vec::new(), false))
    };

    let back_board_id = CURRENT_BOARD
        .read()
        .owner_key
        .map(|key| bs58::encode(key.as_bytes()).into_string())
        .unwrap_or_default();

    // Per-board favorites (never includes Owner or self).
    let board_favorites: HashSet<String> = MEMBER_FAVORITES
        .read()
        .get(&back_board_id)
        .cloned()
        .unwrap_or_default();
    let favorites_count = members
        .iter()
        .filter(|r| !r.is_owner && !r.is_self && board_favorites.contains(&r.member_id.to_string()))
        .count();
    let active_role_filter = *role_filter.read();
    let only_favorites = *favorites_only.read();

    // Keep selected set pruned to currently existing, selectable members (never Owner or self).
    let selectable_ids: HashSet<MemberId> = members
        .iter()
        .filter(|row| !row.is_owner && !row.is_self)
        .map(|row| row.member_id)
        .collect();
    let current_selected_set: HashSet<MemberId> = selected_members
        .read()
        .iter()
        .copied()
        .filter(|id| selectable_ids.contains(id))
        .collect();
    let selected_rows: Vec<MemberRow> = members
        .iter()
        .filter(|row| current_selected_set.contains(&row.member_id))
        .cloned()
        .collect();
    let selected_count = selected_rows.len();
    let has_selection = selected_count > 0;
    let in_browse_mode = *browse_selection_mode.read();
    let show_master_checkbox = has_selection || in_browse_mode;

    let query_raw = search_query.read().clone();
    let query = query_raw.trim().to_lowercase();
    let has_query = !query.is_empty();
    let show_row_checkboxes = has_query || has_selection || in_browse_mode;

    // Visibility rules (works together with Role and Favorites filters):
    // - Role / Favorites filters always apply first.
    // - Searching: show matching members (with checkboxes on selectable members).
    // - Long-press browse selection mode (search empty): show ALL matching-filter members (none hidden).
    // - Search-accumulated selection (search empty, not browse mode): show ONLY selected members.
    // - Normal mode (search empty, no selection): show ALL matching-filter members, no checkboxes.
    let mut filtered_members: Vec<(MemberRow, String)> = members
        .iter()
        .filter(|row| {
            if let Some(rid) = active_role_filter {
                if !row.assigned_roles.contains(&rid) {
                    return false;
                }
            }
            if only_favorites
                && (row.is_owner || row.is_self || !board_favorites.contains(&row.member_id.to_string())) {
                    return false;
                }
            true
        })
        .filter_map(|row| {
            let full_id = row.member_id.to_string();
            let short_formatted = crate::util::format_short_member_id(&full_id);
            if has_query {
                let name_match = row.nickname.to_lowercase().contains(&query);
                let id_match = full_id.to_lowercase().contains(&query);
                if name_match || id_match {
                    let id_display = if id_match && !name_match {
                        full_id
                    } else {
                        short_formatted
                    };
                    Some((row.clone(), id_display))
                } else {
                    None
                }
            } else if has_selection && !in_browse_mode {
                if current_selected_set.contains(&row.member_id) {
                    Some((row.clone(), short_formatted))
                } else {
                    None
                }
            } else {
                Some((row.clone(), short_formatted))
            }
        })
        .collect();
    let name_asc = *sort_name_asc.read();
    filtered_members.compact_sort_by(|(a, _), (b, _)| {
        let ord = a
            .nickname
            .to_lowercase()
            .cmp(&b.nickname.to_lowercase())
            .then_with(|| a.member_id.to_string().cmp(&b.member_id.to_string()));
        if name_asc { ord } else { ord.reverse() }
    });

    // Helper closure builder for opening the Roles modal for one or more members.
    let all_members_for_roles = members.clone();
    let board_roles_for_modal = board_roles.clone();
    let open_roles_modal = move |targets: Vec<MemberId>, title: String| {
        let mut choices = HashMap::new();
        let total = targets.len();
        for (rid, _) in board_roles_for_modal.iter() {
            let have_count = targets
                .iter()
                .filter(|tid| {
                    all_members_for_roles
                        .iter()
                        .find(|r| r.member_id == **tid)
                        .is_some_and(|r| r.assigned_roles.contains(rid))
                })
                .count();
            let choice = if have_count == 0 {
                BulkRoleChoice::Unchecked
            } else if have_count == total {
                BulkRoleChoice::Checked
            } else {
                BulkRoleChoice::Mixed(have_count, total)
            };
            choices.insert(*rid, choice);
        }
        roles_modal_targets.set(targets);
        roles_modal_choices.set(choices);
        roles_modal_title.set(title);
    };

    // Precompute top selection ⋮ menu capabilities
    let single_selected = if selected_rows.len() == 1 {
        selected_rows.first().cloned()
    } else {
        None
    };
    let all_selected_are_favorites = !selected_rows.is_empty()
        && selected_rows
            .iter()
            .all(|r| board_favorites.contains(&r.member_id.to_string()));
    let selected_ids_for_fav: Vec<MemberId> = selected_rows.iter().map(|r| r.member_id).collect();
    let fav_board_id_top = back_board_id.clone();
    let fav_board_id_rows = back_board_id.clone();
    let top_can_assign_roles =
        viewer_can_assign_roles && !board_roles.is_empty() && !selected_rows.is_empty();
    let bannable_selected_ids: Vec<MemberId> = selected_rows
        .iter()
        .filter(|r| r.can_ban)
        .map(|r| r.member_id)
        .collect();
    let top_can_ban = !bannable_selected_ids.is_empty();
    let copy_selected_payload: String = selected_rows
        .iter()
        .map(|r| format!("{},{}", r.nickname, r.member_id))
        .collect::<Vec<_>>()
        .join("\n");
    let dm_selected_list: Vec<(MemberId, String)> = selected_rows
        .iter()
        .map(|r| (r.member_id, r.nickname.clone()))
        .collect();
    let role_selected_ids: Vec<MemberId> = selected_rows.iter().map(|r| r.member_id).collect();
    let all_members_for_apply = members.clone();
    let visible_selectable_ids: Vec<MemberId> = filtered_members
        .iter()
        .filter(|(r, _)| !r.is_owner && !r.is_self)
        .map(|(r, _)| r.member_id)
        .collect();
    let all_visible_selected = !visible_selectable_ids.is_empty()
        && visible_selectable_ids
            .iter()
            .all(|id| current_selected_set.contains(id));

    let width_class = crate::components::app::READING_WIDTH.read().container_class();

    rsx! {
        div { class: "flex-1 flex flex-col bg-bg overflow-hidden",
            // Header with back-to-board, Members title & Personal invite
            div { class: "border-b border-border flex-shrink-0",
                div { class: "{width_class} py-3 flex flex-wrap items-center justify-between gap-2",
                div { class: "flex flex-wrap items-center gap-2",
                    button {
                        r#type: "button",
                        class: "md:hidden inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-surface hover:bg-surface-hover border border-border text-accent text-xs sm:text-sm font-medium transition-colors",
                        title: t("Back to forum"),
                        aria_label: t("Back to forum"),
                        onclick: move |_| {
                            let target = format!("/forum/{back_board_id}");
                            if let Some(window) = web_sys::window() {
                                let _ = window.location().set_hash(&target);
                            }
                        },
                        BackHomeIcons { size: 14 }
                        span { {t("Forum")} }
                    }
                    h2 { class: "text-lg font-semibold text-text flex items-center gap-1.5",
                        Ld { icon: LdUsers, size: 18, class: "text-accent" }
                        span { {t("Members")} }
                    }
                }
                if personal_invites_enabled {
                    div { class: "flex gap-2",
                        button {
                            r#type: "button",
                            class: "flex items-center gap-2 px-3 py-1.5 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors",
                            onclick: move |_| invite_modal_active.set(true),
                            Ld { icon: LdUserPlus, size: 14 }
                            span { {t("Personal invite")} }
                        }
                    }
                }
                }
            }

            // Member search bar: [selection checkbox] [A-Z sort] [Search input] [Role filter] [Favorites star] [group ⋮]
            div { class: "border-b border-border/60 bg-panel/40 flex-shrink-0",
                div { class: "{width_class} py-2.5",
                div { class: "flex items-center gap-1.5 sm:gap-2 max-w-xl",
                    if show_master_checkbox {
                        {
                            let master_label = if all_visible_selected {
                                t("Clear selection")
                            } else {
                                t("Select all visible members")
                            };
                            let visible_ids = visible_selectable_ids.clone();
                            rsx! {
                                label {
                                    class: "inline-flex items-center gap-1.5 px-2 py-1.5 rounded-lg bg-surface border border-border cursor-pointer flex-shrink-0",
                                    title: "{master_label}",
                                    input {
                                        id: "members-clear-selection",
                                        name: "members_clear_selection",
                                        r#type: "checkbox",
                                        checked: all_visible_selected,
                                        aria_label: "{master_label}",
                                        onchange: move |_| {
                                            if all_visible_selected {
                                                selected_members.write().clear();
                                                browse_selection_mode.set(false);
                                                top_menu_open.set(false);
                                            } else {
                                                selected_members.with_mut(|set| {
                                                    for id in &visible_ids {
                                                        set.insert(*id);
                                                    }
                                                });
                                            }
                                        },
                                    }
                                    if selected_count > 0 {
                                        span { class: "text-xs font-medium text-accent", "{selected_count}" }
                                    }
                                }
                            }
                        }
                    }
                    // Alphabetical sort icon button (left of search)
                    button {
                        r#type: "button",
                        class: "w-9 h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border flex items-center justify-center flex-shrink-0 transition-colors",
                        title: if name_asc { t("Sorted A–Z (click for Z–A)") } else { t("Sorted Z–A (click for A–Z)") },
                        aria_label: if name_asc { t("Sort Z to A") } else { t("Sort A to Z") },
                        onclick: move |_| {
                            let next = !*sort_name_asc.peek();
                            sort_name_asc.set(next);
                        },
                        if name_asc {
                            Ld { icon: LdArrowDownAZ, size: 16, class: "text-accent" }
                        } else {
                            Ld { icon: LdArrowUpZA, size: 16, class: "text-accent" }
                        }
                    }
                    input {
                        id: "members-search-input",
                        name: "members_search",
                        aria_label: t("Search members by name or ID…"),
                        r#type: "text",
                        class: "flex-1 min-w-0 px-3 py-1.5 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50",
                        placeholder: t("Search members by name or ID…"),
                        value: "{query_raw}",
                        oninput: move |evt| search_query.set(evt.value()),
                    }
                    // Role filter icon button + popover (right of search)
                    {
                        let active_role = *role_filter.read();
                        let active_role_name = active_role.and_then(|rid| {
                            board_roles
                                .iter()
                                .find(|(id, _)| *id == rid)
                                .map(|(_, name)| name.clone())
                        });
                        let filter_title = match active_role_name {
                            Some(ref name) => tf("Filtered by role: {name}", &[("name", name)]),
                            None => t("Filter by role"),
                        };
                        let filter_btn_class = if active_role.is_some() {
                            "w-9 h-9 rounded-lg bg-accent-soft border border-accent/60 flex items-center justify-center flex-shrink-0 transition-colors"
                        } else {
                            "w-9 h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border flex items-center justify-center flex-shrink-0 transition-colors"
                        };
                        rsx! {
                            div { class: "relative flex-shrink-0",
                                button {
                                    r#type: "button",
                                    class: "{filter_btn_class}",
                                    title: "{filter_title}",
                                    aria_label: t("Filter by role"),
                                    onclick: move |evt| {
                                        evt.stop_propagation();
                                        top_menu_open.set(false);
                                        open_row_menu.set(None);
                                        let next = !*role_menu_open.peek();
                                        role_menu_open.set(next);
                                    },
                                    Ld {
                                        icon: LdFilter,
                                        size: 16,
                                        class: if active_role.is_some() { "text-accent" } else { "text-text-muted" },
                                    }
                                }
                                if *role_menu_open.read() {
                                    div {
                                        class: "fixed inset-0 z-40",
                                        onclick: move |_| role_menu_open.set(false),
                                    }
                                    div {
                                        class: "absolute end-0 top-full mt-1 w-48 max-w-[calc(100vw-1rem)] max-h-64 overflow-y-auto bg-panel border border-border rounded-xl shadow-xl z-50 py-1",
                                        onclick: move |evt| evt.stop_propagation(),
                                        button {
                                            r#type: "button",
                                            class: "w-full flex items-center justify-between gap-2 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                            onclick: move |_| {
                                                role_filter.set(None);
                                                role_menu_open.set(false);
                                            },
                                            span { {t("All roles")} }
                                            if active_role.is_none() {
                                                Ld { icon: LdCheck, size: 14, class: "text-accent" }
                                            }
                                        }
                                        for (rid, rname) in board_roles.iter() {
                                            {
                                                let rid = *rid;
                                                let is_active = active_role == Some(rid);
                                                rsx! {
                                                    button {
                                                        key: "{rid:?}",
                                                        r#type: "button",
                                                        class: "w-full flex items-center justify-between gap-2 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                        onclick: move |_| {
                                                            role_filter.set(Some(rid));
                                                            role_menu_open.set(false);
                                                        },
                                                        span { class: "truncate", "{rname}" }
                                                        if is_active {
                                                            Ld { icon: LdCheck, size: 14, class: "text-accent" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Favorites star-only toggle button (right of search, empty or filled star)
                    button {
                        r#type: "button",
                        class: if only_favorites {
                            "w-9 h-9 rounded-lg bg-accent-soft border border-accent/60 flex items-center justify-center flex-shrink-0 transition-colors"
                        } else {
                            "w-9 h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border flex items-center justify-center flex-shrink-0 transition-colors"
                        },
                        title: if only_favorites {
                            tf("Showing Favorites ({count}) — click to show all", &[("count", &favorites_count.to_string())])
                        } else if favorites_count > 0 {
                            tf("Show Favorites ({count})", &[("count", &favorites_count.to_string())])
                        } else {
                            t("Show Favorites")
                        },
                        aria_label: t("Toggle Favorites filter"),
                        onclick: move |_| {
                            let next = !*favorites_only.peek();
                            favorites_only.set(next);
                        },
                        if only_favorites {
                            StarFilledIcon { size: 16, class: "text-accent" }
                        } else {
                            Ld { icon: LdStar, size: 16, class: "text-text-muted" }
                        }
                    }
                    if has_selection {
                        div { class: "relative flex-shrink-0",
                            button {
                                r#type: "button",
                                class: "w-9 h-9 rounded-lg bg-surface hover:bg-surface-hover border border-border text-text flex items-center justify-center text-lg leading-none transition-colors",
                                title: t("Actions for selected members"),
                                aria_label: t("Actions for selected members"),
                                onclick: move |evt| {
                                    evt.stop_propagation();
                                    open_row_menu.set(None);
                                    let next = !*top_menu_open.peek();
                                    top_menu_open.set(next);
                                },
                                Ld { icon: LdEllipsisVertical, size: 16 }
                            }
                            if *top_menu_open.read() {
                                div {
                                    class: "fixed inset-0 z-40",
                                    onclick: move |_| top_menu_open.set(false),
                                }
                                div {
                                    class: "absolute end-0 top-full mt-1 w-48 max-w-[calc(100vw-1rem)] bg-panel border border-border rounded-xl shadow-xl z-50 overflow-hidden py-1",
                                    onclick: move |evt| evt.stop_propagation(),
                                    // Info & Freenet Mail ONLY when exactly 1 member is selected
                                    if let Some(ref only_row) = single_selected {
                                        {
                                            let only_id = only_row.member_id;
                                            let only_mail = only_row.mail_address.clone();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                    onclick: move |_| {
                                                        top_menu_open.set(false);
                                                        handle_member_click(only_id);
                                                    },
                                                    Ld { icon: LdInfo, size: 15, class: "text-accent" }
                                                    span { {t("Info")} }
                                                }
                                                if let Some(mail_addr) = only_mail {
                                                    a {
                                                        href: "{crate::util::mail::app_url()}",
                                                        target: "_blank",
                                                        rel: "noopener noreferrer",
                                                        class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                        onclick: move |_| {
                                                            top_menu_open.set(false);
                                                            crate::util::copy_to_clipboard(&mail_addr);
                                                            crate::components::app::toasts::show(
                                                                t("Mail address copied. Opening Freenet Mail…"),
                                                            );
                                                        },
                                                        Ld { icon: LdMail, size: 15, class: "text-accent" }
                                                        span { "Freenet Mail" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    // DM (hidden in read-only spectator mode)
                                    if !viewer_is_spectator {
                                        {
                                            let dm_targets = dm_selected_list.clone();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                    onclick: move |_| {
                                                        top_menu_open.set(false);
                                                        if dm_targets.len() == 1 {
                                                            let (mid, nick) = dm_targets[0].clone();
                                                            crate::util::safe_spawn_local(async move {
                                                                crate::components::app::dm_inbox_contract::open_dm_with_member(mid, nick).await;
                                                            });
                                                        } else {
                                                            dm_draft.set(String::new());
                                                            dm_modal_targets.set(dm_targets.clone());
                                                        }
                                                    },
                                                    Ld { icon: LdMessageSquare, size: 15, class: "text-accent" }
                                                    span { {t("DM")} }
                                                }
                                            }
                                        }
                                    }
                                    // Copy ID
                                    {
                                        let payload = copy_selected_payload.clone();
                                        let count = selected_count;
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                onclick: move |_| {
                                                    top_menu_open.set(false);
                                                    crate::util::copy_to_clipboard(&payload);
                                                    crate::components::app::toasts::show(if count == 1 {
                                                        t("Copied 1 member ID.")
                                                    } else {
                                                        tf("Copied {count} member IDs.", &[("count", &count.to_string())])
                                                    });
                                                },
                                                Ld { icon: LdCopy, size: 15, class: "text-text-muted" }
                                                span { {t("Copy ID")} }
                                            }
                                        }
                                    }
                                    // Favorites (if not all selected are favorites -> add all; if all are favorites -> remove all)
                                    {
                                        let fav_ids = selected_ids_for_fav.clone();
                                        let bid = fav_board_id_top.clone();
                                        let all_fav = all_selected_are_favorites;
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                onclick: move |_| {
                                                    top_menu_open.set(false);
                                                    let add = !all_fav;
                                                    set_favorites_batch(&bid, &fav_ids, add);
                                                    crate::components::app::toasts::show(if add {
                                                        t("Added to Favorites.")
                                                    } else {
                                                        t("Removed from Favorites.")
                                                    });
                                                },
                                                if all_fav {
                                                    StarFilledIcon { size: 15, class: "text-accent" }
                                                    span { {t("Remove Favorites")} }
                                                } else {
                                                    Ld { icon: LdStar, size: 15, class: "text-text-muted" }
                                                    span { {t("Favorites")} }
                                                }
                                            }
                                        }
                                    }
                                    // Roles
                                    if top_can_assign_roles {
                                        {
                                            let targets = role_selected_ids.clone();
                                            let mut open_roles = open_roles_modal.clone();
                                            let title = if targets.len() == 1 {
                                                single_selected
                                                    .as_ref()
                                                    .map(|r| tf("Roles for {name}", &[("name", &r.nickname)]))
                                                    .unwrap_or_else(|| t("Roles"))
                                            } else {
                                                tf("Roles for {count} selected members", &[("count", &targets.len().to_string())])
                                            };
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                    onclick: move |_| {
                                                        top_menu_open.set(false);
                                                        open_roles(targets.clone(), title.clone());
                                                    },
                                                    Ld { icon: LdTag, size: 15, class: "text-accent" }
                                                    span { {t("Roles")} }
                                                }
                                            }
                                        }
                                    }
                                    // Ban user
                                    if top_can_ban {
                                        {
                                            let targets = bannable_selected_ids.clone();
                                            let single_name = if targets.len() == 1 {
                                                selected_rows
                                                    .iter()
                                                    .find(|r| r.member_id == targets[0])
                                                    .map(|r| r.nickname.clone())
                                            } else {
                                                None
                                            };
                                            rsx! {
                                                div { class: "border-t border-border/60 my-1" }
                                                button {
                                                    r#type: "button",
                                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-icon-danger hover:bg-red-500/10 transition-colors text-left",
                                                    onclick: move |_| {
                                                        top_menu_open.set(false);
                                                        ban_duration_days.set(0);
                                                        ban_modal_single_name.set(single_name.clone());
                                                        ban_modal_targets.set(targets.clone());
                                                    },
                                                    Ld { icon: LdBan, size: 15, class: "text-icon-danger" }
                                                    span { {t("Ban user")} }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                }
            }

            // Member list - scrollable
            div { class: "flex-1 overflow-y-auto flex flex-col",
            ul { class: "{width_class} flex-1 py-4 space-y-1.5",
                if filtered_members.is_empty() {
                    li { class: "text-sm text-text-muted px-2 py-4",
                        {t("No matching members.")}
                    }
                }
                for (MemberRow {
                    nickname,
                    tags,
                    member_id,
                    is_owner: row_is_owner,
                    is_deactivated,
                    is_self,
                    can_ban,
                    mail_address,
                    ..
                }, displayed_id) in filtered_members {
                    {
                        let selectable = !row_is_owner && !is_self;
                        let is_selected = current_selected_set.contains(&member_id);
                        let row_menu_open = *open_row_menu.read() == Some(member_id);
                        let show_row_roles = viewer_can_assign_roles
                            && !row_is_owner
                            && (!viewer_is_owner || !is_self)
                            && !board_roles.is_empty();
                        let dm_nick = nickname.clone();
                        let roles_nick = nickname.clone();
                        let ban_nick = nickname.clone();
                        let copy_id_str = member_id.to_string();
                        let is_fav = selectable && board_favorites.contains(&copy_id_str);
                        let fav_bid = fav_board_id_rows.clone();
                        let mut open_roles_single = open_roles_modal.clone();
                        rsx! {
                            li {
                                key: "{member_id}",
                                class: if is_selected || row_menu_open {
                                    "rounded-lg border border-accent/50 bg-accent/10 transition-colors"
                                } else {
                                    "rounded-lg border border-transparent hover:border-border/60 transition-colors"
                                },
                                div { class: "flex items-center gap-1.5 sm:gap-2 pr-1",
                                    if show_row_checkboxes && selectable {
                                        label {
                                            class: "pl-2.5 py-2 flex items-center cursor-pointer flex-shrink-0",
                                            onclick: move |evt| evt.stop_propagation(),
                                            input {
                                                id: "member-select-{member_id}",
                                                name: "selected_members",
                                                r#type: "checkbox",
                                                class: "w-4 h-4 accent-accent cursor-pointer",
                                                checked: is_selected,
                                                onchange: move |evt| {
                                                    let checked = evt.checked();
                                                    let mut next_empty = false;
                                                    selected_members.with_mut(|set| {
                                                        if checked {
                                                            set.insert(member_id);
                                                        } else {
                                                            set.remove(&member_id);
                                                        }
                                                        next_empty = set.is_empty();
                                                    });
                                                    if next_empty {
                                                        browse_selection_mode.set(false);
                                                    }
                                                },
                                            }
                                        }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "flex-1 min-w-0 text-left px-3 sm:px-4 py-2 rounded-lg text-text hover:bg-surface transition-colors select-none",
                                        title: tf("Member ID: {id}", &[("id", &member_id.to_string())]),
                                        onpointerdown: move |evt| {
                                            if !selectable || *browse_selection_mode.peek() {
                                                return;
                                            }
                                            let seq = bump_hold_seq(hold_seq);
                                            hold_start_y.set(evt.client_coordinates().y);
                                            spawn(async move {
                                                crate::util::sleep(std::time::Duration::from_millis(500)).await;
                                                if *hold_seq.peek() == seq {
                                                    open_row_menu.set(None);
                                                    browse_selection_mode.set(true);
                                                    selected_members.with_mut(|set| {
                                                        set.insert(member_id);
                                                    });
                                                    suppress_next_click.set(true);
                                                }
                                            });
                                        },
                                        onpointermove: move |evt| {
                                            if (evt.client_coordinates().y - *hold_start_y.peek()).abs() > 8.0 {
                                                bump_hold_seq(hold_seq);
                                            }
                                        },
                                        onpointerup: move |_| {
                                            bump_hold_seq(hold_seq);
                                            if *suppress_next_click.peek() {
                                                spawn(async move {
                                                    crate::util::sleep(
                                                        std::time::Duration::from_millis(0),
                                                    )
                                                    .await;
                                                    suppress_next_click.set(false);
                                                });
                                            }
                                        },
                                        onpointercancel: move |_| {
                                            bump_hold_seq(hold_seq);
                                            suppress_next_click.set(false);
                                        },
                                        onclick: move |_| {
                                            bump_hold_seq(hold_seq);
                                            if *suppress_next_click.peek() {
                                                suppress_next_click.set(false);
                                                return;
                                            }
                                            if *browse_selection_mode.peek() && selectable {
                                                let mut next_empty = false;
                                                selected_members.with_mut(|set| {
                                                    if set.contains(&member_id) {
                                                        set.remove(&member_id);
                                                    } else {
                                                        set.insert(member_id);
                                                    }
                                                    next_empty = set.is_empty();
                                                });
                                                if next_empty {
                                                    browse_selection_mode.set(false);
                                                }
                                            } else {
                                                handle_member_click(member_id);
                                            }
                                        },
                                        span { class: "font-medium [overflow-wrap:anywhere]", "{nickname}" }
                                        for tag in tags.iter().copied() {
                                            " "
                                            span { class: "member-icon inline-flex items-center align-middle", title: "{tag.tooltip()}",
                                                match tag {
                                                    MemberTag::Owner => rsx! { Ld { icon: LdCrown, size: 13, class: "text-icon-warn" } },
                                                    MemberTag::Admin => rsx! { Ld { icon: LdCrown, size: 13, class: "text-accent" } },
                                                    MemberTag::SelfUser => rsx! { Ld { icon: LdUserCheck, size: 13, class: "text-accent" } },
                                                    MemberTag::InvitedByYou => rsx! { Ld { icon: LdKeyRound, size: 13, class: "text-icon-success" } },
                                                    MemberTag::InYourNetwork => rsx! { Ld { icon: LdGlobe, size: 13, class: "text-accent" } },
                                                    MemberTag::InvitedYou => rsx! { Ld { icon: LdAward, size: 13, class: "text-icon-warn" } },
                                                    MemberTag::InYourInviteChain => rsx! { Ld { icon: LdUsers, size: 13, class: "text-text-muted" } },
                                                }
                                            }
                                        }
                                        if is_fav {
                                            " "
                                            span { class: "inline-flex items-center align-middle", title: t("Favorite"),
                                                StarFilledIcon { size: 13, class: "text-accent" }
                                            }
                                        }
                                        " "
                                        span { class: "text-xs font-mono text-text-muted break-all", "· {displayed_id}" }
                                        if is_deactivated {
                                            span { class: "ml-2 text-xs uppercase tracking-wide text-text-muted",
                                                {t("deactivated")}
                                            }
                                        }
                                    }

                                    // Per-member ⋮ menu (hidden during browse selection mode so actions stay in top ⋮)
                                    if !in_browse_mode {
                                        div { class: "relative flex-shrink-0",
                                            button {
                                                r#type: "button",
                                                class: "px-2 py-1.5 rounded-md text-text-muted hover:text-text hover:bg-surface transition-colors inline-flex items-center justify-center",
                                                title: t("Member options"),
                                                aria_label: t("Member options"),
                                                onclick: move |evt| {
                                                    evt.stop_propagation();
                                                    top_menu_open.set(false);
                                                    let next = if *open_row_menu.peek() == Some(member_id) {
                                                        None
                                                    } else {
                                                        Some(member_id)
                                                    };
                                                    open_row_menu.set(next);
                                                },
                                                Ld { icon: LdEllipsisVertical, size: 16 }
                                            }
                                            if row_menu_open {
                                                div {
                                                    class: "fixed inset-0 z-40",
                                                    onclick: move |_| open_row_menu.set(None),
                                                }
                                                div {
                                                    class: "absolute end-0 top-full mt-1 w-44 max-w-[calc(100vw-1rem)] bg-panel border border-border rounded-xl shadow-xl z-50 overflow-hidden py-1",
                                                    onclick: move |evt| evt.stop_propagation(),
                                                    button {
                                                        r#type: "button",
                                                        class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                        onclick: move |_| {
                                                            open_row_menu.set(None);
                                                            handle_member_click(member_id);
                                                        },
                                                        Ld { icon: LdInfo, size: 15, class: "text-accent" }
                                                        span { {t("Info")} }
                                                    }
                                                    if !is_self && !viewer_is_spectator {
                                                        button {
                                                            r#type: "button",
                                                            class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                            onclick: move |_| {
                                                                open_row_menu.set(None);
                                                                let nick = dm_nick.clone();
                                                                crate::util::safe_spawn_local(async move {
                                                                    crate::components::app::dm_inbox_contract::open_dm_with_member(member_id, nick).await;
                                                                });
                                                            },
                                                            Ld { icon: LdMessageSquare, size: 15, class: "text-accent" }
                                                            span { {t("DM")} }
                                                        }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                        onclick: move |_| {
                                                            open_row_menu.set(None);
                                                            crate::util::copy_to_clipboard(&copy_id_str);
                                                            crate::components::app::toasts::show(t("Member ID copied."));
                                                        },
                                                        Ld { icon: LdCopy, size: 15, class: "text-text-muted" }
                                                        span { {t("Copy ID")} }
                                                    }
                                                    if let Some(address) = mail_address {
                                                        a {
                                                            href: "{crate::util::mail::app_url()}",
                                                            target: "_blank",
                                                            rel: "noopener noreferrer",
                                                            class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                            onclick: move |_| {
                                                                open_row_menu.set(None);
                                                                crate::util::copy_to_clipboard(&address);
                                                                crate::components::app::toasts::show(
                                                                    t("Mail address copied. Opening Freenet Mail…"),
                                                                );
                                                            },
                                                            Ld { icon: LdMail, size: 15, class: "text-accent" }
                                                            span { "Freenet Mail" }
                                                        }
                                                    }
                                                    if selectable {
                                                        {
                                                            let fol_bid = fav_bid.clone();
                                                            let fol_mid = member_id.to_string();
                                                            let fol_id = crate::components::bookmarks_modal::follow_author_key(&fol_bid, &fol_mid);
                                                            let fol_active = crate::components::bookmarks_modal::is_followed(&fol_id);
                                                            let fol_name = roles_nick.clone();
                                                            let fol_board_name = crate::components::app::CURRENT_BOARD
                                                                .peek()
                                                                .owner_key
                                                                .and_then(|ok| crate::components::app::BOARDS.peek().map.get(&ok).map(|b| b.display_name()))
                                                                .unwrap_or_else(|| t("Forum"));
                                                            rsx! {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                                    onclick: move |_| {
                                                                        open_row_menu.set(None);
                                                                        let added = crate::components::bookmarks_modal::toggle_follow(
                                                                            crate::components::bookmarks_modal::SavedFollowV1 {
                                                                                id: fol_id.clone(),
                                                                                kind: crate::components::bookmarks_modal::FollowKindV1::Author,
                                                                                target: fol_mid.clone(),
                                                                                board_id: Some(fol_bid.clone()),
                                                                                board_name: fol_board_name.clone(),
                                                                                label: fol_name.clone(),
                                                                                saved_at_ms: 0,
                                                                                updated_at_ms: 0,
                                                                            },
                                                                        );
                                                                        crate::components::app::toasts::show(if added {
                                                                            tf("Following {author}.", &[("author", &fol_name)])
                                                                        } else {
                                                                            tf("Unfollowed {author}.", &[("author", &fol_name)])
                                                                        });
                                                                    },
                                                                    Ld { icon: dioxus_free_icons::icons::ld_icons::LdBell, size: 15, class: if fol_active { "text-accent" } else { "text-text-muted" } }
                                                                    span { {if fol_active { t("Unfollow") } else { t("Follow") }} }
                                                                }
                                                            }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                            onclick: move |_| {
                                                                open_row_menu.set(None);
                                                                let added = toggle_favorite(&fav_bid, member_id);
                                                                crate::components::app::toasts::show(if added {
                                                                    t("Added to Favorites.")
                                                                } else {
                                                                    t("Removed from Favorites.")
                                                                });
                                                            },
                                                            if is_fav {
                                                                StarFilledIcon { size: 15, class: "text-accent" }
                                                                span { {t("Remove favorite")} }
                                                            } else {
                                                                Ld { icon: LdStar, size: 15, class: "text-text-muted" }
                                                                span { {t("Favorite")} }
                                                            }
                                                        }
                                                    }
                                                    if show_row_roles {
                                                        button {
                                                            r#type: "button",
                                                            class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-text hover:bg-surface transition-colors text-left",
                                                            onclick: move |_| {
                                                                open_row_menu.set(None);
                                                                open_roles_single(
                                                                    vec![member_id],
                                                                    tf("Roles for {name}", &[("name", &roles_nick)]),
                                                                );
                                                            },
                                                            Ld { icon: LdTag, size: 15, class: "text-accent" }
                                                            span { {t("Roles")} }
                                                        }
                                                    }
                                                    if can_ban {
                                                        div { class: "border-t border-border/60 my-1" }
                                                        button {
                                                            r#type: "button",
                                                            class: "w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-icon-danger hover:bg-red-500/10 transition-colors text-left",
                                                            onclick: move |_| {
                                                                open_row_menu.set(None);
                                                                ban_duration_days.set(0);
                                                                ban_modal_single_name.set(Some(ban_nick.clone()));
                                                                ban_modal_targets.set(vec![member_id]);
                                                            },
                                                            Ld { icon: LdBan, size: 15, class: "text-icon-danger" }
                                                            span { {t("Ban user")} }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            {
                let cur_board_vk = CURRENT_BOARD.read().owner_key;
                let fork_snapshot = cur_board_vk.and_then(|vk| {
                    crate::components::app::fork_contract::fork_state_for(&vk)
                        .and_then(|fs| fs.genesis.clone().map(|g| (fs, g.genesis)))
                });
                if let Some((fork_state, genesis)) = fork_snapshot {
                    let claimed_count = fork_state.claims.len();
                    let inherited_total = genesis.inherited_members.len();
                    rsx! {
                        div { class: "{width_class} pb-4 space-y-2.5",
                            div { class: "rounded-xl border border-border bg-panel p-4 space-y-3",
                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                    div { class: "flex items-center gap-2 text-sm font-semibold text-text",
                                        span { {t("Inherited pre-fork members")} }
                                        span { class: "text-xs font-normal text-text-muted",
                                            {tf(
                                                "Claimed in fork: {claimed} · Snapshot total: {total}",
                                                &[
                                                    ("claimed", &claimed_count.to_string()),
                                                    ("total", &inherited_total.to_string()),
                                                ]
                                            )}
                                        }
                                    }
                                    span { class: "text-[11px] text-text-muted",
                                        {tf("From {name}", &[("name", &genesis.origin_board_name)])}
                                    }
                                }
                                div { class: "grid grid-cols-1 sm:grid-cols-2 gap-2",
                                    for inh in genesis.inherited_members.iter() {
                                        {
                                            let is_claimed = fork_state.has_claimed(&inh.member_id);
                                            let short_mid: String = bs58::encode(&inh.member_id)
                                                .into_string()
                                                .chars()
                                                .take(10)
                                                .collect();
                                            rsx! {
                                                div {
                                                    key: "inh-{short_mid}",
                                                    class: "flex items-center justify-between gap-2 px-3 py-2 rounded-lg border border-border/70 bg-surface/60 text-xs",
                                                    div { class: "min-w-0 flex items-center gap-1.5 flex-wrap",
                                                        span { class: "font-medium text-text truncate", "{inh.nickname}" }
                                                        span { class: "font-mono text-[10px] text-text-muted", "({short_mid}…)" }
                                                        if inh.was_owner {
                                                            span { class: "px-1.5 py-0.5 rounded bg-panel border border-border text-[10px] text-text-muted",
                                                                {t("Original Founder")}
                                                            }
                                                        }
                                                    }
                                                    if is_claimed {
                                                        span { class: "px-2 py-0.5 rounded-full bg-accent-soft text-accent text-[10px] font-semibold flex-shrink-0",
                                                            {t("Claimed")}
                                                        }
                                                    } else {
                                                        span { class: "px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted text-[10px] flex-shrink-0",
                                                            {t("Pre-fork archive")}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    rsx! {}
                }
            }
            if !retired_identities.is_empty() {
                div { class: "{width_class} pb-4 text-xs text-text-muted",
                    {t("Deactivated identities: ")}
                    for (name, id) in retired_identities.iter() {
                        span { key: "{id}", class: "text-text mr-2", "{name} ({id})" }
                    }
                }
            }
            crate::components::app::AppFooter {}
            }
        }

        // Roles modal (single or multi-member)
        if !roles_modal_targets.read().is_empty() {
            div {
                class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                role: "dialog",
                aria_modal: "true",
                tabindex: "0",
                onmounted: move |evt| {
                    spawn(async move {
                        let _ = evt.set_focus(true).await;
                    });
                },
                onkeydown: move |evt: KeyboardEvent| {
                    if evt.key() == Key::Escape {
                        evt.prevent_default();
                        roles_modal_targets.set(Vec::new());
                    }
                },
                div {
                    class: "absolute inset-0 bg-black/50",
                    onclick: move |_| roles_modal_targets.set(Vec::new()),
                }
                div {
                    class: "relative z-10 w-full max-w-md bg-panel rounded-xl shadow-xl border border-border overflow-hidden",
                    onclick: move |evt| evt.stop_propagation(),
                    div { class: "px-5 py-4 border-b border-border flex items-center justify-between",
                        h3 { class: "text-base font-semibold text-text", "{roles_modal_title}" }
                        button {
                            r#type: "button",
                            class: "p-1 text-text-muted hover:text-text",
                            title: t("Close"),
                            aria_label: t("Close"),
                            onclick: move |_| roles_modal_targets.set(Vec::new()),
                            Ld { icon: LdX, size: 16 }
                        }
                    }
                    div { class: "px-5 py-4 max-h-72 overflow-y-auto space-y-2",
                        p { class: "text-xs text-text-muted mb-2",
                            {t("Checked roles will be assigned, unchecked roles will be removed. Partially assigned roles stay unchanged unless toggled.")}
                        }
                        for (rid, rname) in board_roles.iter() {
                            {
                                let rid = *rid;
                                let choice = roles_modal_choices
                                    .read()
                                    .get(&rid)
                                    .copied()
                                    .unwrap_or(BulkRoleChoice::Unchecked);
                                let is_checked = matches!(choice, BulkRoleChoice::Checked);
                                let mixed_badge = match choice {
                                    BulkRoleChoice::Mixed(have, total) => {
                                        Some(tf(
                                            "{have}/{total} currently have this",
                                            &[("have", &have.to_string()), ("total", &total.to_string())],
                                        ))
                                    }
                                    _ => None,
                                };
                                rsx! {
                                    button {
                                        key: "{rid:?}",
                                        r#type: "button",
                                        class: "w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-surface hover:bg-surface-hover border border-border text-left transition-colors",
                                        onclick: move |_| {
                                            let next = match choice {
                                                BulkRoleChoice::Unchecked => BulkRoleChoice::Checked,
                                                BulkRoleChoice::Mixed(_, _) => BulkRoleChoice::Checked,
                                                BulkRoleChoice::Checked => BulkRoleChoice::Unchecked,
                                            };
                                            roles_modal_choices.with_mut(|map| {
                                                map.insert(rid, next);
                                            });
                                        },
                                        div { class: "flex items-center gap-2.5 min-w-0",
                                            span {
                                                class: match choice {
                                                    BulkRoleChoice::Checked => "w-4 h-4 rounded border border-accent bg-accent text-white flex items-center justify-center text-[11px] font-bold flex-shrink-0",
                                                    BulkRoleChoice::Mixed(_, _) => "w-4 h-4 rounded border border-amber-400 bg-amber-500/20 text-amber-300 flex items-center justify-center text-[11px] font-bold flex-shrink-0",
                                                    BulkRoleChoice::Unchecked => "w-4 h-4 rounded border border-border bg-bg flex items-center justify-center text-[11px] flex-shrink-0",
                                                },
                                                if is_checked {
                                                    Ld { icon: LdCheck, size: 11 }
                                                } else if mixed_badge.is_some() {
                                                    "–"
                                                } else {
                                                    ""
                                                }
                                            }
                                            span { class: "text-sm text-text truncate", "{rname}" }
                                        }
                                        if let Some(badge) = mixed_badge {
                                            span { class: "text-[11px] text-amber-400 flex-shrink-0", "{badge}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "px-5 py-3.5 border-t border-border flex justify-end gap-2",
                        button {
                            r#type: "button",
                            class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg border border-border transition-colors",
                            onclick: move |_| roles_modal_targets.set(Vec::new()),
                            {t("Cancel")}
                        }
                        button {
                            r#type: "button",
                            class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors",
                            onclick: move |_| {
                                let targets = roles_modal_targets.read().clone();
                                let choices = roles_modal_choices.read().clone();
                                let mut changes = Vec::new();
                                for (rid, choice) in choices {
                                    match choice {
                                        BulkRoleChoice::Checked => {
                                            for &mid in &targets {
                                                let already = all_members_for_apply
                                                    .iter()
                                                    .find(|r| r.member_id == mid)
                                                    .is_some_and(|r| r.assigned_roles.contains(&rid));
                                                if !already {
                                                    changes.push((rid, mid, true));
                                                }
                                            }
                                        }
                                        BulkRoleChoice::Unchecked => {
                                            for &mid in &targets {
                                                let already = all_members_for_apply
                                                    .iter()
                                                    .find(|r| r.member_id == mid)
                                                    .is_some_and(|r| r.assigned_roles.contains(&rid));
                                                if already {
                                                    changes.push((rid, mid, false));
                                                }
                                            }
                                        }
                                        BulkRoleChoice::Mixed(_, _) => {}
                                    }
                                }
                                roles_modal_targets.set(Vec::new());
                                if !changes.is_empty() {
                                    crate::util::feedback::submit(
                                        crate::util::access::set_roles_for_members(changes),
                                        &t("Roles updated"),
                                    );
                                }
                            },
                            {t("OK")}
                        }
                    }
                }
            }
        }

        // Ban confirmation modal (single or multi-member, with duration selector)
        if !ban_modal_targets.read().is_empty() {
            {
                let target_count = ban_modal_targets.read().len();
                let single_name = ban_modal_single_name.read().clone();
                rsx! {
                    div {
                        class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                        role: "dialog",
                        aria_modal: "true",
                        tabindex: "0",
                        onmounted: move |evt| {
                            spawn(async move {
                                let _ = evt.set_focus(true).await;
                            });
                        },
                        onkeydown: move |evt: KeyboardEvent| {
                            if evt.key() == Key::Escape && !*ban_busy.peek() {
                                evt.prevent_default();
                                ban_modal_targets.set(Vec::new());
                            }
                        },
                        div {
                            class: "absolute inset-0 bg-black/50",
                            onclick: move |_| {
                                if !*ban_busy.peek() {
                                    ban_modal_targets.set(Vec::new());
                                }
                            },
                        }
                        div {
                            class: "relative z-10 w-full max-w-md bg-panel rounded-xl shadow-xl border border-border overflow-hidden",
                            onclick: move |evt| evt.stop_propagation(),
                            div { class: "px-5 py-4 border-b border-border flex items-center justify-between",
                                h3 { class: "text-base font-semibold text-text", {t("Confirm Ban")} }
                                button {
                                    r#type: "button",
                                    class: "p-1 text-text-muted hover:text-text",
                                    title: t("Close"),
                                    aria_label: t("Close"),
                                    onclick: move |_| {
                                        if !*ban_busy.peek() {
                                            ban_modal_targets.set(Vec::new());
                                        }
                                    },
                                    Ld { icon: LdX, size: 16 }
                                }
                            }
                            div { class: "px-5 py-4 space-y-3",
                                if let Some(name) = single_name {
                                    p { class: "text-sm text-text",
                                        {tf(
                                            "Are you sure you want to ban {name}? They will be removed from the forum. You can lift the ban later from Manage → Moderation → Banned.",
                                            &[("name", &name)],
                                        )}
                                    }
                                } else {
                                    p { class: "text-sm text-text",
                                        {tf(
                                            "Are you sure you want to ban all {count} selected members? They will be removed from the forum. You can lift bans later from Manage → Moderation → Banned.",
                                            &[("count", &target_count.to_string())],
                                        )}
                                    }
                                }
                                div { class: "flex flex-wrap items-center gap-2 text-sm",
                                    span { class: "text-text-muted", {t("Duration")} }
                                    for (label, days) in [
                                        (t("Permanent"), 0i64),
                                        (t("1 day"), 1),
                                        (t("7 days"), 7),
                                        (t("30 days"), 30),
                                    ] {
                                        button {
                                            key: "{days}",
                                            r#type: "button",
                                            class: if *ban_duration_days.read() == days {
                                                "px-2.5 py-1 rounded bg-accent text-white text-xs font-medium"
                                            } else {
                                                "px-2.5 py-1 rounded bg-surface text-text-muted hover:text-text text-xs border border-border"
                                            },
                                            onclick: move |_| ban_duration_days.set(days),
                                            "{label}"
                                        }
                                    }
                                }
                            }
                            div { class: "px-5 py-3.5 border-t border-border flex justify-end gap-2",
                                button {
                                    r#type: "button",
                                    class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg border border-border transition-colors",
                                    disabled: *ban_busy.read(),
                                    onclick: move |_| ban_modal_targets.set(Vec::new()),
                                    {t("Cancel")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-4 py-2 bg-red-500 hover:bg-red-600 disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors",
                                    disabled: *ban_busy.read(),
                                    onclick: move |_| {
                                        let targets = ban_modal_targets.read().clone();
                                        let days = *ban_duration_days.read();
                                        let duration = if days > 0 { Some(days) } else { None };
                                        ban_busy.set(true);
                                        crate::util::safe_spawn_local(async move {
                                            let mut banned = 0usize;
                                            let mut failed = 0usize;
                                            for mid in &targets {
                                                match crate::components::members::member_info_modal::ban_button::ban_member(*mid, duration).await {
                                                    Ok(()) => {
                                                        banned += 1;
                                                        if let Ok(mut set) = selected_members.try_write() {
                                                            set.remove(mid);
                                                        }
                                                    }
                                                    Err(_) => failed += 1,
                                                }
                                            }
                                            if selected_members
                                                .try_peek()
                                                .map(|set| set.is_empty())
                                                .unwrap_or(false)
                                            {
                                                if let Ok(mut mode) = browse_selection_mode.try_write() {
                                                    *mode = false;
                                                }
                                            }
                                            if let Ok(mut b) = ban_busy.try_write() {
                                                *b = false;
                                            }
                                            if let Ok(mut t) = ban_modal_targets.try_write() {
                                                t.clear();
                                            }
                                            if failed == 0 {
                                                crate::components::app::toasts::show(if banned == 1 {
                                                    t("Member banned.")
                                                } else {
                                                    tf("Banned {count} members.", &[("count", &banned.to_string())])
                                                });
                                            } else {
                                                crate::components::app::toasts::show_error(tf(
                                                    "Banned {banned}, failed {failed}.",
                                                    &[
                                                        ("banned", &banned.to_string()),
                                                        ("failed", &failed.to_string()),
                                                    ],
                                                ));
                                            }
                                        });
                                    },
                                    {if *ban_busy.read() { t("Banning…") } else { t("OK") }}
                                }
                            }
                        }
                    }
                }
            }
        }

        // Group DM compose modal
        if !dm_modal_targets.read().is_empty() {
            {
                let count = dm_modal_targets.read().len();
                rsx! {
                    div {
                        class: "fixed inset-0 z-50 flex items-center justify-center p-4",
                        role: "dialog",
                        aria_modal: "true",
                        tabindex: "0",
                        onmounted: move |evt| {
                            spawn(async move {
                                let _ = evt.set_focus(true).await;
                            });
                        },
                        onkeydown: move |evt: KeyboardEvent| {
                            if evt.key() == Key::Escape && !*dm_sending.peek() {
                                evt.prevent_default();
                                dm_modal_targets.set(Vec::new());
                            }
                        },
                        div {
                            class: "absolute inset-0 bg-black/50",
                            onclick: move |_| {
                                if !*dm_sending.peek() {
                                    dm_modal_targets.set(Vec::new());
                                }
                            },
                        }
                        div {
                            class: "relative z-10 w-full max-w-md bg-panel rounded-xl shadow-xl border border-border overflow-hidden",
                            onclick: move |evt| evt.stop_propagation(),
                            div { class: "px-5 py-4 border-b border-border flex items-center justify-between",
                                h3 { class: "text-base font-semibold text-text", {tf("Send DM to {count} members", &[("count", &count.to_string())])} }
                                button {
                                    r#type: "button",
                                    class: "p-1 text-text-muted hover:text-text",
                                    title: t("Close"),
                                    aria_label: t("Close"),
                                    onclick: move |_| {
                                        if !*dm_sending.peek() {
                                            dm_modal_targets.set(Vec::new());
                                        }
                                    },
                                    Ld { icon: LdX, size: 16 }
                                }
                            }
                            div { class: "px-5 py-4 space-y-3",
                                p { class: "text-xs text-text-muted",
                                    {t("Each selected member will receive this message in their own private 1:1 DM conversation.")}
                                }
                                textarea {
                                    class: "w-full h-32 px-3 py-2 bg-surface border border-border rounded-lg text-sm text-text placeholder-text-muted focus:outline-none focus:ring-2 focus:ring-accent/50 resize-none",
                                    placeholder: t("Write your direct message…"),
                                    value: "{dm_draft}",
                                    oninput: move |evt| dm_draft.set(evt.value()),
                                }
                            }
                            div { class: "px-5 py-3.5 border-t border-border flex justify-end gap-2",
                                button {
                                    r#type: "button",
                                    class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg border border-border transition-colors",
                                    disabled: *dm_sending.read(),
                                    onclick: move |_| dm_modal_targets.set(Vec::new()),
                                    {t("Cancel")}
                                }
                                button {
                                    r#type: "button",
                                    class: "px-4 py-2 bg-accent hover:bg-accent-hover disabled:opacity-60 text-white text-sm font-medium rounded-lg transition-colors",
                                    disabled: *dm_sending.read() || dm_draft.read().trim().is_empty(),
                                    onclick: move |_| {
                                        let text = dm_draft.read().trim().to_string();
                                        if text.is_empty() || *dm_sending.peek() {
                                            return;
                                        }
                                        let targets = dm_modal_targets.read().clone();
                                        dm_sending.set(true);
                                        crate::util::safe_spawn_local(async move {
                                            let (sent, failed) =
                                                crate::components::app::dm_inbox_contract::send_dm_to_members(
                                                    targets, text,
                                                )
                                                .await;
                                            if let Ok(mut sending) = dm_sending.try_write() {
                                                *sending = false;
                                            }
                                            if let Ok(mut t) = dm_modal_targets.try_write() {
                                                t.clear();
                                            }
                                            if let Ok(mut d) = dm_draft.try_write() {
                                                d.clear();
                                            }
                                            if failed == 0 {
                                                crate::components::app::toasts::show(tf(
                                                    "Sent DM to {sent} member(s).",
                                                    &[("sent", &sent.to_string())],
                                                ));
                                            } else {
                                                crate::components::app::toasts::show_error(tf(
                                                    "Sent DM to {sent}, failed {failed}.",
                                                    &[
                                                        ("sent", &sent.to_string()),
                                                        ("failed", &failed.to_string()),
                                                    ],
                                                ));
                                            }
                                        });
                                    },
                                    {if *dm_sending.read() { t("Sending…") } else { t("Send") }}
                                }
                            }
                        }
                    }
                }
            }
        }

        InviteMemberModal {
            is_active: invite_modal_active
        }
    }
}

/// Globally mounted wrapper for `ExportIdentityModal` opened from "This device" -> Identities.
#[component]
pub fn GlobalExportIdentityModal() -> Element {
    rsx! {
        ExportIdentityModal { is_active: crate::components::app::EXPORT_ID_MODAL.signal() }
    }
}

#[component]
fn ExportIdentityModal(is_active: Signal<bool>) -> Element {
    let mut token_text = use_signal(String::new);

    // Generate the export token when modal opens
    use_effect(move || {
        if *is_active.read() {
            let board_owner = CURRENT_BOARD.read().owner_key;
            if let Some(owner_key) = board_owner {
                let boards_read = BOARDS.read();
                if let Some(board_data) = boards_read.map.get(&owner_key) {
                    // Get the authorized member, or create one for the owner
                    let authorized_member = if let Some(ref am) = board_data.self_authorized_member
                    {
                        am.clone()
                    } else {
                        // Check if we're the owner - owners can create their own AuthorizedMember
                        if board_data.self_sk.key_set_id() == owner_key {
                            // Owner is self-invited
                            let owner_id = MemberId::from(&owner_key);
                            let member = Member {
                                owner_member_id: owner_id,
                                invited_by: owner_id,
                                member_vk: board_data.self_sk.verifying_key(),
                                join_proof: None,
                                open_join: None,
                            };
                            AuthorizedMember::new(member, &board_data.self_sk)
                        } else {
                            token_text.set(t("Cannot export: membership data not available. Try sending a message first."));
                            return;
                        }
                    };

                    // Extract board name for inclusion in export (None if encrypted and undecryptable)
                    let sealed_name = &board_data
                        .board_state
                        .configuration
                        .configuration
                        .display
                        .name;
                    let board_name = unseal_bytes_with_secrets(sealed_name, &board_data.secrets)
                        .ok()
                        .map(|bytes| String::from_utf8_lossy(&bytes).to_string());
                    // A derived board still knows its root profile locally;
                    // carry it so another client can derive the same key.
                    let root_profile = boards_read.export_root_profile(board_data);
                    let export = IdentityExport {
                        board_owner: owner_key,
                        signing_key: board_data.self_sk.clone(),
                        owner_signing_key: board_data
                            .is_active_owner()
                            .then(|| board_data.owner_key().clone()),
                        authorized_member,
                        invite_chain: board_data.invite_chain.clone(),
                        member_info: board_data.self_member_info.clone(),
                        board_name,
                        category_keys: board_data
                            .category_secrets
                            .iter()
                            .map(|(id, (_, key))| (*id, *key))
                            .collect(),
                        board_secrets: board_data
                            .secrets
                            .iter()
                            .map(|(version, key)| (*version, *key))
                            .collect(),
                        current_board_secret: board_data.current_secret_version,
                        profile_id: root_profile.as_ref().map(|profile| profile.id.clone()),
                        profile_name: root_profile.as_ref().map(|profile| profile.name.clone()),
                        profile_signing_key: root_profile
                            .as_ref()
                            .map(|profile| profile.signing_key.clone()),
                    };
                    token_text.set(export.to_armored_string());
                }
            }
        }
    });

    if !*is_active.read() {
        return rsx! {};
    }

    let handle_copy = move |_| {
        let text = token_text.read().clone();
        crate::util::copy_to_clipboard(&text);
        crate::components::app::toasts::show(t("Identity token copied."));
    };

    rsx! {
        div {
            class: "fixed inset-0 bg-black/50 flex items-center justify-center z-50",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    is_active.set(false);
                    token_text.set(String::new());
                }
            },
            onclick: move |_| {
                is_active.set(false);
                token_text.set(String::new());
            },
            div {
                class: "bg-panel border border-border rounded-xl shadow-lg p-6 max-w-lg w-full mx-4",
                onclick: move |e| e.stop_propagation(),
                h3 { class: "text-lg font-semibold text-text mb-4",
                    {t("Export Identity")}
                }
                p { class: "text-sm text-text-muted mb-3",
                    {t("Copy this token and import it in another Fora client to use the same identity.")}
                }
                p { class: "text-sm text-yellow-500 font-medium mb-3",
                    {t("Warning: This token contains your private key. Treat it like a password.")}
                }
                textarea {
                    class: "w-full h-40 bg-surface border border-border rounded-lg p-3 text-xs font-mono text-text resize-none",
                    readonly: true,
                    value: "{token_text}",
                }
                div { class: "flex justify-end gap-3 mt-4",
                    button {
                        class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors border border-border",
                        onclick: move |_| {
                            is_active.set(false);
                            token_text.set(String::new());
                        },
                        {t("Close")}
                    }
                    button {
                        class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors",
                        onclick: handle_copy,
                        {t("Copy to Clipboard")}
                    }
                }
            }
        }
    }
}

#[component]
pub fn ImportIdentityModal(is_active: Signal<bool>) -> Element {
    let mut token_input = use_signal(String::new);
    let mut error_msg = use_signal(|| None::<String>);
    let mut success_msg = use_signal(|| None::<String>);

    if !*is_active.read() {
        return rsx! {};
    }

    let handle_import = move |_| {
        let input = token_input.read().clone();
        match IdentityExport::from_armored_string(&input) {
            Ok(export) => {
                let owner_key = export.board_owner;

                // Check if we already have a real (non-spectator) identity for this board.
                // A read-only spectator placeholder can be cleanly upgraded by importing.
                let existing_spectator_state = {
                    let boards = BOARDS.read();
                    match boards.map.get(&owner_key) {
                        Some(existing) if !existing.spectator => {
                            error_msg.set(Some(
                                t("You already have an identity for this forum."),
                            ));
                            return;
                        }
                        Some(existing) => Some(existing.board_state.clone()),
                        None => None,
                    }
                };

                // Compute contract key from owner key + current WASM
                let contract_key = crate::util::owner_vk_to_contract_key(&owner_key);

                // Reuse the already-synced spectator state if available so the forum
                // stays populated immediately; otherwise seed display metadata from the export.
                let mut initial_state = existing_spectator_state
                    .unwrap_or_else(fora_core::board_state::ChatBoardStateV1::default);
                if initial_state
                    .configuration
                    .configuration
                    .display
                    .name
                    .declared_len()
                    == 0
                {
                    if let Some(ref name) = export.board_name {
                        initial_state.configuration.configuration.display =
                            fora_core::board_state::privacy::BoardDisplayMetadata::public(
                                name.clone(),
                                None,
                            );
                    }
                }
                // Capture signing key for delegate migration before moving into BoardData
                let signing_key_for_migration = export.signing_key.clone();
                let imported_owner_sk = export.owner_signing_key.clone().or_else(|| {
                    (export.signing_key.key_set_id() == owner_key)
                        .then(|| export.signing_key.clone())
                });
                let is_imported_owner = imported_owner_sk.is_some();
                let board_key_bytes = owner_key.to_bytes();

                // Register the root profile the export carries, if any, before
                // the board records the link to it.
                let profile_id = BOARDS.with_mut(|boards| boards.register_imported_profile(&export));

                let category_secrets = export
                    .category_keys
                    .iter()
                    .map(|(id, key)| (*id, (0u32, *key)))
                    .collect();

                let board_data = crate::board_data::BoardData {
                    owner_vk: owner_key,
                    board_state: initial_state, // Will be fully populated on sync
                    self_sk: export.signing_key,
                    owner_sk: imported_owner_sk,
                    owner_profile_id: if is_imported_owner {
                        profile_id.clone()
                    } else {
                        None
                    },
                    profile_id: profile_id.clone(),
                    contract_key,
                    secrets: export
                        .board_secrets
                        .iter()
                        .map(|(version, key)| (*version, *key))
                        .collect(),
                    category_secrets,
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
                    notification_mode: crate::board_data::NotificationMode::All,
                    notification_mode_updated_at: 0,
                    mail_visibility: crate::util::mail::MailVisibility::Hidden,
                    nickname_requests: Vec::new(),
                    current_secret_version: export.current_board_secret,
                    last_secret_rotation: None,
                    key_migrated_to_delegate: false,
                    self_authorized_member: Some(export.authorized_member),
                    invite_chain: export.invite_chain,
                    self_member_info: export.member_info,
                    self_avatar: None,
                    self_stats: None,
                    spectator: false,
                    owner_hd_index: None,
                    standalone: false,
                };

                // Keep the imported profile around so it can be reused on
                // another board.
                let imported_profile = crate::board_data::IdentityProfile::new(
                    export
                        .board_name
                        .clone()
                        .unwrap_or_else(|| t("Imported identity")),
                    signing_key_for_migration.clone(),
                );

                // Add to BOARDS and trigger sync. When the export carried a
                // root profile, that profile is the one to keep; the board's
                // member key may be derived from it and is not a profile.
                BOARDS.with_mut(|boards| {
                    let now = fora_core::board_state::rate_limit::system_time_ms(
                        crate::util::get_current_system_time(),
                    );
                    boards.mark_board_joined(owner_key, now);
                    if profile_id.is_none() {
                        boards.remember_profile(imported_profile);
                    }
                    boards.map.insert(owner_key, board_data);
                });

                // Set as current board
                crate::components::app::select_board(Some(owner_key));

                // Trigger a sync for the new board (deferred to avoid RefCell panics)
                mark_needs_sync(owner_key);

                // Persist the board before anything else can reload the page: the
                // housekeeping flush is up to a minute away and an import that
                // is only in memory disappears on a reload.
                crate::util::safe_spawn_local(async {
                    match save_boards_to_delegate().await {
                        Ok(()) => info!("Import: board saved to the delegate"),
                        Err(e) => warn!("Import: saving the board to the delegate failed: {e}"),
                    }
                });

                // Fetch the current state. Putting the empty imported state
                // changes nothing on the contract, so no update notification
                // would ever arrive and the board would stay empty.
                let contract_id = *crate::util::owner_vk_to_contract_key(&owner_key).id();
                SYNC_INFO.with_mut(|sync_info| sync_info.register_new_board(owner_key));
                info!(
                    "Import: requesting forum state for {:?} from contract {}",
                    MemberId::from(&owner_key),
                    contract_id
                );
                crate::util::safe_spawn_local(async move {
                    let get_request = ContractRequest::Get {
                        key: contract_id,
                        return_contract_code: true,
                        subscribe: true,
                        blocking_subscribe: true,
                    };
                    match crate::components::app::send_client_request(ClientRequest::ContractOp(
                        get_request,
                    ))
                    .await
                    {
                        Ok(_) => info!("Import: GetRequest sent for contract {}", contract_id),
                        Err(e) => warn!("Import: GetRequest failed: {e}"),
                    }
                });

                // Migrate the imported signing key to the delegate immediately.
                // Without this, the delegate may have a stale key from a prior
                // session, causing all message signatures to be rejected by the
                // contract ("State verification failed: Invalid signature").
                crate::util::safe_spawn_local(async move {
                    let migrated = crate::signing::migrate_signing_key(
                        board_key_bytes,
                        &signing_key_for_migration,
                    )
                    .await;
                    if migrated {
                        dioxus::logger::tracing::info!("Import: signing key migrated to delegate");
                        crate::util::defer(move || {
                            BOARDS.with_mut(|boards| {
                                if let Some(rd) = boards.map.get_mut(&owner_key) {
                                    rd.key_migrated_to_delegate = true;
                                }
                            });
                        });
                    } else {
                        dioxus::logger::tracing::warn!(
                            "Import: delegate key migration failed, will use fallback signing"
                        );
                    }
                });

                success_msg.set(Some(
                    t("Identity imported! Syncing forum state..."),
                ));
                error_msg.set(None);
            }
            Err(e) => {
                // Not an identity token: accept a board id (owner public key)
                // and open the board read-only.
                let trimmed = input.trim();
                match bs58::decode(trimmed).into_vec() {
                    Ok(bytes) if bytes.len() == 32 => {
                        let array: [u8; 32] = bytes.try_into().expect("32 bytes");
                        let owner = KeySetId::from_bytes(array);
                        match crate::util::spectator::open_spectator_board(owner) {
                            Ok(()) => {
                                success_msg.set(Some(
                                    t("Forum opened read-only. Import its identity token to write."),
                                ));
                                error_msg.set(None);
                            }
                            Err(error) => {
                                error_msg.set(Some(tf(
                                    "Could not open the forum: {error}",
                                    &[("error", &error)],
                                )));
                                success_msg.set(None);
                            }
                        }
                    }
                    _ => {
                        error_msg.set(Some(tf(
                            "Invalid identity token or forum ID: {error}",
                            &[("error", &e.to_string())],
                        )));
                        success_msg.set(None);
                    }
                }
            }
        }
    };

    rsx! {
        div {
            class: "fixed inset-0 bg-black/50 flex items-center justify-center z-50",
            role: "dialog",
            aria_modal: "true",
            tabindex: "0",
            onmounted: move |evt| {
                spawn(async move {
                    let _ = evt.set_focus(true).await;
                });
            },
            onkeydown: move |evt: KeyboardEvent| {
                if evt.key() == Key::Escape {
                    evt.prevent_default();
                    is_active.set(false);
                    error_msg.set(None);
                    success_msg.set(None);
                    token_input.set(String::new());
                }
            },
            onclick: move |_| {
                is_active.set(false);
                error_msg.set(None);
                success_msg.set(None);
                token_input.set(String::new());
            },
            div {
                class: "bg-panel border border-border rounded-xl shadow-lg p-6 max-w-lg w-full mx-4",
                onclick: move |e| e.stop_propagation(),
                h3 { class: "text-lg font-semibold text-text mb-4",
                    {t("Import identity or forum")}
                }
                p { class: "text-sm text-text-muted mb-3",
                    {t("Paste an identity token to restore a forum with its keys, or a forum ID (owner public key) to open it read-only.")}
                }
                div { class: "mb-3 p-3 rounded-lg bg-surface border border-border text-xs text-text-muted space-y-2",
                    div {
                        span { class: "font-semibold text-text", {t("Where to find an Identity Token (full access): ")} }
                        {t("Open ")}
                        span { class: "font-medium text-text", {t("This device")} }
                        " → "
                        span { class: "font-medium text-text", {t("Backup")} }
                        " → "
                        span { class: "font-medium text-text", {t("Export single-forum identity token")} }
                        " → "
                        span { class: "font-medium text-text", {t("Export ID")} }
                        ". "
                        span { class: "text-icon-warn font-medium",
                            {t("Keep it private: it contains your secret signing key — never share it publicly.")}
                        }
                    }
                    div {
                        span { class: "font-semibold text-text", {t("Where to find a Forum ID (read-only): ")} }
                        {t("Open ")}
                        span { class: "font-medium text-text", {t("Forum Settings")} }
                        " → "
                        span { class: "font-medium text-text", {t("Technical & Danger zone")} }
                        " → "
                        span { class: "font-medium text-text", {t("Forum Public Key")} }
                        {t(", or copy the key right after ")}
                        code { class: "font-mono text-text", "#/forum/" }
                        {t(" in the browser URL.")}
                    }
                }
                textarea {
                    class: "w-full h-40 bg-surface border border-border rounded-lg p-3 text-xs font-mono text-text resize-none",
                    placeholder: t("-----BEGIN FORA IDENTITY-----\n...\n-----END FORA IDENTITY-----\n\nor a forum ID such as 7TbmNiTz9qvQaPvFHP4JUjJhCaM7aUFxL7A9SUp3qunj"),
                    value: "{token_input}",
                    oninput: move |e| token_input.set(e.value()),
                }
                if let Some(err) = &*error_msg.read() {
                    div { class: "mt-2 text-sm text-red-400",
                        "{err}"
                    }
                }
                if let Some(msg) = &*success_msg.read() {
                    div { class: "mt-2 text-sm text-green-400",
                        "{msg}"
                    }
                }
                div { class: "flex justify-end gap-3 mt-4",
                    button {
                        class: "px-4 py-2 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg transition-colors border border-border",
                        onclick: move |_| {
                            is_active.set(false);
                            error_msg.set(None);
                            success_msg.set(None);
                            token_input.set(String::new());
                        },
                        {t("Cancel")}
                    }
                    button {
                        class: "px-4 py-2 bg-accent hover:bg-accent-hover text-white text-sm font-medium rounded-lg transition-colors",
                        onclick: handle_import,
                        {t("Import")}
                    }
                }
            }
        }
    }
}
