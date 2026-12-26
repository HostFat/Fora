//! Classic forum board home & section view (`TopicIndexView`) backed by
//! `SectionedTopicIndex` contracts.

use fora_core::sort::CompactSort;
use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::{topic_contract, topic_meta_contract};
use crate::components::app::{
    QuoteRequest, Route, TopicJumpTarget, BOARDS, COMPOSE_REQUEST, CURRENT_BOARD,
    PENDING_TOPIC_JUMP, QUOTE_COLLECTION, READING_WIDTH, SCROLL_TO_GROUP,
};
use crate::components::category_card::CategoryCard;
use crate::components::compose_modal::ComposeTopicModal;
use crate::components::conversation::image_composer::TopicThumb;
use crate::components::icons::Ld;
use crate::components::structure_modal::{StructureModal, StructureRequest};
use crate::components::topic_view::helpers::{format_full_time, format_time, short_id};
use crate::i18n::{t, tf};
use crate::util::avatar::member_avatar_url;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArrowUpDown, LdBellPlus, LdBellRing, LdEllipsisVertical, LdFlag, LdFolderPlus, LdGlobe,
    LdHome, LdLink, LdLock, LdMegaphone, LdMessageSquarePlus, LdPin, LdQuote, LdShieldCheck,
    LdSquarePen,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::reports::ReportReason;
use fora_core::board_state::topics::TopicFlagKind;
use fora_core::board_state::BoardModeV1;
use std::collections::HashMap;

/// Whether pinned topics should float above unpinned topics in the current
/// topic list view:
/// - Inside a specific section: always `true`.
/// - On the forum home ("Recent Topics"): only `true` when the forum has no
///   sections at all (flat forum), so pinned threads from individual sections
///   do not clog "Recent Topics".
fn should_prioritize_pinned_topics(has_active_section: bool, has_any_sections: bool) -> bool {
    has_active_section || !has_any_sections
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReorderDragItem {
    Group(MessageId),
    Section(MessageId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReorderDropTarget {
    Group(MessageId),
    Section(MessageId),
    UngroupedZone,
}

fn swap_adjacent(list: &mut [MessageId], id: MessageId, delta: isize) -> bool {
    let Some(idx) = list.iter().position(|x| *x == id) else {
        return false;
    };
    let target = idx as isize + delta;
    if target < 0 || (target as usize) >= list.len() {
        return false;
    }
    list.swap(idx, target as usize);
    true
}

fn move_in_list(list: &mut Vec<MessageId>, src: MessageId, dst: MessageId) -> bool {
    if src == dst {
        return false;
    }
    let Some(src_idx) = list.iter().position(|x| *x == src) else {
        return false;
    };
    let item = list.remove(src_idx);
    let Some(dst_idx) = list.iter().position(|x| *x == dst) else {
        list.insert(src_idx, item);
        return false;
    };
    let insert_at = if src_idx <= dst_idx {
        dst_idx + 1
    } else {
        dst_idx
    };
    list.insert(insert_at, item);
    true
}

fn move_section_draft(
    map: &mut HashMap<Option<MessageId>, Vec<MessageId>>,
    src: MessageId,
    target_parent: Option<MessageId>,
    target_section: Option<MessageId>,
) {
    if target_section == Some(src) {
        return;
    }
    let mut old_pos: Option<(Option<MessageId>, usize)> = None;
    for (parent, list) in map.iter_mut() {
        if let Some(idx) = list.iter().position(|x| *x == src) {
            list.remove(idx);
            old_pos = Some((*parent, idx));
            break;
        }
    }
    let dst_list = map.entry(target_parent).or_default();
    if let Some(dst_id) = target_section {
        if let Some(dst_idx) = dst_list.iter().position(|x| *x == dst_id) {
            let same_parent_down = old_pos
                .map(|(op, oidx)| op == target_parent && oidx <= dst_idx)
                .unwrap_or(false);
            let insert_at = if same_parent_down {
                dst_idx + 1
            } else {
                dst_idx
            };
            dst_list.insert(insert_at, src);
            return;
        }
    }
    dst_list.push(src);
}

fn sibling_swap_updates(
    ids: &[MessageId],
    parent: Option<MessageId>,
    id: MessageId,
    delta: isize,
) -> Vec<(MessageId, Option<MessageId>, i32)> {
    let mut reordered = ids.to_vec();
    if !swap_adjacent(&mut reordered, id, delta) {
        return Vec::new();
    }
    reordered
        .into_iter()
        .enumerate()
        .map(|(i, sid)| (sid, parent, ((i as i32) + 1) * 100))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortMode {
    RecentActivity,
    Newest,
}

#[derive(Clone, PartialEq)]
struct BreadcrumbItem {
    id: Option<MessageId>,
    name: String,
    is_group: bool,
}

fn decode_section_id(raw: &str) -> Option<MessageId> {
    let bytes = bs58::decode(raw).into_vec().ok()?;
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    Some(MessageId::from_bytes(bytes))
}

#[component]
pub fn TopicIndexView(
    board_id: String,
    #[props(default)] initial_section_id: ReadSignal<Option<String>>,
) -> Element {
    let mut page = use_signal(|| 0usize);
    let mut active_section_filter = use_signal(move || {
        initial_section_id
            .peek()
            .as_deref()
            .and_then(decode_section_id)
    });
    let mut sort_mode = use_signal(|| SortMode::RecentActivity);
    let mut loading_more = use_signal(|| false);
    let mut compose_open = use_signal(|| false);
    let mut structure_open = use_signal(|| None::<StructureRequest>);
    let mut mod_menu_topic = use_signal(|| None::<MessageId>);
    let mut reorder_mode = use_signal(|| false);
    let mut reorder_busy = use_signal(|| false);
    let mut draft_groups = use_signal(Vec::<MessageId>::new);
    let mut draft_children = use_signal(HashMap::<Option<MessageId>, Vec<MessageId>>::new);
    let mut drag_item = use_signal(|| None::<ReorderDragItem>);
    let mut drag_over = use_signal(|| None::<ReorderDropTarget>);
    let mut selected_tag = use_signal(|| None::<String>);
    let mut only_solved = use_signal(|| false);
    let mut only_recommended = use_signal(|| false);
    let mut revealed_soft_topics = use_signal(std::collections::HashSet::<MessageId>::new);
    let navigator = navigator();

    let mut last_initial_section = use_signal(move || initial_section_id.peek().clone());
    use_effect(move || {
        let next_initial = initial_section_id.read().clone();
        if *last_initial_section.peek() != next_initial {
            last_initial_section.set(next_initial.clone());
            active_section_filter.set(next_initial.as_deref().and_then(decode_section_id));
            page.set(0);
            reorder_mode.set(false);
            drag_item.set(None);
            drag_over.set(None);
        }
    });

    let mut last_compose_req = use_signal(|| *COMPOSE_REQUEST.read());
    use_effect(move || {
        let req = *COMPOSE_REQUEST.read();
        if req != *last_compose_req.peek() {
            last_compose_req.set(req);
            compose_open.set(true);
        }
    });

    // When a user clicks a group name in a breadcrumb (either from a section or
    // from inside a topic), scroll smoothly to that group once the board home view
    // is rendered.
    use_effect(move || {
        let on_home = active_section_filter.read().is_none();
        let target = *SCROLL_TO_GROUP.read();
        if on_home {
            if let Some(target_gid) = target {
                *SCROLL_TO_GROUP.write() = None;
                #[cfg(target_arch = "wasm32")]
                {
                    let dom_id = format!("group-{}", bs58::encode(target_gid.as_bytes()).into_string());
                    crate::util::safe_spawn_local(async move {
                        // Let the newly rendered board-home DOM paint before scrolling.
                        crate::util::sleep(std::time::Duration::from_millis(30)).await;
                        if let Some(el) = web_sys::window()
                            .and_then(|w| w.document())
                            .and_then(|d| d.get_element_by_id(&dom_id))
                        {
                            el.scroll_into_view();
                        }
                    });
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let _ = target_gid;
                }
            }
        }
    });

    let board = use_memo(move || {
        let current = CURRENT_BOARD.read();
        let key = current.owner_key?;
        BOARDS
            .read()
            .map
            .get(&key)
            .cloned()
            .map(|board| board.with_merged_topics())
    });

    // Gently pre-migrate the most recent topics in the background if this board
    // originated on an older contract version (capped & paced so large forums
    // never flood the local Freenet node).
    use_effect(move || {
        let Some(board_data) = board.read().clone() else {
            return;
        };
        let owner = board_data.owner_vk;
        let active_sections: std::collections::HashSet<MessageId> = board_data
            .board_state
            .sections
            .sections
            .iter()
            .filter(|entry| !entry.section.deleted && !entry.section.is_group)
            .map(|entry| entry.section.id)
            .collect();
        let mut recent: Vec<(i64, MessageId)> = board_data
            .board_state
            .topics
            .entries
            .iter()
            .filter(|entry| {
                entry
                    .entry
                    .section
                    .is_none_or(|sid| active_sections.contains(&sid))
            })
            .filter(|entry| !board_data.board_state.topics.is_hidden(&entry.entry.topic_id))
            .filter(|entry| {
                board_data
                    .board_state
                    .topics
                    .merged_into(&entry.entry.topic_id)
                    .is_none()
            })
            .map(|entry| {
                let ts = board_data
                    .board_state
                    .topics
                    .activity_for(&entry.entry.topic_id)
                    .map(|a| a.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                (ts, entry.entry.topic_id)
            })
            .collect();
        recent.sort_by(|a, b| b.0.cmp(&a.0));
        let topic_ids: Vec<MessageId> = recent.into_iter().map(|(_, id)| id).collect();
        crate::components::app::contract_migration::maybe_schedule_recent_topics_premigration(
            owner, topic_ids,
        );
    });

    let mut last_board_key = use_signal(|| CURRENT_BOARD.read().owner_key);
    use_effect(move || {
        let current_key = CURRENT_BOARD.read().owner_key;
        if *last_board_key.peek() != current_key {
            last_board_key.set(current_key);
            let next_initial = initial_section_id.peek().clone();
            last_initial_section.set(next_initial.clone());
            active_section_filter.set(next_initial.as_deref().and_then(decode_section_id));
            compose_open.set(false);
            page.set(0);
            reorder_mode.set(false);
            drag_item.set(None);
            drag_over.set(None);
            selected_tag.set(None);
            only_solved.set(false);
            only_recommended.set(false);
            revealed_soft_topics.write().clear();
            QUOTE_COLLECTION.write().clear();
        }
    });

    // Lazily load member and profile shard buckets for visible topic authors
    // and keep the persistent local search archive updated.
    use_effect(move || {
        let Some(board_data) = board.read().clone() else {
            return;
        };
        crate::components::app::search_index::record_board_topics(&board_data);
        let owner = board_data.owner_vk;
        topic_meta_contract::ensure_meta_loaded(owner);
        crate::components::app::ephemeral_contract::ensure_board_ephemeral_loaded(owner);
        crate::components::app::canary_contract::ensure_canary_loaded(owner);
        crate::components::app::mod_overlay_contract::ensure_subscribed_overlays_loaded(owner);
        let mut authors: Vec<fora_core::board_state::member::MemberId> = board_data
            .board_state
            .topics
            .entries
            .iter()
            .map(|entry| entry.entry.author)
            .collect();
        for act in &board_data.board_state.topics.activity {
            if let Some(signer) = act.signer {
                authors.push(signer);
            }
        }
        if authors.is_empty() {
            return;
        }
        let mut unique_authors = Vec::new();
        for id in authors {
            if !unique_authors.contains(&id) {
                unique_authors.push(id);
            }
        }
        crate::util::safe_spawn_local(async move {
            crate::components::app::member_contract::load_member_shards_for(
                owner,
                unique_authors.iter().copied(),
            )
            .await;
            crate::components::app::profile_contract::load_profile_shards_for(
                owner,
                unique_authors.iter().copied(),
            )
            .await;

            for delay_ms in [6_000_u64, 15_000, 30_000] {
                crate::util::sleep(std::time::Duration::from_millis(delay_ms)).await;
                if CURRENT_BOARD.peek().owner_key != Some(owner) {
                    break;
                }
                let missing: Vec<_> = {
                    let boards = BOARDS.peek();
                    match boards.map.get(&owner) {
                        Some(b) => {
                            let merged = b.clone().with_merged_topics();
                            unique_authors
                                .iter()
                                .copied()
                                .filter(|id| merged.display_nickname(*id).is_none())
                                .collect()
                        }
                        None => Vec::new(),
                    }
                };
                if missing.is_empty() {
                    break;
                }
                crate::components::app::member_contract::load_member_shards_for(
                    owner,
                    missing.iter().copied(),
                )
                .await;
                crate::components::app::profile_contract::load_profile_shards_for(
                    owner,
                    missing,
                )
                .await;
            }
        });
    });

    let Some(board_data) = board.read().clone() else {
        return rsx! {
            div { class: "max-w-4xl mx-auto px-4 py-8 text-text-muted", {t("Loading forum…")} }
        };
    };
    if board_data.board_state.mode != BoardModeV1::SectionedTopicIndex {
        return rsx! {
            div { class: "max-w-4xl mx-auto px-4 py-8 text-text-muted",
                {t("This forum uses the legacy message layout.")}
            }
        };
    }

    let owner = board_data.owner_vk;
    let active_section_ids: std::collections::HashSet<MessageId> = board_data
        .board_state
        .sections
        .sections
        .iter()
        .filter(|entry| !entry.section.deleted && !entry.section.is_group)
        .map(|entry| entry.section.id)
        .collect();
    let all_topics: Vec<_> = board_data
        .board_state
        .topics
        .entries
        .iter()
        .filter(|entry| {
            entry
                .entry
                .section
                .is_none_or(|sid| active_section_ids.contains(&sid))
        })
        .filter(|entry| !board_data.board_state.topics.is_hidden(&entry.entry.topic_id))
        .filter(|entry| {
            topic_contract::topic_head(owner, entry.entry.topic_id)
                .and_then(|head| {
                    head.header
                        .as_ref()
                        .map(|h| !head.is_deleted(h.header.id()))
                })
                .unwrap_or(true)
        })
        .filter(|entry| {
            board_data
                .board_state
                .topics
                .merged_into(&entry.entry.topic_id)
                .is_none()
        })
        .cloned()
        .collect();

    let as_member = crate::components::app::view_as_member();
    let is_owner = !as_member && !board_data.spectator && board_data.is_active_owner();
    let self_id = fora_core::board_state::member::MemberId::from(&board_data.self_sk.verifying_key());
    let is_admin = !as_member
        && !board_data.spectator
        && board_data
            .board_state
            .admin
            .admins
            .iter()
            .any(|a| a.admin.id() == self_id);
    let can_manage_sections = is_owner || is_admin;
    let can_compose = !board_data.spectator && board_data.may_write_content();

    let mut sections: Vec<_> = board_data
        .board_state
        .sections
        .sections
        .iter()
        .filter(|entry| !entry.section.deleted)
        .cloned()
        .collect();
    sections.compact_sort_by_key(|entry| entry.section.display_order_key());

    let active_filter = (*active_section_filter.read()).filter(|id| {
        sections
            .iter()
            .any(|entry| entry.section.id == *id && !entry.section.is_group)
    });

    let groups: Vec<_> = sections
        .iter()
        .filter(|entry| entry.section.is_group && entry.section.parent.is_none())
        .cloned()
        .collect();
    let group_choices: Vec<(MessageId, String)> = groups
        .iter()
        .map(|g| {
            let label = topic_contract::section_name(&board_data, &g.section.id)
                .unwrap_or_else(|| g.section.name.clone());
            (g.section.id, label)
        })
        .collect();
    let ungrouped: Vec<_> = sections
        .iter()
        .filter(|entry| !entry.section.is_group && entry.section.parent.is_none())
        .cloned()
        .collect();
    let topic_sections: Vec<(MessageId, String)> = sections
        .iter()
        .filter(|entry| !entry.section.is_group)
        .map(|entry| {
            let label = topic_contract::section_name(&board_data, &entry.section.id)
                .unwrap_or_else(|| t("Section"));
            (entry.section.id, label)
        })
        .collect();
    let initial_section = active_filter
        .filter(|id| topic_sections.iter().any(|(section_id, _)| section_id == id))
        .or_else(|| topic_sections.first().map(|(id, _)| *id));

    // Precompute section stats in one pass over topics and sections (O(T + S) instead of O(S * T)).
    let mut section_agg: std::collections::HashMap<
        MessageId,
        (usize, usize, i64, Option<fora_core::board_state::member::MemberId>),
    > = std::collections::HashMap::new();
    for entry in &all_topics {
        let (sec, chain) = board_data
            .board_state
            .topics
            .section_of(&entry.entry.topic_id);
        let activity = board_data
            .board_state
            .topics
            .activity_for(&entry.entry.topic_id);
        let cached_reply = topic_contract::latest_loaded_reply_info(owner, entry.entry.topic_id);
        let (last_author, last_at, _, _) = topic_contract::resolve_topic_last_post(
            entry.entry.author,
            entry.entry.created_at,
            activity,
            cached_reply,
        );
        let is_unread = last_at > board_data.topic_last_read(&entry.entry.topic_id);
        let mut targets: Vec<MessageId> = Vec::with_capacity(chain.len() + 1);
        if let Some(s) = sec {
            targets.push(s);
        }
        for ancestor in chain {
            if !targets.contains(&ancestor) {
                targets.push(ancestor);
            }
        }
        for target_id in targets {
            let agg = section_agg.entry(target_id).or_insert((0, 0, 0, None));
            agg.0 += 1;
            if is_unread {
                agg.1 += 1;
            }
            if last_at > agg.2 {
                agg.2 = last_at;
                agg.3 = Some(last_author);
            }
        }
    }
    let mut section_children: std::collections::HashMap<MessageId, Vec<(MessageId, String)>> =
        std::collections::HashMap::new();
    for e in &sections {
        if !e.section.is_group {
            if let Some(parent_id) = e.section.parent {
                let name = topic_contract::section_name(&board_data, &e.section.id)
                    .unwrap_or_else(|| e.section.name.clone());
                section_children
                    .entry(parent_id)
                    .or_default()
                    .push((e.section.id, name));
            }
        }
    }
    type SectionStatsTuple = (usize, usize, Option<(String, String)>, Vec<(MessageId, String)>);
    let section_stats = |sec_id: MessageId| -> SectionStatsTuple {
            let (count, unread, newest_ts, newest_author) = section_agg
                .get(&sec_id)
                .copied()
                .unwrap_or((0, 0, 0, None));
            let last_activity = if newest_ts > 0 {
                let author_name = newest_author
                    .map(|author| {
                        board_data
                            .display_nickname(author)
                            .unwrap_or_else(|| short_id(author))
                    })
                    .unwrap_or_default();
                Some((author_name, format_time(newest_ts)))
            } else {
                None
            };
            let children = section_children.get(&sec_id).cloned().unwrap_or_default();
            (count, unread, last_activity, children)
        };

    // Build breadcrumbs for active section
    let breadcrumbs: Vec<BreadcrumbItem> = {
        let mut crumbs = vec![BreadcrumbItem {
            id: None,
            name: t("Home"),
            is_group: false,
        }];
        if let Some(sec_id) = active_filter {
            let mut chain = Vec::new();
            let mut cur = Some(sec_id);
            let mut guard = 0;
            while let Some(id) = cur {
                guard += 1;
                if guard > 16 {
                    break;
                }
                if let Some(entry) = sections.iter().find(|s| s.section.id == id) {
                    let name = topic_contract::section_name(&board_data, &id)
                        .unwrap_or_else(|| entry.section.name.clone());
                    chain.push(BreadcrumbItem {
                        id: Some(id),
                        name,
                        is_group: entry.section.is_group,
                    });
                    cur = entry.section.parent;
                } else {
                    break;
                }
            }
            chain.reverse();
            crumbs.extend(chain);
        }
        crumbs
    };

    // Announcements in scope (announced topics)
    let announcements: Vec<_> = all_topics
        .iter()
        .filter(|entry| board_data.board_state.topics.is_announced(&entry.entry.topic_id))
        .filter(|entry| match active_filter {
            None => true,
            Some(filter_id) => {
                let (sec, chain) = board_data
                    .board_state
                    .topics
                    .section_of(&entry.entry.topic_id);
                sec == Some(filter_id) || chain.contains(&filter_id)
            }
        })
        .cloned()
        .collect();

    let active_tag_filter = selected_tag.read().clone();
    let filter_solved_only = *only_solved.read();
    let filter_recommended_only = *only_recommended.read();
    let board_tags = topic_meta_contract::all_board_tags(&board_data);
    let board_id_b58 = owner.to_base58();
    let has_overlay_subs = crate::components::app::MOD_OVERLAY_PREFS
        .read()
        .get(&board_id_b58)
        .is_some_and(|p| !p.subscribed_founders.is_empty());

    let mut topics: Vec<_> = all_topics
        .iter()
        .filter(|entry| match active_filter {
            None => true,
            Some(filter_id) => {
                let (sec, chain) = board_data
                    .board_state
                    .topics
                    .section_of(&entry.entry.topic_id);
                sec == Some(filter_id) || chain.contains(&filter_id)
            }
        })
        .cloned()
        .collect();

    let any_solved = topics.iter().any(|entry| {
        topic_meta_contract::effective_topic_meta(&board_data, entry.entry.topic_id)
            .accepted_answer
            .is_some()
    });
    let any_recommended = has_overlay_subs
        && topics.iter().any(|entry| {
            !crate::components::app::mod_overlay_contract::evaluate_topic_overlays(
                &board_data,
                entry.entry.topic_id,
                Some(entry.entry.author),
            )
            .endorsements
            .is_empty()
        });

    let hide_soft_stubs = crate::components::app::MOD_OVERLAY_PREFS
        .read()
        .get(&board_id_b58)
        .is_some_and(|p| p.hide_stubs);

    if active_tag_filter.is_some()
        || filter_solved_only
        || filter_recommended_only
        || hide_soft_stubs
    {
        topics.retain(|entry| {
            let meta = topic_meta_contract::effective_topic_meta(&board_data, entry.entry.topic_id);
            if filter_solved_only && meta.accepted_answer.is_none() {
                return false;
            }
            if let Some(ref tag) = active_tag_filter {
                if !meta.tags.iter().any(|t| t == tag) {
                    return false;
                }
            }
            if filter_recommended_only || hide_soft_stubs {
                let ov_eval = crate::components::app::mod_overlay_contract::evaluate_topic_overlays(
                    &board_data,
                    entry.entry.topic_id,
                    Some(entry.entry.author),
                );
                if filter_recommended_only && ov_eval.endorsements.is_empty() {
                    return false;
                }
                if hide_soft_stubs
                    && ov_eval.is_soft_hidden
                    && !revealed_soft_topics.read().contains(&entry.entry.topic_id)
                {
                    return false;
                }
            }
            true
        });
    }

    let current_sort = *sort_mode.read();
    let prioritize_pinned =
        should_prioritize_pinned_topics(active_filter.is_some(), !topic_sections.is_empty());
    topics.compact_sort_by(|left, right| {
        let pin_ord = if prioritize_pinned {
            let left_pinned = board_data.board_state.topics.is_pinned(&left.entry.topic_id);
            let right_pinned = board_data.board_state.topics.is_pinned(&right.entry.topic_id);
            right_pinned.cmp(&left_pinned)
        } else {
            std::cmp::Ordering::Equal
        };
        pin_ord
            .then_with(|| match current_sort {
                SortMode::RecentActivity => {
                    let left_at = board_data
                        .board_state
                        .topics
                        .activity_for(&left.entry.topic_id)
                        .map(|activity| activity.activity.last_activity)
                        .unwrap_or(left.entry.created_at);
                    let right_at = board_data
                        .board_state
                        .topics
                        .activity_for(&right.entry.topic_id)
                        .map(|activity| activity.activity.last_activity)
                        .unwrap_or(right.entry.created_at);
                    right_at.cmp(&left_at)
                }
                SortMode::Newest => right.entry.created_at.cmp(&left.entry.created_at),
            })
            .then_with(|| left.entry.topic_id.cmp(&right.entry.topic_id))
    });

    let per_page = (*crate::components::app::TOPICS_PER_PAGE.read()).max(1);
    let total = topics.len();
    let pages = total.div_ceil(per_page).max(1);
    let current_page = (*page.read()).min(pages.saturating_sub(1));
    let visible: Vec<_> = topics
        .iter()
        .skip(current_page * per_page)
        .take(per_page)
        .cloned()
        .collect();

    let is_following = active_filter
        .is_some_and(|id| board_data.subscribed_categories.contains(&id));
    let reading_width = *READING_WIDTH.read();
    let width_class = reading_width.container_class();
    let composing = *compose_open.read();
    let owner_b58 = bs58::encode(owner.as_bytes()).into_string();

    rsx! {
        div { class: "flex-1 min-h-0 w-full overflow-y-auto flex flex-col",
            // Keep ComposeTopicModal mounted in the scroll root so A2 fills the page cleanly
            // without leaking the window paste listener on open/close, keyed by board owner so
            // switching boards cleanly resets modal state and cancels any active PoW.
            for compose_key in [owner_b58] {
                ComposeTopicModal {
                    key: "{compose_key}",
                    open: compose_open,
                    owner,
                    board_id: board_id.clone(),
                    sections: topic_sections.clone(),
                    initial_section,
                    on_navigate: move |target: Option<MessageId>| {
                        active_section_filter.set(target);
                        page.set(0);
                    },
                }
            }
            div { class: if composing { "hidden" } else { "{width_class} py-3 sm:py-5 flex flex-col gap-4 flex-1" },

                crate::components::fork_modal::ForkProvenanceBanner { board_vk: owner }
                crate::components::canary_panel::OwnerCanaryBanner { owner }
                crate::components::time_machine_panel::MassDeletionAlertBanner { owner }
                div { class: "flex items-center justify-between gap-2 flex-wrap px-0.5",
                    crate::components::canary_panel::PassiveOwnerActivityBadge {
                        board_data: board_data.clone(),
                    }
                }

                // --- SECTION INNER VIEW HEADER (Breadcrumb + New Topic + Follow + Subsection) ---
                if let Some(section_id) = active_filter {
                    div { class: "flex items-center justify-between gap-3 flex-wrap",
                        // Breadcrumb trail: 🏠 Home / Group / Section
                        nav { class: "flex items-center gap-1.5 text-sm flex-wrap",
                            for (idx, crumb) in breadcrumbs.iter().enumerate() {
                                if idx > 0 {
                                    span { class: "text-text-muted", "/" }
                                }
                                if idx + 1 == breadcrumbs.len() {
                                    span { class: "font-semibold text-text", "{crumb.name}" }
                                } else {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 text-text-muted hover:text-accent transition-colors",
                                        onclick: {
                                            let target = crumb.id;
                                            let target_is_group = crumb.is_group;
                                            let nav = navigator;
                                            let bid = board_id.clone();
                                            move |_| {
                                                page.set(0);
                                                if target_is_group {
                                                    *SCROLL_TO_GROUP.write() = target;
                                                    active_section_filter.set(None);
                                                    nav.push(Route::Posts {
                                                        board_id: bid.clone(),
                                                    });
                                                } else {
                                                    active_section_filter.set(target);
                                                    match target {
                                                        Some(sec_id) => {
                                                            nav.push(Route::PostsInCategory {
                                                                board_id: bid.clone(),
                                                                category_id: bs58::encode(sec_id.as_bytes()).into_string(),
                                                            });
                                                        }
                                                        None => {
                                                            nav.push(Route::Posts {
                                                                board_id: bid.clone(),
                                                            });
                                                        }
                                                    }
                                                }
                                            }
                                        },
                                        if crumb.id.is_none() {
                                            Ld { icon: LdHome, size: 14, class: "text-accent" }
                                            span { {t("Home")} }
                                        } else {
                                            "{crumb.name}"
                                        }
                                    }
                                }
                            }
                        }

                        div { class: "flex items-center gap-2 flex-wrap",
                            if can_compose {
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 py-1.5 bg-accent hover:bg-accent/80 text-white text-xs font-medium rounded-lg transition-colors",
                                    title: t("New Topic"),
                                    aria_label: t("New Topic"),
                                    onclick: move |_| compose_open.set(true),
                                    Ld { icon: LdSquarePen, size: 14 }
                                    span { class: "hidden sm:inline", {t("New Topic")} }
                                }
                            }
                            if !board_data.spectator {
                                button {
                                    r#type: "button",
                                    class: if is_following {
                                        "inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 py-1.5 text-xs rounded-lg bg-accent/15 border border-accent/50 text-accent transition-colors"
                                    } else {
                                        "inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 py-1.5 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors"
                                    },
                                    title: if is_following { t("Following section notifications") } else { t("Follow section notifications") },
                                    aria_label: if is_following { t("Following") } else { t("Follow") },
                                    onclick: move |_| {
                                        BOARDS.with_mut(|boards| {
                                            if let Some(board) = boards.map.get_mut(&owner) {
                                                if let Some(pos) = board
                                                    .subscribed_categories
                                                    .iter()
                                                    .position(|id| *id == section_id)
                                                {
                                                    board.subscribed_categories.remove(pos);
                                                } else {
                                                    board.subscribed_categories.push(section_id);
                                                }
                                            }
                                        });
                                        spawn(async {
                                            let _ = save_boards_to_delegate().await;
                                        });
                                    },
                                    if is_following {
                                        Ld { icon: LdBellRing, size: 14, class: "text-accent" }
                                        span { class: "hidden sm:inline", {t("Following")} }
                                    } else {
                                        Ld { icon: LdBellPlus, size: 14, class: "text-accent" }
                                        span { class: "hidden sm:inline", {t("Follow")} }
                                    }
                                }
                            }
                            if can_manage_sections {
                                button {
                                    r#type: "button",
                                    class: "inline-flex items-center justify-center px-2.5 sm:px-3 py-1.5 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
                                    title: t("Create a subsection inside this section"),
                                    aria_label: t("+ Subsection"),
                                    onclick: move |_| {
                                        structure_open.set(Some(StructureRequest {
                                            is_group: false,
                                            parent: Some(section_id),
                                            parent_is_group: false,
                                            lock_parent: true,
                                        }));
                                    },
                                    span { class: "sm:hidden inline-flex items-center",
                                        Ld { icon: LdMessageSquarePlus, size: 15 }
                                    }
                                    span { class: "hidden sm:inline", {t("+ Subsection")} }
                                }
                            }
                        }
                    }

                    // Child Boards inside this section (rendered as full CategoryCards!)
                    {
                        let child_rows: Vec<_> = sections
                            .iter()
                            .filter(|entry| {
                                entry.section.parent == Some(section_id) && !entry.section.is_group
                            })
                            .cloned()
                            .collect();
                        let child_ids: Vec<MessageId> = child_rows.iter().map(|c| c.section.id).collect();
                        rsx! {
                            if !child_rows.is_empty() {
                                div {
                                    h2 { class: "text-sm font-semibold text-text-muted uppercase tracking-wide mb-2", {t("Subsections")} }
                                    div { class: "space-y-2.5",
                                        for (c_idx, child) in child_rows.iter().enumerate() {
                                            {
                                                let cid = child.section.id;
                                                let cname = topic_contract::section_name(&board_data, &cid)
                                                    .unwrap_or_else(|| child.section.name.clone());
                                                let (cnt, unr, last_act, grand) = section_stats(cid);
                                                let move_up_handler = if can_manage_sections && c_idx > 0 {
                                                    let ids = child_ids.clone();
                                                    Some(EventHandler::new(move |()| {
                                                        let updates = sibling_swap_updates(&ids, Some(section_id), cid, -1);
                                                        if updates.is_empty() {
                                                            return;
                                                        }
                                                        spawn(async move {
                                                            if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                                crate::components::app::toasts::show_error(err);
                                                            }
                                                        });
                                                    }))
                                                } else {
                                                    None
                                                };
                                                let move_down_handler = if can_manage_sections && c_idx + 1 < child_rows.len() {
                                                    let ids = child_ids.clone();
                                                    Some(EventHandler::new(move |()| {
                                                        let updates = sibling_swap_updates(&ids, Some(section_id), cid, 1);
                                                        if updates.is_empty() {
                                                            return;
                                                        }
                                                        spawn(async move {
                                                            if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                                crate::components::app::toasts::show_error(err);
                                                            }
                                                        });
                                                    }))
                                                } else {
                                                    None
                                                };
                                                rsx! {
                                                    CategoryCard {
                                                        key: "{cid}",
                                                        owner,
                                                        section: child.section.clone(),
                                                        display_name: cname,
                                                        post_count: cnt,
                                                        unread_count: unr,
                                                        last_activity: last_act,
                                                        child_boards: grand,
                                                        can_edit: can_manage_sections,
                                                        groups: group_choices.clone(),
                                                        allow_group_change: false,
                                                        on_move_up: move_up_handler,
                                                        on_move_down: move_down_handler,
                                                        on_child_click: {
                                                            let nav = navigator;
                                                            let bid = board_id.clone();
                                                            move |target: MessageId| {
                                                                active_section_filter.set(Some(target));
                                                                page.set(0);
                                                                nav.push(Route::PostsInCategory {
                                                                    board_id: bid.clone(),
                                                                    category_id: bs58::encode(target.as_bytes()).into_string(),
                                                                });
                                                            }
                                                        },
                                                        on_click: {
                                                            let nav = navigator;
                                                            let bid = board_id.clone();
                                                            move |_| {
                                                                active_section_filter.set(Some(cid));
                                                                page.set(0);
                                                                nav.push(Route::PostsInCategory {
                                                                    board_id: bid.clone(),
                                                                    category_id: bs58::encode(cid.as_bytes()).into_string(),
                                                                });
                                                            }
                                                        },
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

                // --- BOARD HOME VIEW (Groups + Section Cards) ---
                if active_filter.is_none() {
                    {
                        let in_reorder = can_manage_sections && *reorder_mode.read();
                        let is_reorder_busy = *reorder_busy.read();
                        let section_by_id: HashMap<MessageId, _> = sections
                            .iter()
                            .map(|entry| (entry.section.id, entry.clone()))
                            .collect();
                        let display_groups: Vec<_> = if in_reorder {
                            let draft = draft_groups.read();
                            let mut out: Vec<_> = draft
                                .iter()
                                .filter_map(|id| section_by_id.get(id).cloned())
                                .filter(|e| e.section.is_group)
                                .collect();
                            for g in &groups {
                                if !out.iter().any(|e| e.section.id == g.section.id) {
                                    out.push(g.clone());
                                }
                            }
                            out
                        } else {
                            groups.clone()
                        };
                        let display_group_ids: Vec<MessageId> = display_groups.iter().map(|g| g.section.id).collect();
                        let display_ungrouped: Vec<_> = if in_reorder {
                            let draft_map = draft_children.read();
                            draft_map
                                .get(&None)
                                .map(|ids| {
                                    ids.iter()
                                        .filter_map(|id| section_by_id.get(id).cloned())
                                        .filter(|e| !e.section.is_group)
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default()
                        } else {
                            ungrouped.clone()
                        };
                        let display_ungrouped_ids: Vec<MessageId> =
                            display_ungrouped.iter().map(|s| s.section.id).collect();
                        let can_reorder = can_manage_sections && sections.len() > 1;
                        let current_drag = *drag_item.read();
                        let current_drag_over = *drag_over.read();
                        let website_pill = board_data.board_website_url().and_then(|stored| {
                            let href = crate::util::links::resolve_board_link_href(&stored)?;
                            let label = crate::util::links::format_website_label(&stored);
                            Some((href, label, stored))
                        });
                        rsx! {
                            div { class: "space-y-4",
                                div { class: "flex items-center justify-between gap-2 flex-wrap",
                                    div { class: "flex items-center gap-2.5 flex-wrap min-w-0",
                                        h2 { class: "text-lg font-semibold text-text-muted", {t("Sections")} }
                                        if let Some((ref site_href, ref site_label, ref site_raw)) = website_pill {
                                            a {
                                                href: "{site_href}",
                                                target: "_blank",
                                                rel: "noopener noreferrer",
                                                title: "{site_raw}",
                                                class: "inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-surface hover:bg-surface-hover border border-border/80 text-xs text-text-muted hover:text-accent transition-colors max-w-full min-w-0",
                                                Ld { icon: LdGlobe, size: 13, class: "text-accent flex-shrink-0" }
                                                span { class: "truncate", "{site_label}" }
                                            }
                                        }
                                    }
                                    div { class: "flex items-center gap-2 flex-wrap",
                                        if in_reorder {
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center justify-center px-3 py-1.5 text-xs font-medium rounded-lg bg-surface hover:bg-surface-hover border border-border text-text disabled:opacity-50 transition-colors",
                                                disabled: is_reorder_busy,
                                                onclick: move |_| {
                                                    reorder_mode.set(false);
                                                    drag_item.set(None);
                                                    drag_over.set(None);
                                                },
                                                {t("Cancel")}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "inline-flex items-center justify-center px-3 py-1.5 text-xs font-medium rounded-lg bg-accent hover:bg-accent/80 text-white disabled:opacity-50 transition-colors",
                                                disabled: is_reorder_busy,
                                                onclick: move |_| {
                                                    let mut updates: Vec<(MessageId, Option<MessageId>, i32)> = Vec::new();
                                                    for (idx, gid) in draft_groups.peek().iter().enumerate() {
                                                        updates.push((*gid, None, ((idx as i32) + 1) * 100));
                                                    }
                                                    for (parent, list) in draft_children.peek().iter() {
                                                        for (idx, sid) in list.iter().enumerate() {
                                                            updates.push((*sid, *parent, ((idx as i32) + 1) * 100));
                                                        }
                                                    }
                                                    reorder_busy.set(true);
                                                    spawn(async move {
                                                        let result = topic_contract::reorder_sections(owner, updates).await;
                                                        reorder_busy.set(false);
                                                        match result {
                                                            Ok(()) => {
                                                                reorder_mode.set(false);
                                                                drag_item.set(None);
                                                                drag_over.set(None);
                                                                crate::components::app::toasts::show(t("Order saved."));
                                                            }
                                                            Err(err) => {
                                                                crate::components::app::toasts::show_error(err);
                                                            }
                                                        }
                                                    });
                                                },
                                                if is_reorder_busy {
                                                    {t("Saving order…")}
                                                } else {
                                                    {t("Save order")}
                                                }
                                            }
                                        } else {
                                            if can_compose && (!topic_sections.is_empty() || can_manage_sections) {
                                                button {
                                                    r#type: "button",
                                                    class: "h-8 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 bg-accent hover:bg-accent/80 text-white text-xs font-medium rounded-lg transition-colors",
                                                    title: t("New Topic"),
                                                    aria_label: t("New Topic"),
                                                    onclick: move |_| compose_open.set(true),
                                                    Ld { icon: LdSquarePen, size: 14 }
                                                    span { class: "hidden sm:inline", {t("New Topic")} }
                                                }
                                            }
                                            {
                                                let active_mod_filter_count = crate::components::app::MOD_OVERLAY_PREFS
                                                    .read()
                                                    .get(&owner.to_base58())
                                                    .map(|p| p.subscribed_founders.len())
                                                    .unwrap_or(0);
                                                let mod_filter_badge_class = if active_mod_filter_count > 0 {
                                                    "px-1.5 py-0.5 rounded-full text-[10px] leading-none font-semibold bg-accent/15 text-accent border border-accent/30"
                                                } else {
                                                    "px-1.5 py-0.5 rounded-full text-[10px] leading-none font-medium bg-panel text-text-muted border border-border/70"
                                                };
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: "h-8 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
                                                        title: t("Optional user-chosen moderators & teams — separate from official forum staff"),
                                                        aria_label: t("Mod Filters"),
                                                        onclick: move |_| crate::components::mod_overlay_modal::open_mod_overlay_modal(owner),
                                                        Ld { icon: LdShieldCheck, size: 14, class: "text-accent" }
                                                        span { class: "hidden sm:inline", {t("Mod Filters")} }
                                                        span { class: "{mod_filter_badge_class}",
                                                            if active_mod_filter_count > 0 {
                                                                "{active_mod_filter_count}"
                                                            } else {
                                                                {t("Off")}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if can_reorder {
                                                button {
                                                    r#type: "button",
                                                    class: "h-8 inline-flex items-center justify-center gap-1.5 px-2.5 sm:px-3 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
                                                    title: t("Reorder sections & groups"),
                                                    aria_label: t("Reorder"),
                                                    onclick: {
                                                        let init_groups: Vec<MessageId> = groups.iter().map(|g| g.section.id).collect();
                                                        let init_sections = sections.clone();
                                                        move |_| {
                                                            let mut child_map: HashMap<Option<MessageId>, Vec<MessageId>> = HashMap::new();
                                                            child_map.insert(None, Vec::new());
                                                            for gid in &init_groups {
                                                                child_map.insert(Some(*gid), Vec::new());
                                                            }
                                                            for entry in &init_sections {
                                                                if !entry.section.is_group {
                                                                    let p = entry.section.parent;
                                                                    if p.is_none() || p.is_some_and(|pid| init_groups.contains(&pid)) {
                                                                        child_map.entry(p).or_default().push(entry.section.id);
                                                                    }
                                                                }
                                                            }
                                                            draft_groups.set(init_groups.clone());
                                                            draft_children.set(child_map);
                                                            drag_item.set(None);
                                                            drag_over.set(None);
                                                            reorder_mode.set(true);
                                                        }
                                                    },
                                                    Ld { icon: LdArrowUpDown, size: 14 }
                                                    span { class: "hidden sm:inline", {t("Reorder")} }
                                                }
                                            }
                                            if can_manage_sections {
                                                button {
                                                    r#type: "button",
                                                    class: "h-8 inline-flex items-center justify-center px-2.5 sm:px-3 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
                                                    title: t("Create group"),
                                                    aria_label: t("+ Group"),
                                                    onclick: move |_| {
                                                        structure_open.set(Some(StructureRequest {
                                                            is_group: true,
                                                            parent: None,
                                                            parent_is_group: false,
                                                            lock_parent: false,
                                                        }));
                                                    },
                                                    span { class: "sm:hidden inline-flex items-center",
                                                        Ld { icon: LdFolderPlus, size: 15 }
                                                    }
                                                    span { class: "hidden sm:inline", {t("+ Group")} }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "h-8 inline-flex items-center justify-center px-2.5 sm:px-3 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
                                                    title: t("Create section"),
                                                    aria_label: t("+ Section"),
                                                    onclick: move |_| {
                                                        structure_open.set(Some(StructureRequest {
                                                            is_group: false,
                                                            parent: None,
                                                            parent_is_group: false,
                                                            lock_parent: false,
                                                        }));
                                                    },
                                                    span { class: "sm:hidden inline-flex items-center",
                                                        Ld { icon: LdMessageSquarePlus, size: 15 }
                                                    }
                                                    span { class: "hidden sm:inline", {t("+ Section")} }
                                                }
                                            }
                                        }
                                    }
                                }

                                if in_reorder {
                                    p { class: "text-xs text-text-muted",
                                        {t("Drag items or use ↑/↓ to reorder sections and groups, then save.")}
                                    }
                                }

                                if display_groups.is_empty() && display_ungrouped.is_empty() {
                                    if board_data.spectator && board_data.is_awaiting_initial_sync() {
                                        if crate::util::spectator::is_spectator_unavailable(&board_data.owner_vk) {
                                            div { class: "rounded-xl border border-red-500/30 bg-red-500/5 p-5 space-y-3",
                                                div { class: "space-y-1",
                                                    p { class: "text-sm font-semibold text-text",
                                                        {t("Forum unavailable on Freenet")}
                                                    }
                                                    p { class: "text-xs sm:text-sm text-text-muted",
                                                        {t("This forum could not be reached on the Freenet network. It may be from an older version or no longer cached by peers.")}
                                                    }
                                                }
                                                div { class: "flex items-center gap-2 flex-wrap",
                                                    button {
                                                        r#type: "button",
                                                        class: "px-3 py-1.5 rounded-lg bg-surface hover:bg-surface-hover border border-border text-xs font-medium text-text transition-colors",
                                                        onclick: {
                                                            let ovk = board_data.owner_vk;
                                                            move |_| crate::util::spectator::retry_spectator_board(ovk)
                                                        },
                                                        {t("Retry")}
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: "px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-medium text-white transition-colors",
                                                        onclick: {
                                                            let ovk = board_data.owner_vk;
                                                            move |_| crate::util::spectator::remove_and_hide_unavailable_preview(ovk)
                                                        },
                                                        {t("Remove & hide from Explore")}
                                                    }
                                                }
                                            }
                                        } else {
                                            div { class: "rounded-xl border border-border bg-panel p-5 flex items-center gap-2.5 text-sm text-text-muted",
                                                span { class: "animate-spin w-4 h-4 border-2 border-accent border-t-transparent rounded-full flex-shrink-0" }
                                                span { {t("Loading forum from Freenet…")} }
                                            }
                                        }
                                    }
                                }

                                // Expandable / collapsible groups with full CategoryCard children
                                for (g_idx, group) in display_groups.iter().enumerate() {
                                    {
                                        let gid = group.section.id;
                                        let gname = topic_contract::section_name(&board_data, &gid)
                                            .unwrap_or_else(|| group.section.name.clone());
                                        let children: Vec<_> = if in_reorder {
                                            draft_children
                                                .read()
                                                .get(&Some(gid))
                                                .map(|ids| {
                                                    ids.iter()
                                                        .filter_map(|id| section_by_id.get(id).cloned())
                                                        .filter(|e| !e.section.is_group)
                                                        .collect::<Vec<_>>()
                                                })
                                                .unwrap_or_default()
                                        } else {
                                            sections
                                                .iter()
                                                .filter(|entry| {
                                                    !entry.section.is_group && entry.section.parent == Some(gid)
                                                })
                                                .cloned()
                                                .collect()
                                        };
                                        let child_ids: Vec<MessageId> = children.iter().map(|c| c.section.id).collect();
                                        let has_children = !children.is_empty();
                                        let collapsed = !in_reorder && has_children && board_data.collapsed_groups.contains(&gid);
                                        let toggle_handler = if !in_reorder && has_children {
                                            Some(EventHandler::new(move |()| {
                                                BOARDS.with_mut(|boards| {
                                                    if let Some(board) = boards.map.get_mut(&owner) {
                                                        if let Some(pos) = board
                                                            .collapsed_groups
                                                            .iter()
                                                            .position(|id| *id == gid)
                                                        {
                                                            board.collapsed_groups.remove(pos);
                                                        } else {
                                                            board.collapsed_groups.push(gid);
                                                        }
                                                    }
                                                });
                                                spawn(async {
                                                    let _ = save_boards_to_delegate().await;
                                                });
                                            }))
                                        } else {
                                            None
                                        };
                                        let add_section_handler = if can_manage_sections && !in_reorder {
                                            Some(EventHandler::new(move |()| {
                                                structure_open.set(Some(StructureRequest {
                                                    is_group: false,
                                                    parent: Some(gid),
                                                    parent_is_group: true,
                                                    lock_parent: false,
                                                }));
                                            }))
                                        } else {
                                            None
                                        };
                                        let group_up = if can_manage_sections && g_idx > 0 {
                                            if in_reorder {
                                                Some(EventHandler::new(move |()| {
                                                    draft_groups.with_mut(|list| {
                                                        swap_adjacent(list, gid, -1);
                                                    });
                                                }))
                                            } else {
                                                let ids = display_group_ids.clone();
                                                Some(EventHandler::new(move |()| {
                                                    let updates = sibling_swap_updates(&ids, None, gid, -1);
                                                    if updates.is_empty() {
                                                        return;
                                                    }
                                                    spawn(async move {
                                                        if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                            crate::components::app::toasts::show_error(err);
                                                        }
                                                    });
                                                }))
                                            }
                                        } else {
                                            None
                                        };
                                        let group_down = if can_manage_sections && g_idx + 1 < display_groups.len() {
                                            if in_reorder {
                                                Some(EventHandler::new(move |()| {
                                                    draft_groups.with_mut(|list| {
                                                        swap_adjacent(list, gid, 1);
                                                    });
                                                }))
                                            } else {
                                                let ids = display_group_ids.clone();
                                                Some(EventHandler::new(move |()| {
                                                    let updates = sibling_swap_updates(&ids, None, gid, 1);
                                                    if updates.is_empty() {
                                                        return;
                                                    }
                                                    spawn(async move {
                                                        if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                            crate::components::app::toasts::show_error(err);
                                                        }
                                                    });
                                                }))
                                            }
                                        } else {
                                            None
                                        };
                                        let is_group_drop_target =
                                            in_reorder && current_drag_over == Some(ReorderDropTarget::Group(gid));
                                        let is_group_dragging =
                                            in_reorder && current_drag == Some(ReorderDragItem::Group(gid));
                                        let group_dom_id = format!("group-{}", bs58::encode(gid.as_bytes()).into_string());
                                        rsx! {
                                            div { key: "{gid}", id: "{group_dom_id}", class: "space-y-2.5 scroll-mt-4",
                                                div {
                                                    class: format!(
                                                        "rounded-xl transition-all{}{}",
                                                        if is_group_dragging { " opacity-60" } else { "" },
                                                        if is_group_drop_target { " ring-2 ring-accent/70" } else { "" },
                                                    ),
                                                    draggable: in_reorder,
                                                    ondragstart: move |_| {
                                                        if in_reorder {
                                                            drag_item.set(Some(ReorderDragItem::Group(gid)));
                                                        }
                                                    },
                                                    ondragover: move |evt| {
                                                        if in_reorder && drag_item.peek().is_some() {
                                                            evt.prevent_default();
                                                            if *drag_over.peek() != Some(ReorderDropTarget::Group(gid)) {
                                                                drag_over.set(Some(ReorderDropTarget::Group(gid)));
                                                            }
                                                        }
                                                    },
                                                    ondragleave: move |_| {
                                                        if *drag_over.peek() == Some(ReorderDropTarget::Group(gid)) {
                                                            drag_over.set(None);
                                                        }
                                                    },
                                                    ondrop: move |evt| {
                                                        evt.prevent_default();
                                                        let item = *drag_item.peek();
                                                        drag_over.set(None);
                                                        drag_item.set(None);
                                                        match item {
                                                            Some(ReorderDragItem::Group(src_gid)) => {
                                                                draft_groups.with_mut(|list| {
                                                                    move_in_list(list, src_gid, gid);
                                                                });
                                                            }
                                                            Some(ReorderDragItem::Section(src_sid)) => {
                                                                draft_children.with_mut(|map| {
                                                                    move_section_draft(map, src_sid, Some(gid), None);
                                                                });
                                                            }
                                                            None => {}
                                                        }
                                                    },
                                                    ondragend: move |_| {
                                                        drag_item.set(None);
                                                        drag_over.set(None);
                                                    },
                                                    CategoryCard {
                                                        owner,
                                                        section: group.section.clone(),
                                                        display_name: gname,
                                                        can_edit: can_manage_sections,
                                                        collapsed,
                                                        on_toggle_collapsed: toggle_handler,
                                                        on_add_section: add_section_handler,
                                                        on_move_up: group_up,
                                                        on_move_down: group_down,
                                                        reorder_mode: in_reorder,
                                                        reorder_busy: is_reorder_busy,
                                                        on_click: move |_| {},
                                                    }
                                                }
                                                if !collapsed && !children.is_empty() {
                                                    div { class: "space-y-2.5",
                                                        for (c_idx, child) in children.iter().enumerate() {
                                                            {
                                                                let cid = child.section.id;
                                                                let cname = topic_contract::section_name(&board_data, &cid)
                                                                    .unwrap_or_else(|| child.section.name.clone());
                                                                let (cnt, unr, last_act, grand) = section_stats(cid);
                                                                let sec_up = if can_manage_sections && c_idx > 0 {
                                                                    if in_reorder {
                                                                        Some(EventHandler::new(move |()| {
                                                                            draft_children.with_mut(|map| {
                                                                                if let Some(list) = map.get_mut(&Some(gid)) {
                                                                                    swap_adjacent(list, cid, -1);
                                                                                }
                                                                            });
                                                                        }))
                                                                    } else {
                                                                        let ids = child_ids.clone();
                                                                        Some(EventHandler::new(move |()| {
                                                                            let updates = sibling_swap_updates(&ids, Some(gid), cid, -1);
                                                                            if updates.is_empty() {
                                                                                return;
                                                                            }
                                                                            spawn(async move {
                                                                                if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                                                    crate::components::app::toasts::show_error(err);
                                                                                }
                                                                            });
                                                                        }))
                                                                    }
                                                                } else {
                                                                    None
                                                                };
                                                                let sec_down = if can_manage_sections && c_idx + 1 < children.len() {
                                                                    if in_reorder {
                                                                        Some(EventHandler::new(move |()| {
                                                                            draft_children.with_mut(|map| {
                                                                                if let Some(list) = map.get_mut(&Some(gid)) {
                                                                                    swap_adjacent(list, cid, 1);
                                                                                }
                                                                            });
                                                                        }))
                                                                    } else {
                                                                        let ids = child_ids.clone();
                                                                        Some(EventHandler::new(move |()| {
                                                                            let updates = sibling_swap_updates(&ids, Some(gid), cid, 1);
                                                                            if updates.is_empty() {
                                                                                return;
                                                                            }
                                                                            spawn(async move {
                                                                                if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                                                    crate::components::app::toasts::show_error(err);
                                                                                }
                                                                            });
                                                                        }))
                                                                    }
                                                                } else {
                                                                    None
                                                                };
                                                                let is_sec_dragging =
                                                                    in_reorder && current_drag == Some(ReorderDragItem::Section(cid));
                                                                let is_sec_drop =
                                                                    in_reorder && current_drag_over == Some(ReorderDropTarget::Section(cid));
                                                                rsx! {
                                                                    div {
                                                                        key: "{cid}",
                                                                        class: format!(
                                                                            "rounded-xl transition-all{}{}",
                                                                            if is_sec_dragging { " opacity-60" } else { "" },
                                                                            if is_sec_drop { " ring-2 ring-accent/70" } else { "" },
                                                                        ),
                                                                        draggable: in_reorder,
                                                                        ondragstart: move |_| {
                                                                            if in_reorder {
                                                                                drag_item.set(Some(ReorderDragItem::Section(cid)));
                                                                            }
                                                                        },
                                                                        ondragover: move |evt| {
                                                                            if in_reorder && matches!(*drag_item.peek(), Some(ReorderDragItem::Section(_))) {
                                                                                evt.prevent_default();
                                                                                if *drag_over.peek() != Some(ReorderDropTarget::Section(cid)) {
                                                                                    drag_over.set(Some(ReorderDropTarget::Section(cid)));
                                                                                }
                                                                            }
                                                                        },
                                                                        ondragleave: move |_| {
                                                                            if *drag_over.peek() == Some(ReorderDropTarget::Section(cid)) {
                                                                                drag_over.set(None);
                                                                            }
                                                                        },
                                                                        ondrop: move |evt| {
                                                                            evt.prevent_default();
                                                                            let item = *drag_item.peek();
                                                                            drag_over.set(None);
                                                                            drag_item.set(None);
                                                                            if let Some(ReorderDragItem::Section(src_sid)) = item {
                                                                                draft_children.with_mut(|map| {
                                                                                    move_section_draft(map, src_sid, Some(gid), Some(cid));
                                                                                });
                                                                            }
                                                                        },
                                                                        ondragend: move |_| {
                                                                            drag_item.set(None);
                                                                            drag_over.set(None);
                                                                        },
                                                                        CategoryCard {
                                                                            owner,
                                                                            section: child.section.clone(),
                                                                            display_name: cname,
                                                                            post_count: cnt,
                                                                            unread_count: unr,
                                                                            last_activity: last_act,
                                                                            child_boards: grand,
                                                                            can_edit: can_manage_sections,
                                                                            groups: group_choices.clone(),
                                                                            allow_group_change: true,
                                                                            on_move_up: sec_up,
                                                                            on_move_down: sec_down,
                                                                            reorder_mode: in_reorder,
                                                                            reorder_busy: is_reorder_busy,
                                                                            on_child_click: {
                                                                                let nav = navigator;
                                                                                let bid = board_id.clone();
                                                                                move |target: MessageId| {
                                                                                    active_section_filter.set(Some(target));
                                                                                    page.set(0);
                                                                                    nav.push(Route::PostsInCategory {
                                                                                        board_id: bid.clone(),
                                                                                        category_id: bs58::encode(target.as_bytes()).into_string(),
                                                                                    });
                                                                                }
                                                                            },
                                                                            on_click: {
                                                                                let nav = navigator;
                                                                                let bid = board_id.clone();
                                                                                move |_| {
                                                                                    active_section_filter.set(Some(cid));
                                                                                    page.set(0);
                                                                                    nav.push(Route::PostsInCategory {
                                                                                        board_id: bid.clone(),
                                                                                        category_id: bs58::encode(cid.as_bytes()).into_string(),
                                                                                    });
                                                                                }
                                                                            },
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

                                // Ungrouped sections rendered as full CategoryCards (plus drop zone in reorder mode)
                                if !display_ungrouped.is_empty() || (in_reorder && !display_groups.is_empty()) {
                                    div {
                                        class: format!(
                                            "space-y-2.5 rounded-xl transition-all{}",
                                            if in_reorder && current_drag_over == Some(ReorderDropTarget::UngroupedZone) {
                                                " ring-2 ring-accent/70 p-2 bg-accent/5"
                                            } else {
                                                ""
                                            }
                                        ),
                                        ondragover: move |evt| {
                                            if in_reorder && matches!(*drag_item.peek(), Some(ReorderDragItem::Section(_))) {
                                                evt.prevent_default();
                                                if *drag_over.peek() != Some(ReorderDropTarget::UngroupedZone) {
                                                    drag_over.set(Some(ReorderDropTarget::UngroupedZone));
                                                }
                                            }
                                        },
                                        ondragleave: move |_| {
                                            if *drag_over.peek() == Some(ReorderDropTarget::UngroupedZone) {
                                                drag_over.set(None);
                                            }
                                        },
                                        ondrop: move |evt| {
                                            evt.prevent_default();
                                            let item = *drag_item.peek();
                                            drag_over.set(None);
                                            drag_item.set(None);
                                            if let Some(ReorderDragItem::Section(src_sid)) = item {
                                                draft_children.with_mut(|map| {
                                                    move_section_draft(map, src_sid, None, None);
                                                });
                                            }
                                        },
                                        if !display_groups.is_empty() {
                                            h3 { class: "text-sm font-semibold text-text-muted pt-1", {t("Ungrouped")} }
                                        }
                                        if display_ungrouped.is_empty() && in_reorder {
                                            div { class: "rounded-lg border border-dashed border-border/70 px-3 py-2 text-xs text-text-muted",
                                                {t("Drop a section here to move it out of its group.")}
                                            }
                                        }
                                        for (u_idx, sec) in display_ungrouped.iter().enumerate() {
                                            {
                                                let sid = sec.section.id;
                                                let sname = topic_contract::section_name(&board_data, &sid)
                                                    .unwrap_or_else(|| sec.section.name.clone());
                                                let (cnt, unr, last_act, grand) = section_stats(sid);
                                                let sec_up = if can_manage_sections && u_idx > 0 {
                                                    if in_reorder {
                                                        Some(EventHandler::new(move |()| {
                                                            draft_children.with_mut(|map| {
                                                                if let Some(list) = map.get_mut(&None) {
                                                                    swap_adjacent(list, sid, -1);
                                                                }
                                                            });
                                                        }))
                                                    } else {
                                                        let ids = display_ungrouped_ids.clone();
                                                        Some(EventHandler::new(move |()| {
                                                            let updates = sibling_swap_updates(&ids, None, sid, -1);
                                                            if updates.is_empty() {
                                                                return;
                                                            }
                                                            spawn(async move {
                                                                if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                                    crate::components::app::toasts::show_error(err);
                                                                }
                                                            });
                                                        }))
                                                    }
                                                } else {
                                                    None
                                                };
                                                let sec_down = if can_manage_sections && u_idx + 1 < display_ungrouped.len() {
                                                    if in_reorder {
                                                        Some(EventHandler::new(move |()| {
                                                            draft_children.with_mut(|map| {
                                                                if let Some(list) = map.get_mut(&None) {
                                                                    swap_adjacent(list, sid, 1);
                                                                }
                                                            });
                                                        }))
                                                    } else {
                                                        let ids = display_ungrouped_ids.clone();
                                                        Some(EventHandler::new(move |()| {
                                                            let updates = sibling_swap_updates(&ids, None, sid, 1);
                                                            if updates.is_empty() {
                                                                return;
                                                            }
                                                            spawn(async move {
                                                                if let Err(err) = topic_contract::reorder_sections(owner, updates).await {
                                                                    crate::components::app::toasts::show_error(err);
                                                                }
                                                            });
                                                        }))
                                                    }
                                                } else {
                                                    None
                                                };
                                                let is_sec_dragging =
                                                    in_reorder && current_drag == Some(ReorderDragItem::Section(sid));
                                                let is_sec_drop =
                                                    in_reorder && current_drag_over == Some(ReorderDropTarget::Section(sid));
                                                rsx! {
                                                    div {
                                                        key: "{sid}",
                                                        class: format!(
                                                            "rounded-xl transition-all{}{}",
                                                            if is_sec_dragging { " opacity-60" } else { "" },
                                                            if is_sec_drop { " ring-2 ring-accent/70" } else { "" },
                                                        ),
                                                        draggable: in_reorder,
                                                        ondragstart: move |_| {
                                                            if in_reorder {
                                                                drag_item.set(Some(ReorderDragItem::Section(sid)));
                                                            }
                                                        },
                                                        ondragover: move |evt| {
                                                            if in_reorder && matches!(*drag_item.peek(), Some(ReorderDragItem::Section(_))) {
                                                                evt.prevent_default();
                                                                evt.stop_propagation();
                                                                if *drag_over.peek() != Some(ReorderDropTarget::Section(sid)) {
                                                                    drag_over.set(Some(ReorderDropTarget::Section(sid)));
                                                                }
                                                            }
                                                        },
                                                        ondragleave: move |_| {
                                                            if *drag_over.peek() == Some(ReorderDropTarget::Section(sid)) {
                                                                drag_over.set(None);
                                                            }
                                                        },
                                                        ondrop: move |evt| {
                                                            evt.prevent_default();
                                                            evt.stop_propagation();
                                                            let item = *drag_item.peek();
                                                            drag_over.set(None);
                                                            drag_item.set(None);
                                                            if let Some(ReorderDragItem::Section(src_sid)) = item {
                                                                draft_children.with_mut(|map| {
                                                                    move_section_draft(map, src_sid, None, Some(sid));
                                                                });
                                                            }
                                                        },
                                                        ondragend: move |_| {
                                                            drag_item.set(None);
                                                            drag_over.set(None);
                                                        },
                                                        CategoryCard {
                                                            owner,
                                                            section: sec.section.clone(),
                                                            display_name: sname,
                                                            post_count: cnt,
                                                            unread_count: unr,
                                                            last_activity: last_act,
                                                            child_boards: grand,
                                                            can_edit: can_manage_sections,
                                                            groups: group_choices.clone(),
                                                            allow_group_change: true,
                                                            on_move_up: sec_up,
                                                            on_move_down: sec_down,
                                                            reorder_mode: in_reorder,
                                                            reorder_busy: is_reorder_busy,
                                                            on_child_click: {
                                                                let nav = navigator;
                                                                let bid = board_id.clone();
                                                                move |target: MessageId| {
                                                                    active_section_filter.set(Some(target));
                                                                    page.set(0);
                                                                    nav.push(Route::PostsInCategory {
                                                                        board_id: bid.clone(),
                                                                        category_id: bs58::encode(target.as_bytes()).into_string(),
                                                                    });
                                                                }
                                                            },
                                                            on_click: {
                                                                let nav = navigator;
                                                                let bid = board_id.clone();
                                                                move |_| {
                                                                    active_section_filter.set(Some(sid));
                                                                    page.set(0);
                                                                    nav.push(Route::PostsInCategory {
                                                                        board_id: bid.clone(),
                                                                        category_id: bs58::encode(sid.as_bytes()).into_string(),
                                                                    });
                                                                }
                                                            },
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

                // --- ANNOUNCEMENTS BANNER ---
                if !announcements.is_empty() {
                    div { class: "bg-amber-500/10 border border-amber-500/30 rounded-xl px-4 py-3 space-y-1.5",
                        div { class: "inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-icon-warn",
                            Ld { icon: LdMegaphone, size: 14, class: "text-icon-warn" }
                            span { {t("Announcements")} }
                        }
                        for ann in announcements.iter() {
                            {
                                let tid = bs58::encode(ann.entry.topic_id.as_bytes()).into_string();
                                let ttitle = topic_contract::read_text(&board_data, &ann.entry.title)
                                    .unwrap_or_else(|| t("Announcement"));
                                let bid = board_id.clone();
                                let nav = navigator;
                                rsx! {
                                    button {
                                        key: "ann-{tid}",
                                        r#type: "button",
                                        class: "w-full min-w-0 flex items-center gap-1.5 text-left text-sm font-medium text-text hover:text-accent transition-colors",
                                        title: "{ttitle}",
                                        onclick: move |_| {
                                            nav.push(Route::Topic {
                                                board_id: bid.clone(),
                                                topic_id: tid.clone(),
                                            });
                                        },
                                        Ld { icon: LdMegaphone, size: 13, class: "text-icon-warn flex-shrink-0" }
                                        span { class: "min-w-0 line-clamp-2 break-words", "{ttitle}" }
                                    }
                                }
                            }
                        }
                    }
                }

                // --- TOPICS LIST HEADER + SORT TOGGLE ---
                if !(board_data.spectator && board_data.is_awaiting_initial_sync()) {
                    div { class: "flex items-center justify-between gap-3 flex-wrap pt-1",
                        h2 { class: "text-base font-semibold text-text",
                            {if active_filter.is_some() {
                                tf("Topics ({count})", &[("count", &total.to_string())])
                            } else {
                                tf("Recent Topics ({count})", &[("count", &total.to_string())])
                            }}
                        }
                        div { class: "flex items-center gap-1 text-xs",
                            button {
                                r#type: "button",
                                class: if current_sort == SortMode::RecentActivity {
                                    "px-2.5 py-1 rounded-md bg-accent/20 text-accent font-medium"
                                } else {
                                    "px-2.5 py-1 rounded-md bg-surface text-text-muted hover:text-text"
                                },
                                onclick: move |_| sort_mode.set(SortMode::RecentActivity),
                                {t("Recent activity")}
                            }
                            button {
                                r#type: "button",
                                class: if current_sort == SortMode::Newest {
                                    "px-2.5 py-1 rounded-md bg-accent/20 text-accent font-medium"
                                } else {
                                    "px-2.5 py-1 rounded-md bg-surface text-text-muted hover:text-text"
                                },
                                onclick: move |_| sort_mode.set(SortMode::Newest),
                                {t("Newest")}
                            }
                        }
                    }
                    if !board_tags.is_empty()
                        || any_solved
                        || any_recommended
                        || has_overlay_subs
                        || active_tag_filter.is_some()
                        || filter_solved_only
                        || filter_recommended_only
                    {
                        div { class: "flex items-center gap-1.5 flex-wrap text-xs",
                            button {
                                r#type: "button",
                                class: if active_tag_filter.is_none() && !filter_solved_only && !filter_recommended_only {
                                    "px-2 py-0.5 rounded-full bg-accent text-white font-medium"
                                } else {
                                    "px-2 py-0.5 rounded-full bg-surface border border-border text-text-muted hover:text-text"
                                },
                                onclick: move |_| {
                                    selected_tag.set(None);
                                    only_solved.set(false);
                                    only_recommended.set(false);
                                    page.set(0);
                                },
                                {t("All")}
                            }
                            if any_recommended || filter_recommended_only || has_overlay_subs {
                                button {
                                    r#type: "button",
                                    class: if filter_recommended_only {
                                        "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500 text-white font-medium"
                                    } else {
                                        "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/10 border border-amber-500/35 text-amber-500 hover:bg-amber-500/20 font-medium"
                                    },
                                    onclick: move |_| {
                                        let next = !*only_recommended.peek();
                                        only_recommended.set(next);
                                        page.set(0);
                                    },
                                    "★ " {t("Recommended")}
                                }
                            }
                            if any_solved || filter_solved_only {
                                button {
                                    r#type: "button",
                                    class: if filter_solved_only {
                                        "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-600 text-white font-medium"
                                    } else {
                                        "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-500 hover:bg-emerald-500/20 font-medium"
                                    },
                                    onclick: move |_| {
                                        let next = !*only_solved.peek();
                                        only_solved.set(next);
                                        page.set(0);
                                    },
                                    "✓ " {t("Solved")}
                                }
                            }
                            for tg in board_tags.iter() {
                                {
                                    let is_selected = active_tag_filter.as_deref() == Some(tg.as_str());
                                    let tg_click = tg.clone();
                                    rsx! {
                                        button {
                                            key: "filter-tag-{tg}",
                                            r#type: "button",
                                            class: if is_selected {
                                                "px-2 py-0.5 rounded-full bg-accent text-white font-medium"
                                            } else {
                                                "px-2 py-0.5 rounded-full bg-accent/10 border border-accent/25 text-accent hover:bg-accent/20"
                                            },
                                            onclick: move |_| {
                                                let cur = selected_tag.peek().clone();
                                                if cur.as_deref() == Some(tg_click.as_str()) {
                                                    selected_tag.set(None);
                                                } else {
                                                    selected_tag.set(Some(tg_click.clone()));
                                                }
                                                page.set(0);
                                            },
                                            "#{tg}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // --- CONTRACT-ENFORCED EPHEMERAL DISCUSSIONS ---
                {
                    let eph_topics = crate::components::app::ephemeral_contract::active_ephemeral_topics(
                        owner,
                        active_filter,
                    );
                    let now_eph = fora_core::board_state::rate_limit::system_time_ms(
                        crate::util::get_current_system_time(),
                    );
                    if !eph_topics.is_empty() {
                        rsx! {
                            div { class: "flex flex-col gap-2",
                                for eph in eph_topics {
                                    {
                                        let eph_tid = bs58::encode(eph.topic_id).into_string();
                                        let eph_title = crate::components::app::ephemeral_contract::decode_ephemeral_text(
                                            &board_data,
                                            &eph.title,
                                        )
                                        .unwrap_or_else(|| t("Untitled"));
                                        let eph_exp = match eph.mode {
                                            fora_ephemeral_core::EphemeralModeV1::TopicFromCreation => {
                                                eph.created_at_ms.saturating_add(eph.ttl_ms)
                                            }
                                            _ => eph.last_activity_ms.saturating_add(eph.ttl_ms),
                                        };
                                        let rem = crate::components::app::ephemeral_contract::format_remaining_ttl(
                                            eph_exp,
                                            now_eph,
                                        );
                                        let bid_eph = board_id.clone();
                                        let nav_eph = navigator;
                                        rsx! {
                                            div {
                                                key: "eph-row-{eph_tid}",
                                                class: "bg-panel border border-amber-500/40 rounded-xl px-4 py-3 hover:border-amber-500/70 hover:bg-surface/30 transition-colors cursor-pointer flex items-center justify-between gap-3",
                                                onclick: move |_| {
                                                    nav_eph.push(Route::EphemeralTopic {
                                                        board_id: bid_eph.clone(),
                                                        topic_id: eph_tid.clone(),
                                                    });
                                                },
                                                div { class: "min-w-0 flex items-center gap-2 flex-wrap",
                                                    span { class: "text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-500 border border-amber-500/35 font-semibold flex-shrink-0",
                                                        "⏱ " {t("Ephemeral")}
                                                    }
                                                    span { class: "text-sm sm:text-base font-semibold text-text truncate min-w-0",
                                                        "{eph_title}"
                                                    }
                                                }
                                                span { class: "text-[11px] font-mono text-amber-500 flex-shrink-0",
                                                    if eph.keep_op_forever && eph.mode == fora_ephemeral_core::EphemeralModeV1::PerMessage {
                                                        {t("OP fixed")}
                                                    } else {
                                                        "{rem}"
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

                // --- FORUM-STYLE TOPIC ROWS (PostRow) ---
                if board_data.spectator && board_data.is_awaiting_initial_sync() {
                    // Loading / unavailable card is already shown above.
                } else if visible.is_empty() {
                    p { class: "text-text-muted text-sm", {t("No topics yet. Use New Topic to start the first discussion.")} }
                } else {
                    div { class: "flex flex-col gap-2",
                        for entry in visible {
                            {
                                let entry_value = entry.entry.clone();
                                let topics_idx = &board_data.board_state.topics;
                                let tid_val = entry_value.topic_id;
                                let title = topic_contract::read_text(&board_data, &entry_value.title)
                                    .unwrap_or_else(|| t("Untitled"));
                                let preview = topic_contract::read_text(&board_data, &entry_value.preview)
                                    .map(|raw| crate::util::mentions::readable_mentions(&raw))
                                    .unwrap_or_default();
                                let author_nickname =
                                    board_data.display_nickname(entry_value.author);
                                let author_nick_missing = author_nickname.is_none();
                                let author_nick_loading = author_nick_missing
                                    && crate::components::app::profile_contract::is_nickname_loading(
                                        owner,
                                        entry_value.author,
                                    );
                                let author_title = if author_nick_loading {
                                    t("Looking up nickname on Freenet…")
                                } else if author_nick_missing {
                                    t("This member has not published a nickname yet")
                                } else {
                                    String::new()
                                };
                                let author = author_nickname
                                    .unwrap_or_else(|| short_id(entry_value.author));
                                let avatar = member_avatar_url(&board_data, entry_value.author);
                                let section_label = topics_idx
                                    .section_of(&tid_val)
                                    .0
                                    .and_then(|id| topic_contract::section_name(&board_data, &id));
                                let pinned = topics_idx.is_pinned(&tid_val);
                                let closed = topics_idx.is_closed(&tid_val);
                                let announced = topics_idx.is_announced(&tid_val);
                                let part = topics_idx.part_of(&tid_val);
                                let cached_head = topic_contract::topic_head(owner, tid_val);
                                let auto_mod = cached_head
                                    .as_ref()
                                    .and_then(|h| h.header.as_ref())
                                    .is_some_and(|h| h.header.auto_moderated);
                                let thumb_image = cached_head.as_ref().and_then(|h| {
                                    crate::components::app::topic_contract::effective_topic_images(
                                        &board_data,
                                        h,
                                    )
                                    .into_iter()
                                    .find(|img| img.thumb.is_some())
                                });
                                let topic_activity = topics_idx.activity_for(&tid_val);
                                let reply_count = topic_activity
                                    .map(|activity| activity.activity.reply_count)
                                    .unwrap_or(0);
                                let pending = topic_activity
                                    .map(|activity| activity.activity.pending_approvals)
                                    .unwrap_or(0);
                                let cached_reply =
                                    topic_contract::latest_loaded_reply_info(owner, tid_val);
                                let (last_author_id, last_at, last_post_id, has_replies) =
                                    topic_contract::resolve_topic_last_post(
                                        entry_value.author,
                                        entry_value.created_at,
                                        topic_activity,
                                        cached_reply,
                                    );
                                let last_author_nickname =
                                    board_data.display_nickname(last_author_id);
                                let last_author_nick_loading = last_author_nickname.is_none()
                                    && crate::components::app::profile_contract::is_nickname_loading(
                                        owner,
                                        last_author_id,
                                    );
                                let last_author = last_author_nickname
                                    .unwrap_or_else(|| short_id(last_author_id));
                                let last_post_tooltip = format!(
                                    "{} · {}",
                                    t("Jump to last post"),
                                    format_full_time(last_at)
                                );
                                let unread = last_at > board_data.topic_last_read(&tid_val);
                                let topic_meta = topic_meta_contract::effective_topic_meta(&board_data, tid_val);
                                let topic_overlay = crate::components::app::mod_overlay_contract::evaluate_topic_overlays(
                                    &board_data,
                                    tid_val,
                                    Some(entry_value.author),
                                );
                                let topic_id_str = bs58::encode(tid_val.as_bytes()).into_string();
                                let is_topic_soft_hidden = topic_overlay.is_soft_hidden
                                    && !revealed_soft_topics.read().contains(&tid_val);
                                let is_quoted = QUOTE_COLLECTION
                                    .read()
                                    .iter()
                                    .any(|q| q.target == tid_val);
                                let bid_nav = board_id.clone();
                                let tid_nav = topic_id_str.clone();
                                let bid_jump_desktop = board_id.clone();
                                let tid_jump_desktop = topic_id_str.clone();
                                let bid_jump_mobile = board_id.clone();
                                let tid_jump_mobile = topic_id_str.clone();
                                let nav = navigator;
                                let bid_link = board_id.clone();
                                let tid_link = topic_id_str.clone();
                                let author_quote = author.clone();
                                let body_quote = if preview.is_empty() {
                                    title.clone()
                                } else {
                                    preview.clone()
                                };

                                if is_topic_soft_hidden {
                                    let attribution = topic_overlay
                                        .hidden_by
                                        .iter()
                                        .map(|h| {
                                            if h.is_team {
                                                tf("team {name}", &[("name", &h.overlay_name)])
                                            } else {
                                                h.overlay_name.clone()
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    rsx! {
                                        div {
                                            key: "soft-hidden-topic-{topic_id_str}",
                                            class: "bg-surface/40 border border-border/60 rounded-xl px-4 py-2 text-xs text-text-muted flex items-center justify-between gap-2 flex-wrap",
                                            span {
                                                {tf("Topic hidden by {by}", &[("by", &attribution)])}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "text-accent hover:underline font-medium",
                                                onclick: move |_| {
                                                    revealed_soft_topics.write().insert(tid_val);
                                                },
                                                {t("Show")}
                                            }
                                        }
                                    }
                                } else {
                                rsx! {
                                    div {
                                        key: "{topic_id_str}",
                                        class: "bg-panel border border-border/70 rounded-xl px-4 py-3 hover:border-accent/50 hover:bg-surface/30 transition-colors cursor-pointer",
                                        title: "{preview}",
                                        onclick: move |_| {
                                            *PENDING_TOPIC_JUMP.write() = None;
                                            nav.push(Route::Topic {
                                                board_id: bid_nav.clone(),
                                                topic_id: tid_nav.clone(),
                                            });
                                        },
                                        div { class: "flex items-center gap-3",
                                            if let Some(img) = thumb_image {
                                                TopicThumb { image: img }
                                            }
                                            img {
                                                src: "{avatar}",
                                                class: "w-8 h-8 rounded-full flex-shrink-0",
                                                alt: "",
                                            }
                                            div { class: "flex-1 min-w-0",
                                                div { class: "flex flex-wrap items-center gap-x-2 gap-y-0.5",
                                                    if pinned {
                                                        span { class: "inline-flex items-center", title: t("Pinned"),
                                                            Ld { icon: LdPin, size: 13, class: "text-accent" }
                                                        }
                                                    }
                                                    if closed {
                                                        span { class: "inline-flex items-center", title: t("Closed"),
                                                            Ld { icon: LdLock, size: 13, class: "text-icon-warn" }
                                                        }
                                                    }
                                                    if announced {
                                                        span { class: "inline-flex items-center", title: t("Announcement"),
                                                            Ld { icon: LdMegaphone, size: 13, class: "text-icon-warn" }
                                                        }
                                                    }
                                                    if auto_mod {
                                                        span { class: "inline-flex items-center", title: t("Auto-moderated: the author can delete replies"),
                                                            Ld { icon: LdShieldCheck, size: 13, class: "text-accent" }
                                                        }
                                                    }
                                                    if pending > 0 {
                                                        span { class: "text-xs text-amber-400", {tf("{count} pending", &[("count", &pending.to_string())])} }
                                                    }
                                                    {
                                                        let (topic_icon_opt, display_title) =
                                                            crate::components::category_card::split_topic_icon(&title);
                                                        rsx! {
                                                            if let Some((icon_glyph, icon_label)) = topic_icon_opt {
                                                                span {
                                                                    class: "inline-flex items-center justify-center w-5 h-5 rounded bg-surface border border-border/70 text-sm flex-shrink-0",
                                                                    title: t(icon_label),
                                                                    aria_label: t(icon_label),
                                                                    "{icon_glyph}"
                                                                }
                                                            }
                                                            span { class: "text-base font-semibold text-text truncate min-w-0 max-w-full", "{display_title}" }
                                                        }
                                                    }
                                                    if unread {
                                                        span { class: "text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-accent/20 text-accent", {t("New")} }
                                                    }
                                                    if active_filter.is_none() {
                                                        if let Some(sec_name) = section_label.as_ref() {
                                                            span { class: "text-[10px] px-1.5 py-0.5 rounded bg-surface border border-border text-text-muted",
                                                                "{sec_name}"
                                                            }
                                                        }
                                                    }
                                                    if topic_meta.accepted_answer.is_some() {
                                                        span { class: "text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-500 border border-emerald-500/30 font-semibold",
                                                            "✓ " {t("Solved")}
                                                        }
                                                    }
                                                    for end in topic_overlay.endorsements.iter().take(2) {
                                                        {
                                                            let rec_text = if end.is_team {
                                                                tf("Recommended by team {name}", &[("name", &end.overlay_name)])
                                                            } else {
                                                                tf("Recommended by {name}", &[("name", &end.overlay_name)])
                                                            };
                                                            rsx! {
                                                                span {
                                                                    key: "row-end-{topic_id_str}-{end.founder_id_b58}",
                                                                    class: "text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-500 border border-amber-500/30 font-semibold",
                                                                    title: end.label.clone().unwrap_or_default(),
                                                                    "★ {rec_text}"
                                                                }
                                                            }
                                                        }
                                                    }
                                                    for tg in topic_meta.tags.iter() {
                                                        {
                                                            let tg_click = tg.clone();
                                                            rsx! {
                                                                button {
                                                                    key: "row-tag-{topic_id_str}-{tg}",
                                                                    r#type: "button",
                                                                    class: "text-[10px] px-1.5 py-0.5 rounded bg-accent/10 text-accent border border-accent/20 hover:bg-accent/20 transition-colors",
                                                                    onclick: move |evt| {
                                                                        evt.stop_propagation();
                                                                        selected_tag.set(Some(tg_click.clone()));
                                                                        page.set(0);
                                                                    },
                                                                    "#{tg}"
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                div { class: "mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-text-muted",
                                                    span {
                                                        class: "inline-flex items-center gap-1 min-w-0 max-w-full",
                                                        title: "{author_title}",
                                                        span { class: "truncate", {tf("by {author}", &[("author", &author)])} }
                                                        if author_nick_loading {
                                                            span {
                                                                class: "inline-block w-2.5 h-2.5 rounded-full border border-current border-t-transparent animate-spin opacity-70 flex-shrink-0",
                                                                aria_hidden: "true",
                                                            }
                                                        }
                                                    }
                                                    span { class: "whitespace-nowrap",
                                                        {if reply_count == 1 { t("1 reply") } else { tf("{count} replies", &[("count", &reply_count.to_string())]) }}
                                                    }
                                                    // Mobile-only compact last-post indicator (desktop uses the dedicated right column below)
                                                    if has_replies {
                                                        span { class: "md:hidden", "·" }
                                                        button {
                                                            r#type: "button",
                                                            class: "md:hidden inline-flex items-center gap-1 text-left text-text-muted hover:text-accent transition-colors min-w-0 max-w-full cursor-pointer",
                                                            title: "{last_post_tooltip}",
                                                            aria_label: t("Jump to last post"),
                                                            onclick: move |evt| {
                                                                evt.stop_propagation();
                                                                *PENDING_TOPIC_JUMP.write() = Some(TopicJumpTarget {
                                                                    board_owner: owner,
                                                                    topic_id: tid_val,
                                                                    post_id: last_post_id,
                                                                });
                                                                nav.push(Route::Topic {
                                                                    board_id: bid_jump_mobile.clone(),
                                                                    topic_id: tid_jump_mobile.clone(),
                                                                });
                                                            },
                                                            span { class: "truncate", {tf("Last: {author}", &[("author", &last_author)])} }
                                                            if last_author_nick_loading {
                                                                span {
                                                                    class: "inline-block w-2.5 h-2.5 rounded-full border border-current border-t-transparent animate-spin opacity-70 flex-shrink-0",
                                                                    aria_hidden: "true",
                                                                }
                                                            }
                                                            span { class: "whitespace-nowrap flex-shrink-0", "· {format_time(last_at)}" }
                                                        }
                                                    } else {
                                                        span { class: "md:hidden inline-flex items-center gap-x-1.5 whitespace-nowrap",
                                                            span { "·" }
                                                            span {
                                                                title: "{format_full_time(last_at)}",
                                                                "{format_time(last_at)}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }

                                            // Desktop BitcoinTalk-style Last Post column (clickable jump to last post)
                                            button {
                                                r#type: "button",
                                                class: "hidden md:flex flex-col items-end justify-center text-right w-40 lg:w-48 flex-shrink-0 min-w-0 px-2 py-1 rounded-lg hover:bg-surface/70 transition-colors cursor-pointer group",
                                                title: "{last_post_tooltip}",
                                                aria_label: format!("{} — {}", t("Jump to last post"), last_author),
                                                onclick: move |evt| {
                                                    evt.stop_propagation();
                                                    *PENDING_TOPIC_JUMP.write() = Some(TopicJumpTarget {
                                                        board_owner: owner,
                                                        topic_id: tid_val,
                                                        post_id: last_post_id,
                                                    });
                                                    nav.push(Route::Topic {
                                                        board_id: bid_jump_desktop.clone(),
                                                        topic_id: tid_jump_desktop.clone(),
                                                    });
                                                },
                                                span { class: "text-xs font-medium text-text group-hover:text-accent transition-colors whitespace-nowrap",
                                                    "{format_time(last_at)}"
                                                }
                                                span { class: "mt-0.5 inline-flex items-center justify-end gap-1 text-[11px] text-text-muted min-w-0 max-w-full",
                                                    span { class: "truncate", {tf("by {author}", &[("author", &last_author)])} }
                                                    if last_author_nick_loading {
                                                        span {
                                                            class: "inline-block w-2.5 h-2.5 rounded-full border border-current border-t-transparent animate-spin opacity-70 flex-shrink-0",
                                                            aria_hidden: "true",
                                                        }
                                                    }
                                                }
                                            }

                                            // Quick action buttons (quote, copy link, report, mod flags)
                                            div {
                                                class: "flex items-center gap-1 flex-shrink-0",
                                                onclick: move |evt| evt.stop_propagation(),
                                                if can_compose {
                                                    button {
                                                        r#type: "button",
                                                        class: if is_quoted {
                                                            "hidden md:inline-flex p-1.5 text-xs rounded bg-accent/20 text-accent"
                                                        } else {
                                                            "hidden md:inline-flex p-1.5 text-xs rounded text-text-muted hover:text-text hover:bg-surface"
                                                        },
                                                        title: t("Quote this topic"),
                                                        aria_label: t("Quote this topic"),
                                                        onclick: {
                                                            let author_quote = author_quote.clone();
                                                            let body_quote = body_quote.clone();
                                                            move |_| {
                                                                QUOTE_COLLECTION.with_mut(|list| {
                                                                    if let Some(pos) = list.iter().position(|q| q.target == tid_val) {
                                                                        list.remove(pos);
                                                                    } else {
                                                                        list.push(QuoteRequest {
                                                                            target: tid_val,
                                                                            author: author_quote.clone(),
                                                                            body: body_quote.clone(),
                                                                        });
                                                                    }
                                                                });
                                                            }
                                                        },
                                                        Ld { icon: LdQuote, size: 14, class: if is_quoted { "text-accent" } else { "" } }
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "p-1.5 text-xs rounded text-text-muted hover:text-accent hover:bg-surface inline-flex items-center justify-center",
                                                    title: t("Copy link"),
                                                    aria_label: t("Copy link"),
                                                    onclick: move |_| {
                                                        let url = crate::util::freenet_open_url(&format!(
                                                            "/forum/{bid_link}/topic/{tid_link}"
                                                        ));
                                                        crate::util::copy_to_clipboard(&url);
                                                        crate::components::app::toasts::show(t("Link copied"));
                                                    },
                                                    Ld { icon: LdLink, size: 14 }
                                                }
                                                if can_compose {
                                                    button {
                                                        r#type: "button",
                                                        class: "hidden md:inline-flex p-1.5 text-xs rounded text-text-muted hover:text-icon-danger hover:bg-surface items-center justify-center",
                                                        title: t("Report topic"),
                                                        aria_label: t("Report topic"),
                                                        onclick: move |_| {
                                                            crate::components::confirm_modal::ask_confirm_with_input(
                                                                t("Report topic"),
                                                                t("Why are you reporting this topic?"),
                                                                t("Report"),
                                                                t("Reason"),
                                                                t("Why are you reporting this topic?"),
                                                                move |reason| {
                                                                    let reason = reason.trim().to_string();
                                                                    if reason.is_empty() {
                                                                        crate::components::app::toasts::show_error(
                                                                            t("Please enter a reason for the report."),
                                                                        );
                                                                        return;
                                                                    }
                                                                    spawn(async move {
                                                                        match topic_contract::report_post(
                                                                            owner,
                                                                            tid_val,
                                                                            None,
                                                                            ReportReason::Other,
                                                                            reason,
                                                                        )
                                                                        .await
                                                                        {
                                                                            Ok(()) => {
                                                                                crate::components::app::toasts::show(
                                                                                    t("Report submitted."),
                                                                                );
                                                                            }
                                                                            Err(e) => {
                                                                                crate::components::app::toasts::show_error(
                                                                                    tf("Could not submit report: {err}", &[("err", &e)]),
                                                                                );
                                                                            }
                                                                        }
                                                                    });
                                                                },
                                                            );
                                                        },
                                                        Ld { icon: LdFlag, size: 14 }
                                                    }
                                                }
                                                {
                                                    let has_mod_actions = is_owner;
                                                    let show_dots_desktop = has_mod_actions;
                                                    let show_dots_mobile = has_mod_actions || can_compose;
                                                    let dots_visibility_class = if show_dots_desktop {
                                                        "relative"
                                                    } else {
                                                        "relative md:hidden"
                                                    };
                                                    let menu_is_open = *mod_menu_topic.read() == Some(tid_val);
                                                    rsx! {
                                                        if show_dots_mobile {
                                                            div { class: "{dots_visibility_class}",
                                                                button {
                                                                    r#type: "button",
                                                                    class: if menu_is_open {
                                                                        "px-2 py-1 text-sm leading-none rounded bg-accent/15 text-accent"
                                                                    } else {
                                                                        "px-2 py-1 text-sm leading-none rounded text-text-muted hover:text-text hover:bg-surface"
                                                                    },
                                                                    title: t("Topic actions"),
                                                                    aria_label: t("Topic actions"),
                                                                    onclick: move |_| {
                                                                        let next = if *mod_menu_topic.peek() == Some(tid_val) {
                                                                            None
                                                                        } else {
                                                                            Some(tid_val)
                                                                        };
                                                                        mod_menu_topic.set(next);
                                                                    },
                                                                    Ld { icon: LdEllipsisVertical, size: 15 }
                                                                }
                                                                if menu_is_open {
                                                                    div {
                                                                        class: "fixed inset-0 z-30",
                                                                        onclick: move |_| mod_menu_topic.set(None),
                                                                    }
                                                                    div {
                                                                        class: "absolute end-0 top-full mt-1 z-40 w-44 max-w-[calc(100vw-1rem)] rounded-lg border border-border bg-panel shadow-xl overflow-hidden text-xs text-start",
                                                                        onclick: move |evt| evt.stop_propagation(),
                                                                        if can_compose {
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "md:hidden w-full flex items-center gap-2 px-3 py-2 text-left text-text hover:bg-surface transition-colors",
                                                                                onclick: {
                                                                                    let author_quote = author_quote.clone();
                                                                                    let body_quote = body_quote.clone();
                                                                                    move |_| {
                                                                                        mod_menu_topic.set(None);
                                                                                        QUOTE_COLLECTION.with_mut(|list| {
                                                                                            if let Some(pos) = list.iter().position(|q| q.target == tid_val) {
                                                                                                list.remove(pos);
                                                                                            } else {
                                                                                                list.push(QuoteRequest {
                                                                                                    target: tid_val,
                                                                                                    author: author_quote.clone(),
                                                                                                    body: body_quote.clone(),
                                                                                                });
                                                                                            }
                                                                                        });
                                                                                    }
                                                                                },
                                                                                Ld { icon: LdQuote, size: 14, class: "text-accent" }
                                                                                span { {if is_quoted { t("Remove quote") } else { t("Quote topic") }} }
                                                                            }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "md:hidden w-full flex items-center gap-2 px-3 py-2 text-left text-icon-danger hover:bg-surface transition-colors border-t border-border/50",
                                                                                onclick: move |_| {
                                                                                    mod_menu_topic.set(None);
                                                                                    crate::components::confirm_modal::ask_confirm_with_input(
                                                                                        t("Report topic"),
                                                                                        t("Why are you reporting this topic?"),
                                                                                        t("Report"),
                                                                                        t("Reason"),
                                                                                        t("Why are you reporting this topic?"),
                                                                                        move |reason| {
                                                                                            let reason = reason.trim().to_string();
                                                                                            if reason.is_empty() {
                                                                                                crate::components::app::toasts::show_error(
                                                                                                    t("Please enter a reason for the report."),
                                                                                                );
                                                                                                return;
                                                                                            }
                                                                                            spawn(async move {
                                                                                                match topic_contract::report_post(
                                                                                                    owner,
                                                                                                    tid_val,
                                                                                                    None,
                                                                                                    ReportReason::Other,
                                                                                                    reason,
                                                                                                )
                                                                                                .await
                                                                                                {
                                                                                                    Ok(()) => {
                                                                                                        crate::components::app::toasts::show(
                                                                                                            t("Report submitted."),
                                                                                                        );
                                                                                                    }
                                                                                                    Err(e) => {
                                                                                                        crate::components::app::toasts::show_error(
                                                                                                            tf("Could not submit report: {err}", &[("err", &e)]),
                                                                                                        );
                                                                                                    }
                                                                                                }
                                                                                            });
                                                                                        },
                                                                                    );
                                                                                },
                                                                                Ld { icon: LdFlag, size: 14, class: "text-icon-danger" }
                                                                                span { {t("Report")} }
                                                                            }
                                                                        }
                                                                        if is_owner {
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "w-full flex items-center gap-2 px-3 py-2 text-left text-text hover:bg-surface transition-colors border-t border-border/50 first:border-t-0",
                                                                                onclick: move |_| {
                                                                                    mod_menu_topic.set(None);
                                                                                    spawn(async move {
                                                                                        if let Err(err) = topic_contract::set_flag(
                                                                                            owner,
                                                                                            tid_val,
                                                                                            part,
                                                                                            TopicFlagKind::Pinned,
                                                                                            !pinned,
                                                                                        )
                                                                                        .await
                                                                                        {
                                                                                            crate::components::app::toasts::show_error(err);
                                                                                        }
                                                                                    });
                                                                                },
                                                                                Ld { icon: LdPin, size: 14, class: "text-accent" }
                                                                                span { {if pinned { t("Unpin topic") } else { t("Pin topic") }} }
                                                                            }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "w-full flex items-center gap-2 px-3 py-2 text-left text-text hover:bg-surface transition-colors border-t border-border/50",
                                                                                onclick: move |_| {
                                                                                    mod_menu_topic.set(None);
                                                                                    spawn(async move {
                                                                                        if let Err(err) = topic_contract::set_flag(
                                                                                            owner,
                                                                                            tid_val,
                                                                                            part,
                                                                                            TopicFlagKind::Closed,
                                                                                            !closed,
                                                                                        )
                                                                                        .await
                                                                                        {
                                                                                            crate::components::app::toasts::show_error(err);
                                                                                        }
                                                                                    });
                                                                                },
                                                                                Ld { icon: LdLock, size: 14, class: "text-icon-warn" }
                                                                                span { {if closed { t("Reopen topic") } else { t("Close topic") }} }
                                                                            }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "w-full flex items-center gap-2 px-3 py-2 text-left text-text hover:bg-surface transition-colors border-t border-border/50",
                                                                                onclick: move |_| {
                                                                                    mod_menu_topic.set(None);
                                                                                    spawn(async move {
                                                                                        if let Err(err) = topic_contract::set_flag(
                                                                                            owner,
                                                                                            tid_val,
                                                                                            part,
                                                                                            TopicFlagKind::Announced,
                                                                                            !announced,
                                                                                        )
                                                                                        .await
                                                                                        {
                                                                                            crate::components::app::toasts::show_error(err);
                                                                                        }
                                                                                    });
                                                                                },
                                                                                Ld { icon: LdMegaphone, size: 14, class: "text-icon-warn" }
                                                                                span { {if announced { t("Unannounce") } else { t("Announce") }} }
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
                                }
                            }
                        }
                    }
                }

                // --- PAGINATION ---
                if pages > 1 {
                    div { class: "flex items-center justify-center gap-3",
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 rounded-lg border border-border text-sm text-text disabled:opacity-40",
                            disabled: current_page == 0,
                            onclick: move |_| page.set(current_page.saturating_sub(1)),
                            {t("Previous")}
                        }
                        span { class: "text-xs text-text-muted", {tf("Page {current} of {total}", &[("current", &(current_page + 1).to_string()), ("total", &pages.to_string())])} }
                        button {
                            r#type: "button",
                            class: "px-3 py-1.5 rounded-lg border border-border text-sm text-text disabled:opacity-40",
                            disabled: current_page + 1 >= pages,
                            onclick: move |_| page.set((current_page + 1).min(pages - 1)),
                            {t("Next")}
                        }
                    }
                }

                if crate::components::app::section_contract::has_more_pages(owner) {
                    div { class: "flex items-center justify-center",
                        button {
                            r#type: "button",
                            class: "px-4 py-2 rounded-lg border border-border text-sm text-text disabled:opacity-50",
                            disabled: *loading_more.read(),
                            onclick: move |_| {
                                if *loading_more.read() {
                                    return;
                                }
                                loading_more.set(true);
                                spawn(async move {
                                    let _ = crate::components::app::section_contract::load_next_pages(
                                        owner, 4,
                                    )
                                    .await;
                                    loading_more.set(false);
                                });
                            },
                            {if *loading_more.read() { t("Loading older topics…") } else { t("Load older topics") }}
                        }
                    }
                }

                if active_filter.is_some() {
                    crate::components::fork_modal::ArchivedTopicsPanel {
                        board_vk: owner,
                        section_id: active_filter,
                        can_participate: can_compose,
                    }
                }

                StructureModal { open: structure_open, owner }
            }
            if !composing {
                crate::components::app::AppFooter {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::should_prioritize_pinned_topics;

    #[test]
    fn recent_topics_on_sectioned_forum_does_not_force_pinned_to_top() {
        assert!(!should_prioritize_pinned_topics(false, true));
        assert!(should_prioritize_pinned_topics(true, true));
        assert!(should_prioritize_pinned_topics(false, false));
        assert!(should_prioritize_pinned_topics(true, false));
    }
}
