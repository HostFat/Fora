//! Classic forum board home & section view (`TopicIndexView`) backed by
//! `SectionedTopicIndex` contracts.

use crate::components::app::chat_delegate::save_boards_to_delegate;
use crate::components::app::topic_contract;
use crate::components::app::{
    set_reading_width, QuoteRequest, Route, BOARDS, COMPOSE_REQUEST, CURRENT_BOARD,
    QUOTE_COLLECTION, READING_WIDTH,
};
use crate::components::category_card::CategoryCard;
use crate::components::compose_modal::ComposeTopicModal;
use crate::components::conversation::image_composer::TopicThumb;
use crate::components::icons::Ld;
use crate::components::structure_modal::{StructureModal, StructureRequest};
use crate::i18n::{t, tf};
use crate::util::avatar::get_avatar;
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdBellPlus, LdBellRing, LdEllipsisVertical, LdFlag, LdFolderPlus, LdHome, LdLink, LdLock,
    LdMegaphone, LdMessageSquarePlus, LdPin, LdQuote, LdShieldCheck, LdSquarePen,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::reports::ReportReason;
use fora_core::board_state::topics::TopicFlagKind;
use fora_core::board_state::BoardModeV1;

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
    #[props(default)] initial_section_id: Option<String>,
) -> Element {
    let mut page = use_signal(|| 0usize);
    let mut active_section_filter = use_signal(|| {
        initial_section_id
            .as_deref()
            .and_then(decode_section_id)
    });
    let mut sort_mode = use_signal(|| SortMode::RecentActivity);
    let mut loading_more = use_signal(|| false);
    let mut compose_open = use_signal(|| false);
    let mut structure_open = use_signal(|| None::<StructureRequest>);
    let mut mod_menu_topic = use_signal(|| None::<MessageId>);
    let navigator = navigator();

    let mut last_initial_section = use_signal(|| initial_section_id.clone());
    if *last_initial_section.peek() != initial_section_id {
        last_initial_section.set(initial_section_id.clone());
        active_section_filter.set(initial_section_id.as_deref().and_then(decode_section_id));
        page.set(0);
    }

    let mut last_compose_req = use_signal(|| *COMPOSE_REQUEST.read());
    use_effect(move || {
        let req = *COMPOSE_REQUEST.read();
        if req != *last_compose_req.peek() {
            last_compose_req.set(req);
            compose_open.set(true);
        }
    });

    let board = use_memo(move || {
        let current = CURRENT_BOARD.read();
        let Some(key) = current.owner_key else {
            return None;
        };
        BOARDS
            .read()
            .map
            .get(&key)
            .cloned()
            .map(|board| board.with_merged_topics())
    });

    let mut last_board_key = use_signal(|| CURRENT_BOARD.read().owner_key);
    use_effect(move || {
        let current_key = CURRENT_BOARD.read().owner_key;
        if *last_board_key.peek() != current_key {
            last_board_key.set(current_key);
            active_section_filter.set(None);
            page.set(0);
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
        let authors: Vec<fora_core::board_state::member::MemberId> = board_data
            .board_state
            .topics
            .entries
            .iter()
            .map(|entry| entry.entry.author)
            .collect();
        if authors.is_empty() {
            return;
        }
        crate::util::safe_spawn_local(async move {
            crate::components::app::member_contract::load_member_shards_for(
                owner,
                authors.iter().copied(),
            )
            .await;
            crate::components::app::profile_contract::load_profile_shards_for(owner, authors).await;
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
    let all_topics: Vec<_> = board_data
        .board_state
        .topics
        .entries
        .iter()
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

    let sections: Vec<_> = board_data
        .board_state
        .sections
        .sections
        .iter()
        .filter(|entry| !entry.section.deleted)
        .cloned()
        .collect();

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

    // Helper closures for section stats (topic count, unread count, last activity, child boards)
    let section_stats = |sec_id: MessageId| -> (usize, usize, Option<(String, String)>, Vec<(MessageId, String)>) {
        let mut count = 0usize;
        let mut unread = 0usize;
        let mut newest_ts = 0i64;
        let mut newest_author = String::new();
        for entry in &all_topics {
            let (sec, chain) = board_data
                .board_state
                .topics
                .section_of(&entry.entry.topic_id);
            if sec == Some(sec_id) || chain.contains(&sec_id) {
                count += 1;
                let last_at = board_data
                    .board_state
                    .topics
                    .activity_for(&entry.entry.topic_id)
                    .map(|a| a.activity.last_activity)
                    .unwrap_or(entry.entry.created_at);
                if last_at > board_data.topic_last_read(&entry.entry.topic_id) {
                    unread += 1;
                }
                if last_at > newest_ts {
                    newest_ts = last_at;
                    newest_author = board_data
                        .display_nickname(entry.entry.author)
                        .unwrap_or_else(|| short_id(entry.entry.author));
                }
            }
        }
        let last_activity = if newest_ts > 0 {
            Some((newest_author, format_time(newest_ts)))
        } else {
            None
        };
        let children: Vec<(MessageId, String)> = sections
            .iter()
            .filter(|e| !e.section.is_group && e.section.parent == Some(sec_id))
            .map(|e| {
                let name = topic_contract::section_name(&board_data, &e.section.id)
                    .unwrap_or_else(|| e.section.name.clone());
                (e.section.id, name)
            })
            .collect();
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

    let current_sort = *sort_mode.read();
    topics.sort_by(|left, right| {
        let left_pinned = board_data.board_state.topics.is_pinned(&left.entry.topic_id);
        let right_pinned = board_data.board_state.topics.is_pinned(&right.entry.topic_id);
        right_pinned
            .cmp(&left_pinned)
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

    rsx! {
        div { class: "flex-1 min-h-0 w-full overflow-y-auto flex flex-col",
            // Keep ComposeTopicModal mounted in the scroll root so A2 fills the page cleanly
            // without leaking the window paste listener on open/close.
            ComposeTopicModal {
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
            div { class: if composing { "hidden" } else { "{width_class} py-3 sm:py-5 flex flex-col gap-4 flex-1" },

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
                                } else if crumb.is_group {
                                    span { class: "text-text-muted", "{crumb.name}" }
                                } else {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center gap-1 text-text-muted hover:text-accent transition-colors",
                                        onclick: {
                                            let target = crumb.id;
                                            let nav = navigator.clone();
                                            let bid = board_id.clone();
                                            move |_| {
                                                active_section_filter.set(target);
                                                page.set(0);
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
                        rsx! {
                            if !child_rows.is_empty() {
                                div {
                                    h2 { class: "text-sm font-semibold text-text-muted uppercase tracking-wide mb-2", {t("Subsections")} }
                                    div { class: "space-y-2.5",
                                        for child in child_rows.iter() {
                                            {
                                                let cid = child.section.id;
                                                let cname = topic_contract::section_name(&board_data, &cid)
                                                    .unwrap_or_else(|| child.section.name.clone());
                                                let (cnt, unr, last_act, grand) = section_stats(cid);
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
                                                        on_child_click: {
                                                            let nav = navigator.clone();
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
                                                            let nav = navigator.clone();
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
                    div { class: "space-y-4",
                        div { class: "flex items-center justify-between gap-2 flex-wrap",
                            h2 { class: "text-lg font-semibold text-text-muted", {t("Sections")} }
                            div { class: "flex items-center gap-2 flex-wrap",
                                button {
                                    r#type: "button",
                                    class: "hidden sm:inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-border bg-panel hover:bg-surface text-xs text-text-muted hover:text-text transition-colors",
                                    title: t("Switch reading width (Full / Wide / Compact)"),
                                    onclick: move |_| set_reading_width(reading_width.next()),
                                    {
                                        let width_label = match reading_width {
                                            crate::components::app::ReadingWidth::Full => t("Full"),
                                            crate::components::app::ReadingWidth::Wide => t("Wide"),
                                            crate::components::app::ReadingWidth::Compact => t("Compact"),
                                        };
                                        tf("Width: {width}", &[("width", &width_label)])
                                    }
                                }
                                if can_compose && !topic_sections.is_empty() {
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
                                if can_manage_sections {
                                    button {
                                        r#type: "button",
                                        class: "inline-flex items-center justify-center px-2.5 sm:px-3 py-1.5 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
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
                                        class: "inline-flex items-center justify-center px-2.5 sm:px-3 py-1.5 text-xs rounded-lg bg-surface hover:bg-surface-hover border border-border text-text transition-colors",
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

                        if groups.is_empty() && ungrouped.is_empty() {
                            p { class: "text-sm text-text-muted", {t("No sections yet.")} }
                        }

                        // Expandable / collapsible groups with full CategoryCard children
                        for group in groups.iter() {
                            {
                                let gid = group.section.id;
                                let gname = topic_contract::section_name(&board_data, &gid)
                                    .unwrap_or_else(|| group.section.name.clone());
                                let collapsed = board_data.collapsed_groups.contains(&gid);
                                let children: Vec<_> = sections
                                    .iter()
                                    .filter(|entry| {
                                        !entry.section.is_group && entry.section.parent == Some(gid)
                                    })
                                    .cloned()
                                    .collect();
                                rsx! {
                                    div { key: "{gid}", class: "space-y-2.5",
                                        CategoryCard {
                                            owner,
                                            section: group.section.clone(),
                                            display_name: gname,
                                            can_edit: can_manage_sections,
                                            collapsed,
                                            on_toggle_collapsed: move |_| {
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
                                            },
                                            on_click: move |_| {},
                                        }
                                        if !collapsed && !children.is_empty() {
                                            div { class: "ml-3 pl-3 border-l-2 border-border/60 space-y-2.5",
                                                for child in children.iter() {
                                                    {
                                                        let cid = child.section.id;
                                                        let cname = topic_contract::section_name(&board_data, &cid)
                                                            .unwrap_or_else(|| child.section.name.clone());
                                                        let (cnt, unr, last_act, grand) = section_stats(cid);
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
                                                                allow_group_change: true,
                                                                on_child_click: {
                                                                    let nav = navigator.clone();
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
                                                                    let nav = navigator.clone();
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

                        // Ungrouped sections rendered as full CategoryCards
                        if !ungrouped.is_empty() {
                            div { class: "space-y-2.5",
                                if !groups.is_empty() {
                                    h3 { class: "text-sm font-semibold text-text-muted pt-1", {t("Ungrouped")} }
                                }
                                for sec in ungrouped.iter() {
                                    {
                                        let sid = sec.section.id;
                                        let sname = topic_contract::section_name(&board_data, &sid)
                                            .unwrap_or_else(|| sec.section.name.clone());
                                        let (cnt, unr, last_act, grand) = section_stats(sid);
                                        rsx! {
                                            CategoryCard {
                                                key: "{sid}",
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
                                                on_child_click: {
                                                    let nav = navigator.clone();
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
                                                    let nav = navigator.clone();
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
                                let nav = navigator.clone();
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

                // --- FORUM-STYLE TOPIC ROWS (PostRow) ---
                if visible.is_empty() {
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
                                let author = board_data
                                    .display_nickname(entry_value.author)
                                    .unwrap_or_else(|| short_id(entry_value.author));
                                let avatar = get_avatar(&entry_value.author);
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
                                let thumb_image = cached_head
                                    .as_ref()
                                    .and_then(|h| h.header.as_ref())
                                    .and_then(|h| {
                                        h.header
                                            .images
                                            .iter()
                                            .find(|img| img.thumb.is_some())
                                            .cloned()
                                    });
                                let reply_count = topics_idx
                                    .activity_for(&tid_val)
                                    .map(|activity| activity.activity.reply_count)
                                    .unwrap_or(0);
                                let pending = topics_idx
                                    .activity_for(&tid_val)
                                    .map(|activity| activity.activity.pending_approvals)
                                    .unwrap_or(0);
                                let last_at = topics_idx
                                    .activity_for(&tid_val)
                                    .map(|activity| activity.activity.last_activity)
                                    .unwrap_or(entry_value.created_at);
                                let unread = last_at > board_data.topic_last_read(&tid_val);
                                let topic_id_str = bs58::encode(tid_val.as_bytes()).into_string();
                                let is_quoted = QUOTE_COLLECTION
                                    .read()
                                    .iter()
                                    .any(|q| q.target == tid_val);
                                let bid_nav = board_id.clone();
                                let tid_nav = topic_id_str.clone();
                                let nav = navigator.clone();
                                let bid_link = board_id.clone();
                                let tid_link = topic_id_str.clone();
                                let author_quote = author.clone();
                                let body_quote = if preview.is_empty() {
                                    title.clone()
                                } else {
                                    preview.clone()
                                };

                                rsx! {
                                    div {
                                        key: "{topic_id_str}",
                                        class: "bg-panel border border-border/70 rounded-xl px-4 py-3 hover:border-accent/50 hover:bg-surface/30 transition-colors cursor-pointer",
                                        title: "{preview}",
                                        onclick: move |_| {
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
                                                    span { class: "text-base font-semibold text-text truncate min-w-0 max-w-full", "{title}" }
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
                                                }
                                                div { class: "mt-0.5 flex flex-wrap items-center gap-x-2 text-xs text-text-muted",
                                                    span { {tf("by {author}", &[("author", &author)])} }
                                                    span { "·" }
                                                    span {
                                                        title: "{format_full_time(entry_value.created_at)}",
                                                        "{format_time(entry_value.created_at)}"
                                                    }
                                                    span { "·" }
                                                    span {
                                                        {if reply_count == 1 { t("1 reply") } else { tf("{count} replies", &[("count", &reply_count.to_string())]) }}
                                                    }
                                                    if last_at > entry_value.created_at {
                                                        span { "·" }
                                                        span {
                                                            title: "{format_full_time(last_at)}",
                                                            {tf("last {time}", &[("time", &format_time(last_at))])}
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
                                                        onclick: move |_| {
                                                            let reason = web_sys::window().and_then(|w| {
                                                                w.prompt_with_message(&t("Why are you reporting this topic?"))
                                                                    .ok()
                                                                    .flatten()
                                                            });
                                                            let Some(reason) = reason else { return; };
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
                                                                        class: "absolute right-0 top-full mt-1 z-40 w-44 rounded-lg border border-border bg-panel shadow-xl overflow-hidden text-xs",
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
                                                                                    let reason = web_sys::window().and_then(|w| {
                                                                                        w.prompt_with_message(&t("Why are you reporting this topic?"))
                                                                                            .ok()
                                                                                            .flatten()
                                                                                    });
                                                                                    let Some(reason) = reason else { return; };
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

                StructureModal { open: structure_open, owner }
            }
            if !composing {
                crate::components::app::AppFooter {}
            }
        }
    }
}

fn short_id(id: fora_core::board_state::member::MemberId) -> String {
    let text = id.to_string();
    text.chars().take(8).collect()
}

fn format_time(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    crate::util::format_utc_as_local_time(ms)
}

fn format_full_time(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    crate::util::format_utc_as_full_datetime(ms)
}
