//! Moderation queue: topic reports, pending topic approvals, approval settings,
//! and restricted section key rotation.

use crate::components::app::{BOARDS, CURRENT_BOARD};
use crate::components::members::member_info_modal::ban_button::lift_ban;
use crate::i18n::{t, tf};
use crate::util::message_actions::ActionContext;
use crate::util::moderation_queue;
use crate::util::{format_short_member_id, format_utc_as_local_time};
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;

#[component]
pub fn ModerationView(#[props(default)] initial_tab: ReadSignal<String>) -> Element {
    let normalize_tab = |tab: &str| match tab {
        "audit" => "audit".to_string(),
        "bans" => "bans".to_string(),
        _ => "queue".to_string(),
    };
    let mut subtab = use_signal(move || normalize_tab(&initial_tab.peek()));
    let mut tracked_initial_tab = use_signal(move || initial_tab.peek().clone());
    use_effect(move || {
        let next = initial_tab.read().clone();
        if *tracked_initial_tab.peek() != next {
            tracked_initial_tab.set(next.clone());
            subtab.set(normalize_tab(&next));
        }
    });
    let mut error = use_signal(|| None::<String>);
    let mut last_prefetch = use_signal(|| {
        None::<(
            fora_core::crypto::KeySetId,
            Vec<fora_core::board_state::message::MessageId>,
            Vec<MemberId>,
        )>
    });
    let board = use_memo(move || {
        CURRENT_BOARD.read().owner_key.and_then(|key| {
            BOARDS
                .read()
                .map
                .get(&key)
                .cloned()
                .map(|board| board.with_merged_topics())
        })
    });
    // Load only the board/section moderation feeds on entry instead of pulling
    // every section page and every member/profile shard up front.
    use_effect(move || {
        let Some(owner) = CURRENT_BOARD.read().owner_key else {
            return;
        };
        spawn(async move {
            crate::components::app::moderation_contract::load_moderation_for_board(owner).await;
        });
    });

    // Load extra pages only for sections whose loaded moderation feed reports a
    // topic not yet in the loaded manifests, and fetch member/profile shards
    // only for reporters visible in the queue.
    use_effect(move || {
        let Some(board) = board.read().clone() else {
            return;
        };
        let owner_vk = board.owner_vk;
        let resolved_reports: std::collections::HashSet<_> = board
            .board_state
            .topics
            .report_resolutions
            .iter()
            .map(|entry| {
                (
                    entry.resolution.topic_id,
                    entry.resolution.post_id,
                    entry.resolution.reporter,
                )
            })
            .collect();
        let missing_sections =
            crate::components::app::moderation_contract::missing_report_sections(
                owner_vk,
                &board.board_state.topics,
            );
        let mut queue_members: Vec<MemberId> = board
            .board_state
            .topics
            .reports
            .iter()
            .filter(|entry| {
                !resolved_reports.contains(&(
                    entry.report.topic_id,
                    entry.report.post_id,
                    entry.report.reporter,
                ))
            })
            .map(|entry| entry.report.reporter)
            .collect();
        for ban in &board.board_state.bans.0 {
            queue_members.push(ban.ban.banned_user);
            queue_members.push(ban.banned_by);
        }
        queue_members.sort();
        queue_members.dedup();
        let prefetch_key = (owner_vk, missing_sections, queue_members);
        if last_prefetch.peek().as_ref() != Some(&prefetch_key) {
            let (owner_vk_req, missing_sections, queue_members) = prefetch_key.clone();
            last_prefetch.set(Some(prefetch_key));
            if !missing_sections.is_empty() || !queue_members.is_empty() {
                crate::util::safe_spawn_local(async move {
                    for section in missing_sections {
                        let _ = crate::components::app::section_contract::load_section_pages(
                            owner_vk_req, section,
                        )
                        .await;
                    }
                    if !queue_members.is_empty() {
                        crate::components::app::member_contract::load_member_shards_for(
                            owner_vk_req,
                            queue_members.iter().copied(),
                        )
                        .await;
                        crate::components::app::profile_contract::load_profile_shards_for(
                            owner_vk_req,
                            queue_members,
                        )
                        .await;
                    }
                });
            }
        }
    });

    let Some(board) = board.read().clone() else {
        return rsx! {};
    };
    let is_owner = !crate::components::app::view_as_member()
        && !board.spectator
        && board.is_active_owner();
    let approval_required = board
        .board_state
        .configuration
        .configuration
        .approval_required;
    let restricted = board.restricted_categories();
    let board_key = board.owner_vk;
    let owner_vk = board.owner_vk;
    let topic_approvals: Vec<_> = board
        .board_state
        .topics
        .entries
        .iter()
        .filter_map(|entry| {
            let count = board
                .board_state
                .topics
                .activity_for(&entry.entry.topic_id)
                .map(|activity| activity.activity.pending_approvals)
                .unwrap_or(0);
            if count == 0 {
                return None;
            }
            let title = crate::components::app::topic_contract::read_text(
                &board,
                &entry.entry.title,
            )
            .unwrap_or_else(|| t("Untitled"));
            Some((entry.entry.topic_id, title, count))
        })
        .collect();
    let resolved_reports: std::collections::HashSet<_> = board
        .board_state
        .topics
        .report_resolutions
        .iter()
        .map(|entry| {
            (
                entry.resolution.topic_id,
                entry.resolution.post_id,
                entry.resolution.reporter,
            )
        })
        .collect();
    let topic_reports: Vec<_> = board
        .board_state
        .topics
        .reports
        .iter()
        .filter(|entry| {
            !resolved_reports.contains(&(
                entry.report.topic_id,
                entry.report.post_id,
                entry.report.reporter,
            ))
        })
        .collect();

    rsx! {
        div { class: "flex flex-col gap-5",
            // Sub-tabs: Queue | Banned | Audit log
            div { class: "flex gap-1 bg-surface rounded-lg p-1 w-fit",
                button {
                    r#type: "button",
                    class: if *subtab.read() == "queue" {
                        "px-3 py-1.5 rounded-md text-xs sm:text-sm bg-accent text-white font-medium"
                    } else {
                        "px-3 py-1.5 rounded-md text-xs sm:text-sm text-text-muted hover:text-text"
                    },
                    onclick: move |_| subtab.set("queue".to_string()),
                    {t("Queue")}
                }
                button {
                    r#type: "button",
                    class: if *subtab.read() == "bans" {
                        "px-3 py-1.5 rounded-md text-xs sm:text-sm bg-accent text-white font-medium"
                    } else {
                        "px-3 py-1.5 rounded-md text-xs sm:text-sm text-text-muted hover:text-text"
                    },
                    onclick: move |_| subtab.set("bans".to_string()),
                    {
                        let ban_count = board.board_state.bans.0.len();
                        if ban_count > 0 {
                            tf("Banned ({count})", &[("count", &ban_count.to_string())])
                        } else {
                            t("Banned")
                        }
                    }
                }
                button {
                    r#type: "button",
                    class: if *subtab.read() == "audit" {
                        "px-3 py-1.5 rounded-md text-xs sm:text-sm bg-accent text-white font-medium"
                    } else {
                        "px-3 py-1.5 rounded-md text-xs sm:text-sm text-text-muted hover:text-text"
                    },
                    onclick: move |_| subtab.set("audit".to_string()),
                    {t("Audit log")}
                }
            }

            if *subtab.read() == "audit" {
                crate::components::audit_view::AuditView {}
            } else if *subtab.read() == "bans" {
                {
                    let banned_users = board.board_state.bans.0.clone();
                    let nick_of = |mid: MemberId| -> String {
                        board
                            .display_nickname(mid)
                            .unwrap_or_else(|| format_short_member_id(&mid.to_string()))
                    };
                    rsx! {
                        div { class: "space-y-3",
                            p { class: "text-xs text-text-muted",
                                {t("To ban a member, open Members → ⋮ → Ban user.")}
                            }
                            if banned_users.is_empty() {
                                div { class: "bg-surface rounded-lg p-4 text-text-muted text-sm",
                                    {t("No users have been banned.")}
                                }
                            } else {
                                div { class: "space-y-2",
                                    for ban in banned_users.iter() {
                                        {
                                            let ban_id = ban.id();
                                            let ban_key = bs58::encode(ban.ban.banned_user.as_bytes()).into_string();
                                            let banned_user = ban.ban.banned_user;
                                            let banned_nick = nick_of(banned_user);
                                            let banned_by_nick = nick_of(ban.banned_by);
                                            let initial = banned_nick.chars().next().unwrap_or('?').to_string();
                                            let short_id = format_short_member_id(&banned_user.to_string());
                                            let expires_ms = ban
                                                .ban
                                                .expires_at
                                                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                                                .map(|duration| duration.as_millis() as i64);
                                            let expired = expires_ms
                                                .map(|until| until <= chrono::Utc::now().timestamp_millis())
                                                .unwrap_or(false);
                                            rsx! {
                                                div {
                                                    key: "{ban_key}",
                                                    class: "bg-surface rounded-lg p-3 flex items-center gap-3",
                                                    div { class: "w-8 h-8 bg-red-500/20 rounded-full flex items-center justify-center text-red-400 text-sm flex-shrink-0",
                                                        "{initial}"
                                                    }
                                                    div { class: "flex-1 min-w-0",
                                                        p { class: "text-text font-medium truncate", "{banned_nick}" }
                                                        p { class: "text-text-muted text-xs font-mono", "{short_id}" }
                                                    }
                                                    div { class: "text-right text-xs text-text-muted flex-shrink-0",
                                                        p { {tf("By {name}", &[("name", &banned_by_nick)])} }
                                                        if let Some(until) = expires_ms {
                                                            p { class: if expired { "text-amber-400" } else { "" },
                                                                {if expired {
                                                                    tf("Expired {time}", &[("time", &format_utc_as_local_time(until))])
                                                                } else {
                                                                    tf("Until {time}", &[("time", &format_utc_as_local_time(until))])
                                                                }}
                                                            }
                                                        } else {
                                                            p { {t("Permanent")} }
                                                        }
                                                    }
                                                    if is_owner {
                                                        button {
                                                            r#type: "button",
                                                            class: "px-3 py-1.5 bg-panel hover:bg-surface-hover border border-border text-text text-xs rounded-lg flex-shrink-0",
                                                            onclick: move |_| {
                                                                match lift_ban(ban_id.clone(), banned_user) {
                                                                    Ok(()) => {
                                                                        crate::components::app::toasts::show(
                                                                            t("Ban lifted. Syncing with the network…"),
                                                                        );
                                                                    }
                                                                    Err(e) => {
                                                                        crate::components::app::toasts::show_error(tf(
                                                                            "Could not lift the ban: {error}",
                                                                            &[("error", &e)],
                                                                        ));
                                                                    }
                                                                }
                                                            },
                                                            {t("Lift")}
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
            } else {
            if let Some(message) = error.read().as_ref() {
                div { class: "bg-red-500/10 border border-red-500/30 rounded-lg p-3 text-icon-danger text-sm",
                    "{message}"
                }
            }

            // Approval setting
            div { class: "bg-surface rounded-lg p-4",
                h2 { class: "text-lg font-semibold text-text mb-1", {t("New member posts")} }
                p { class: "text-text-muted text-sm mb-3",
                    {t("When enabled, posts by members without an approved post wait here. The author and moderators still see them; other members do not.")}
                }
                if is_owner {
                    button {
                        r#type: "button",
                        class: if approval_required {
                            "px-3 py-1.5 bg-accent hover:bg-accent-hover text-white text-sm rounded-lg transition-colors"
                        } else {
                            "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-sm rounded-lg border border-border transition-colors"
                        },
                        onclick: move |_| {
                            if let Some(ctx) = ActionContext::from_current_board() {
                                if let Err(e) = moderation_queue::set_approval_required(
                                    &ctx,
                                    !approval_required,
                                ) {
                                    error.set(Some(e));
                                } else {
                                    error.set(None);
                                }
                            }
                        },
                        {if approval_required {
                            t("Approval queue is on")
                        } else {
                            t("Approval queue is off")
                        }}
                    }
                } else {
                    p { class: "text-text-muted text-sm",
                        {t("Only the forum owner can change this setting.")}
                    }
                }
            }

            // Reports filed from topic contracts.
            div { class: "bg-surface rounded-lg p-4",
                h2 { class: "text-lg font-semibold text-text mb-3",
                    {tf("Topic reports ({count})", &[("count", &topic_reports.len().to_string())])}
                }
                if topic_reports.is_empty() {
                    p { class: "text-text-muted text-sm", {t("No topic reports.")} }
                } else {
                    div { class: "space-y-2",
                        for entry in topic_reports.iter() {
                            {
                                let report = entry.report.clone();
                                let title = board
                                    .board_state
                                    .topics
                                    .entry(&report.topic_id)
                                    .and_then(|topic| {
                                        crate::components::app::topic_contract::read_text(
                                            &board,
                                            &topic.entry.title,
                                        )
                                    })
                                    .unwrap_or_else(|| t("Untitled"));
                                let reporter = board
                                    .display_nickname(report.reporter)
                                    .unwrap_or_else(|| report.reporter.to_string());
                                let body = crate::components::app::topic_contract::report_body(
                                    &board, &report,
                                );
                                let reason = t(report.reason.label());
                                let topic = bs58::encode(report.topic_id.as_bytes()).into_string();
                                let report_key = format!(
                                    "{}-{:?}-{}",
                                    topic, report.post_id, report.reporter
                                );
                                let board_key = bs58::encode(board.owner_vk.as_bytes()).into_string();
                                let link = format!("#/forum/{board_key}/topic/{topic}");
                                rsx! {
                                    div {
                                        key: "{report_key}",
                                        class: "bg-panel border border-border rounded-lg px-3 py-2",
                                        div { class: "flex flex-wrap items-center gap-3",
                                            div { class: "flex-1 min-w-48",
                                                p { class: "text-text font-medium break-words", "{title}" }
                                                p { class: "text-xs text-text-muted",
                                                    {tf("by {reporter} · {reason}", &[("reporter", &reporter), ("reason", &reason)])}
                                                    if let Some(post) = report.post_id {
                                                        {tf(" · reply {post}", &[("post", &post.to_string())])}
                                                    }
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg",
                                                onclick: move |_| {
                                                    if let Some(window) = web_sys::window() {
                                                        let _ = window.location().set_hash(&link);
                                                    }
                                                },
                                                {t("Open")}
                                            }
                                            button {
                                                r#type: "button",
                                                class: "px-3 py-1.5 bg-emerald-500/20 text-icon-success text-xs rounded-lg",
                                                onclick: move |_| {
                                                    let owner = owner_vk;
                                                    let topic_id = report.topic_id;
                                                    let post_id = report.post_id;
                                                    let reporter = report.reporter;
                                                    spawn(async move {
                                                        if let Err(message) =
                                                            crate::components::app::topic_contract::resolve_report(
                                                                owner, topic_id, post_id, reporter,
                                                            )
                                                            .await
                                                        {
                                                            error.set(Some(message));
                                                        }
                                                    });
                                                },
                                                {t("Resolve")}
                                            }
                                        }
                                        if !body.trim().is_empty() {
                                            p { class: "mt-2 text-sm text-text-muted break-words", "{body}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Topic approvals for index boards.
            div { class: "bg-surface rounded-lg p-4",
                h2 { class: "text-lg font-semibold text-text mb-3",
                    {tf("Topic approvals ({count})", &[("count", &topic_approvals.len().to_string())])}
                }
                if topic_approvals.is_empty() {
                    p { class: "text-text-muted text-sm", {t("No topic replies are waiting.")} }
                } else {
                    div { class: "space-y-2",
                        for (topic_id, title, count) in topic_approvals.iter() {
                            {
                                let topic = bs58::encode(topic_id.as_bytes()).into_string();
                                let board_key = bs58::encode(board.owner_vk.as_bytes()).into_string();
                                let link = format!("#/forum/{board_key}/topic/{topic}");
                                let title = title.clone();
                                let count = *count;
                                rsx! {
                                    div {
                                        key: "{topic}",
                                        class: "flex flex-wrap items-center gap-3 bg-panel border border-border rounded-lg px-3 py-2",
                                        div { class: "flex-1 min-w-48",
                                            p { class: "text-text font-medium break-words", "{title}" }
                                            p { class: "text-xs text-text-muted", {tf("{count} pending reply(ies)", &[("count", &count.to_string())])} }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg",
                                            onclick: move |_| {
                                                if let Some(window) = web_sys::window() {
                                                    let _ = window.location().set_hash(&link);
                                                }
                                            },
                                            {t("Open")}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Category key rotation
            if is_owner && !restricted.is_empty() {
                div { class: "bg-surface rounded-lg p-4 space-y-2",
                    h2 { class: "text-lg font-semibold text-text", {t("Restricted section keys")} }
                    p { class: "text-text-muted text-xs",
                        {t("A new version protects future posts. Old posts stay readable with the key kept on your device.")}
                    }
                    for (category_id, category) in restricted.iter() {
                        {
                            let category_id = *category_id;
                            let cat_key = bs58::encode(category_id.as_bytes()).into_string();
                            let version = board
                                .board_state
                                .category_secrets
                                .current_version(&category_id);
                            let section_label = crate::components::app::topic_contract::section_name(
                                &board,
                                &category_id,
                            )
                            .unwrap_or_else(|| category.name.clone());
                            let section_label_for_confirm = section_label.clone();
                            rsx! {
                                div {
                                    key: "{cat_key}",
                                    class: "flex flex-wrap items-center gap-3 text-sm",
                                    span { class: "text-text flex-1 min-w-32", "{section_label}" }
                                    span { class: "text-xs text-text-muted",
                                        "v{version.unwrap_or(0)}"
                                    }
                                    button {
                                        r#type: "button",
                                        class: "px-3 py-1.5 bg-surface hover:bg-surface-hover text-text text-xs rounded-lg",
                                        onclick: move |_| {
                                            let section_name = section_label_for_confirm.clone();
                                            crate::components::confirm_modal::ask_confirm(
                                                t("Rotate section encryption key?"),
                                                tf(
                                                    "Generate a new encryption key for \"{name}\"? Future messages in this section will use the new key.",
                                                    &[("name", &section_name)],
                                                ),
                                                t("Rotate key"),
                                                move || {
                                                    let mut changed = false;
                                                    let mut failure = None;
                                                    BOARDS.with_mut(|boards| {
                                                        if let Some(board) = boards.map.get_mut(&board_key) {
                                                            match board.rotate_category_secret(&category_id) {
                                                                Ok(_) => changed = true,
                                                                Err(e) => failure = Some(e),
                                                            }
                                                        }
                                                    });
                                                    if let Some(e) = failure {
                                                        if let Ok(mut w) = error.try_write() {
                                                            *w = Some(e);
                                                        }
                                                        return;
                                                    }
                                                    if changed {
                                                        if let Ok(mut w) = error.try_write() {
                                                            *w = None;
                                                        }
                                                        crate::components::app::mark_needs_sync(board_key);
                                                        crate::util::safe_spawn_local(async move {
                                                            let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
                                                        });
                                                    }
                                                },
                                            );
                                        },
                                        {t("Rotate key")}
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
