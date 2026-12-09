//! Community Fork UI: creation modal, immutable provenance banner, 1-click
//! inherited member claim, anti-impersonation warning, and censorship-resistant
//! archived topic viewer with copy-on-write continuation.

use crate::components::app::fork_contract::{
    self, claim_inherited_identity, close_fork_modal, continue_archived_topic,
    create_community_fork, create_community_fork_from_snapshot, fork_state_for,
    is_impersonating_origin_owner, submit_fork_post_overlay, unclaimed_matching_wallet_profile,
    FORK_MODAL_ORIGIN, FORK_MODAL_SNAPSHOT,
};
use crate::components::app::BOARDS;
use crate::components::icons::Ld;
use crate::i18n::{t, tf};
use dioxus::prelude::*;
use dioxus_free_icons::icons::ld_icons::{
    LdArchive, LdCheck, LdExternalLink, LdGitFork, LdMessageSquare, LdPencil, LdTrash2,
    LdTriangleAlert, LdUserCheck, LdX,
};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::KeySetId;
use fora_fork_core::ForkOverlayKind;

fn short_id_b58(bytes: &[u8; 32]) -> String {
    let s = bs58::encode(bytes).into_string();
    s.chars().take(8).collect()
}

fn format_date_short(ts_ms: i64) -> String {
    if ts_ms <= 0 {
        return String::new();
    }
    let dt = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ts_ms)
        .unwrap_or(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH);
    dt.format("%Y-%m-%d").to_string()
}

/// Modal allowing any user to fork a public forum into an independent forum
/// with an immutable `Fork of [Origin]` provenance contract and censorship-resistant
/// pre-fork topic snapshot.
#[component]
pub fn ForkForumModal() -> Element {
    // Keep all hooks unconditionally at the top!
    let mut new_name = use_signal(String::new);
    let mut new_description = use_signal(String::new);
    let mut owner_nickname = use_signal(String::new);
    let mut open_join = use_signal(|| true);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let mut last_origin = use_signal(|| None::<KeySetId>);

    use_effect(move || {
        let origin = *FORK_MODAL_ORIGIN.read();
        if *last_origin.peek() != origin {
            last_origin.set(origin);
            error.set(None);
            busy.set(false);
            open_join.set(true);
            if let Some(vk) = origin {
                let boards = BOARDS.peek();
                if let Some(bd) = boards.map.get(&vk) {
                    let origin_name = bd
                        .board_state
                        .configuration
                        .configuration
                        .display
                        .name
                        .as_public_bytes()
                        .map(|b| String::from_utf8_lossy(b).trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| t("Public forum"));
                    new_name.set(format!("{origin_name} (Fork)"));
                    let desc = bd
                        .board_state
                        .configuration
                        .configuration
                        .display
                        .description
                        .as_ref()
                        .and_then(|d| d.as_public_bytes())
                        .map(|b| String::from_utf8_lossy(b).trim().to_string())
                        .unwrap_or_default();
                    new_description.set(desc);
                }
                let default_nick = boards
                    .profiles
                    .first()
                    .map(|p| p.name.clone())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "Founder".to_string());
                owner_nickname.set(default_nick);
            }
        }
    });

    let Some(origin_vk) = *FORK_MODAL_ORIGIN.read() else {
        return rsx! {};
    };

    let snapshot_override = FORK_MODAL_SNAPSHOT.read().clone();
    let snapshot_preview = if let Some(ref snap) = snapshot_override {
        if snap.is_private {
            None
        } else {
            Some((
                snap.board_name.clone(),
                snap.sections.len(),
                snap.members.len().max(1),
                snap.topics.len(),
                Some(snap.captured_at_ms),
            ))
        }
    } else {
        let boards = BOARDS.read();
        boards.map.get(&origin_vk).and_then(|bd| {
            let cfg = &bd.board_state.configuration.configuration;
            if cfg.privacy_mode != PrivacyMode::Public {
                return None;
            }
            let merged = bd.clone().with_merged_topics();
            let name = cfg
                .display
                .name
                .as_public_bytes()
                .map(|b| String::from_utf8_lossy(b).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| t("Public forum"));
            let sections_count = merged
                .board_state
                .sections
                .sections
                .iter()
                .filter(|s| !s.section.deleted && !s.section.is_group && !s.section.hidden)
                .count();
            let members_count = merged.board_state.members.members.len() + 1;
            let topics_count = merged
                .board_state
                .topics
                .entries
                .iter()
                .filter(|e| !merged.board_state.topics.is_hidden(&e.entry.topic_id))
                .count();
            Some((name, sections_count, members_count, topics_count, None))
        })
    };

    let Some((origin_name, sections_count, members_count, topics_count, snapshot_ts)) = snapshot_preview else {
        return rsx! {};
    };
    let origin_short = short_id_b58(&origin_vk.to_bytes());
    let is_busy = *busy.read();
    let err_msg = error.read().clone();

    rsx! {
        div {
            class: "fixed inset-0 z-[70] flex items-center justify-center bg-black/60 backdrop-blur-xs p-3 sm:p-4",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| {
                if !*busy.peek() {
                    close_fork_modal();
                }
            },
            div {
                class: "w-full max-w-lg rounded-2xl border border-border bg-panel text-text shadow-2xl overflow-hidden flex flex-col max-h-[90vh]",
                onclick: move |evt| evt.stop_propagation(),

                // Header
                div { class: "flex items-center justify-between gap-2 px-5 py-4 border-b border-border bg-surface/60",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdGitFork, size: 18, class: "text-accent flex-shrink-0" }
                        h2 { class: "text-base font-semibold text-text truncate",
                            {t("Fork public forum")}
                        }
                    }
                    button {
                        r#type: "button",
                        class: "p-1 rounded-lg text-text-muted hover:text-text hover:bg-surface-hover transition-colors",
                        aria_label: t("Close"),
                        title: t("Close"),
                        disabled: is_busy,
                        onclick: move |_| close_fork_modal(),
                        Ld { icon: LdX, size: 18 }
                    }
                }

                // Body
                div { class: "p-5 space-y-4 overflow-y-auto",
                    div { class: "rounded-xl border border-border bg-surface/60 p-3 space-y-1.5",
                        div { class: "text-xs font-medium text-text flex items-center gap-1.5 flex-wrap",
                            span { {t("Origin forum:")} }
                            span { class: "font-semibold text-accent", "{origin_name}" }
                            span { class: "font-mono text-[11px] text-text-muted", "({origin_short}…)" }
                        }
                        p { class: "text-xs text-text-muted leading-relaxed",
                            {tf(
                                "Creates an independent forum owned by you with a frozen censorship-resistant snapshot ({sections} sections, {members} inherited members, {topics} topics). The original forum is never modified.",
                                &[
                                    ("sections", &sections_count.to_string()),
                                    ("members", &members_count.to_string()),
                                    ("topics", &topics_count.to_string()),
                                ]
                            )}
                        }
                        if let Some(ts) = snapshot_ts {
                            p { class: "text-[11px] font-medium text-amber-500",
                                {tf(
                                    "Restoring from frozen local Time Machine snapshot ({date} · {sections} sections, {topics} topics).",
                                    &[
                                        ("date", &format_date_short(ts)),
                                        ("sections", &sections_count.to_string()),
                                        ("topics", &topics_count.to_string()),
                                    ],
                                )}
                            }
                        }
                        p { class: "text-[11px] text-text-muted",
                            {t("An immutable \"Fork of\" provenance badge stays visible on this forum and in Explore. Existing members can reclaim their identity and pre-fork posts in 1 click.")}
                        }
                    }

                    div { class: "space-y-1.5",
                        label { class: "block text-xs font-medium text-text",
                            {t("New forum name")}
                        }
                        input {
                            id: "fork-board-name-input",
                            r#type: "text",
                            class: "w-full px-3 py-2 rounded-lg bg-surface border border-border text-sm text-text focus:outline-none focus:border-accent",
                            placeholder: t("Enter forked forum name"),
                            value: "{new_name}",
                            disabled: is_busy,
                            oninput: move |evt| new_name.set(evt.value()),
                        }
                    }

                    div { class: "space-y-1.5",
                        label { class: "block text-xs font-medium text-text",
                            {t("Description (optional)")}
                        }
                        textarea {
                            id: "fork-board-desc-input",
                            class: "w-full px-3 py-2 rounded-lg bg-surface border border-border text-sm text-text focus:outline-none focus:border-accent min-h-16 resize-y",
                            placeholder: t("Explain why this fork exists or its community rules…"),
                            value: "{new_description}",
                            disabled: is_busy,
                            oninput: move |evt| new_description.set(evt.value()),
                        }
                    }

                    div { class: "space-y-1.5",
                        label { class: "block text-xs font-medium text-text",
                            {t("Your Owner nickname on the fork")}
                        }
                        input {
                            id: "fork-owner-nick-input",
                            r#type: "text",
                            class: "w-full px-3 py-2 rounded-lg bg-surface border border-border text-sm text-text focus:outline-none focus:border-accent",
                            placeholder: t("Enter your nickname"),
                            value: "{owner_nickname}",
                            disabled: is_busy,
                            oninput: move |evt| owner_nickname.set(evt.value()),
                        }
                    }

                    label { class: "flex items-start gap-2.5 rounded-xl border border-border bg-surface/50 p-3 cursor-pointer",
                        input {
                            id: "fork-open-join-checkbox",
                            r#type: "checkbox",
                            class: "mt-0.5 flex-shrink-0",
                            checked: *open_join.read(),
                            disabled: is_busy,
                            onchange: move |evt| open_join.set(evt.checked()),
                        }
                        div { class: "min-w-0",
                            span { class: "block text-xs font-medium text-text",
                                {t("Allow new users to join openly (Open Join)")}
                            }
                            span { class: "block text-[11px] text-text-muted mt-0.5",
                                {t("Inherited members can always claim their identity in 1 click without an invite; this controls whether brand-new visitors can join without an invite link.")}
                            }
                        }
                    }

                    if let Some(err) = err_msg {
                        div { class: "rounded-lg border border-red-500/40 bg-error-bg px-3 py-2 text-xs text-danger-fg",
                            "{err}"
                        }
                    }
                }

                // Footer
                div { class: "flex items-center justify-end gap-2 px-5 py-3.5 border-t border-border bg-surface/40",
                    button {
                        r#type: "button",
                        class: "px-3.5 py-2 rounded-lg border border-border bg-surface hover:bg-surface-hover text-xs font-medium text-text transition-colors",
                        disabled: is_busy,
                        onclick: move |_| close_fork_modal(),
                        {t("Cancel")}
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-accent hover:bg-accent/85 text-white text-xs font-medium disabled:opacity-50 transition-colors",
                        disabled: is_busy || new_name.read().trim().is_empty() || owner_nickname.read().trim().is_empty(),
                        onclick: move |_| {
                            if *busy.peek() {
                                return;
                            }
                            let name_val = new_name.peek().clone();
                            let desc_val = new_description.peek().clone();
                            let nick_val = owner_nickname.peek().clone();
                            let oj = *open_join.peek();
                            let snap_opt = snapshot_override.clone();
                            busy.set(true);
                            error.set(None);
                            spawn(async move {
                                let res = if let Some(snap) = snap_opt {
                                    create_community_fork_from_snapshot(
                                        origin_vk,
                                        snap,
                                        name_val,
                                        desc_val,
                                        nick_val,
                                        oj,
                                    )
                                    .await
                                } else {
                                    create_community_fork(origin_vk, name_val, desc_val, nick_val, oj)
                                        .await
                                };
                                match res {
                                    Ok(_) => {
                                        close_fork_modal();
                                        crate::components::app::toasts::show(t(
                                            "Community fork created! Publishing immutable provenance manifest…",
                                        ));
                                    }
                                    Err(err) => {
                                        error.set(Some(err));
                                    }
                                }
                                busy.set(false);
                            });
                        },
                        Ld { icon: LdGitFork, size: 14 }
                        {if is_busy { t("Creating fork…") } else { t("Create Fork") }}
                    }
                }
            }
        }
    }
}

/// Immutable provenance banner shown beneath the forum title on any forked
/// public forum, including anti-impersonation detection and 1-click inherited
/// member identity claim.
#[component]
pub fn ForkProvenanceBanner(board_vk: KeySetId) -> Element {
    let mut claim_busy = use_signal(|| false);

    use_effect(move || {
        fork_contract::ensure_fork_loaded(board_vk);
    });

    let Some(fork_state) = fork_state_for(&board_vk) else {
        return rsx! {};
    };
    let Some(auth_gen) = &fork_state.genesis else {
        return rsx! {};
    };
    let genesis = &auth_gen.genesis;
    let origin_b58 = bs58::encode(&genesis.origin_board_id).into_string();
    let origin_short = short_id_b58(&genesis.origin_board_id);
    let fork_date = format_date_short(genesis.fork_timestamp_ms);

    let (active_in_fork, impersonating) = {
        let boards = BOARDS.read();
        if let Some(bd) = boards.map.get(&board_vk) {
            let live_members = bd.board_state.members.members.len() + 1;
            let active = live_members.max(fork_state.claims.len() + 1);
            (active, is_impersonating_origin_owner(&fork_state, bd))
        } else {
            (fork_state.claims.len() + 1, false)
        }
    };
    let inherited_count = genesis.inherited_members.len();
    let matching_claim = unclaimed_matching_wallet_profile(&fork_state);
    let is_claim_busy = *claim_busy.read();

    rsx! {
        div { class: "space-y-2 mb-3",
            // Immutable provenance bar
            div { class: "rounded-xl border border-border bg-surface/70 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs",
                div { class: "flex items-center gap-2 flex-wrap min-w-0",
                    span { class: "inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-accent-soft text-accent font-semibold text-[11px] flex-shrink-0",
                        Ld { icon: LdGitFork, size: 12 }
                        {t("Community Fork")}
                    }
                    span { class: "text-text-muted",
                        {tf(
                            "Fork of {name} ({id}…)",
                            &[
                                ("name", &genesis.origin_board_name),
                                ("id", &origin_short),
                            ]
                        )}
                    }
                    if !fork_date.is_empty() {
                        span { class: "text-text-muted/80", "· {fork_date}" }
                    }
                    a {
                        href: "#/view/{origin_b58}",
                        class: "inline-flex items-center gap-1 text-accent hover:underline font-medium",
                        title: t("Inspect original forum"),
                        {t("Original forum")}
                        Ld { icon: LdExternalLink, size: 11 }
                    }
                }
                div { class: "flex items-center gap-2 text-[11px] text-text-muted flex-shrink-0",
                    span { class: "font-medium text-text",
                        {tf("Active in fork: {count}", &[("count", &active_in_fork.to_string())])}
                    }
                    span { "·" }
                    span {
                        {tf("Inherited: {count}", &[("count", &inherited_count.to_string())])}
                    }
                }
            }

            // Anti-impersonation red warning if the new owner copies the original founder's display name
            if impersonating {
                div { class: "rounded-xl border border-red-500/60 bg-error-bg px-3.5 py-2.5 flex items-start gap-2.5 text-xs text-danger-fg",
                    Ld { icon: LdTriangleAlert, size: 16, class: "flex-shrink-0 mt-0.5" }
                    div { class: "min-w-0",
                        span { class: "font-semibold block",
                            {t("Impersonation warning: different cryptographic owner key")}
                        }
                        span { class: "opacity-90",
                            {tf(
                                "This fork's owner uses the same display name (\"{name}\") as the original founder, but has a different cryptographic identity key.",
                                &[("name", &genesis.origin_owner_name)]
                            )}
                        }
                    }
                }
            }

            // 1-Click Inherited Member Claim prompt
            if let Some((prof, inherited)) = matching_claim {
                div { class: "rounded-xl border border-accent/40 bg-accent-soft px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2.5 text-xs",
                    div { class: "flex items-center gap-2 min-w-0",
                        Ld { icon: LdUserCheck, size: 16, class: "text-accent flex-shrink-0" }
                        div { class: "min-w-0",
                            span { class: "font-semibold text-text block",
                                {tf(
                                    "Your identity \"{name}\" is in this fork's pre-fork history",
                                    &[("name", &inherited.nickname)]
                                )}
                            }
                            span { class: "text-text-muted",
                                {t("Claim in 1 click to continue on this fork and keep control of your pre-fork posts.")}
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent/85 text-white text-xs font-medium disabled:opacity-50 flex-shrink-0 transition-colors",
                        disabled: is_claim_busy,
                        onclick: move |_| {
                            if *claim_busy.peek() {
                                return;
                            }
                            let p = prof.clone();
                            let n = inherited.nickname.clone();
                            claim_busy.set(true);
                            spawn(async move {
                                match claim_inherited_identity(board_vk, p, n).await {
                                    Ok(()) => {
                                        crate::components::app::toasts::show(t(
                                            "Identity claimed on this fork! You now control your pre-fork posts here.",
                                        ));
                                    }
                                    Err(err) => {
                                        crate::components::app::toasts::show_error(err);
                                    }
                                }
                                claim_busy.set(false);
                            });
                        },
                        Ld { icon: LdCheck, size: 14 }
                        {if is_claim_busy { t("Claiming…") } else { t("Claim identity") }}
                    }
                }
            }
        }
    }
}

/// Renders censorship-resistant pre-fork archived topics for a section of a
/// forked board, with inline reader, author-only edit/delete on fork, and
/// copy-on-write continuation into a live topic contract.
#[component]
pub fn ArchivedTopicsPanel(
    board_vk: KeySetId,
    section_id: Option<MessageId>,
    can_participate: bool,
) -> Element {
    let mut expanded_topic = use_signal(|| None::<[u8; 32]>);
    let mut continue_draft = use_signal(String::new);
    let mut continue_busy = use_signal(|| false);
    let mut editing_target = use_signal(|| None::<([u8; 32], Option<[u8; 32]>)>);
    let mut edit_title_buf = use_signal(String::new);
    let mut edit_body_buf = use_signal(String::new);
    let mut overlay_busy = use_signal(|| false);

    let Some(fork_state) = fork_state_for(&board_vk) else {
        return rsx! {};
    };
    let Some(auth_gen) = &fork_state.genesis else {
        return rsx! {};
    };
    let genesis = &auth_gen.genesis;

    let matching_topics: Vec<_> = genesis
        .archived_topics
        .iter()
        .filter(|t| match section_id {
            Some(sid) => t.fork_section_id == *sid.as_bytes(),
            None => true,
        })
        .cloned()
        .collect();

    if matching_topics.is_empty() {
        return rsx! {};
    }

    // Collect all local identity MemberIds owned by this user (active board key + wallet profiles)
    let my_member_ids: Vec<[u8; 32]> = {
        let boards = BOARDS.read();
        let mut ids: Vec<[u8; 32]> = boards
            .profiles
            .iter()
            .map(|p| *MemberId::from(&p.signing_key.verifying_key()).as_bytes())
            .collect();
        if let Some(bd) = boards.map.get(&board_vk) {
            let active = *MemberId::from(&bd.self_sk.verifying_key()).as_bytes();
            if !ids.contains(&active) {
                ids.push(active);
            }
        }
        ids
    };

    let board_b58 = bs58::encode(board_vk.as_bytes()).into_string();
    let fork_date = format_date_short(genesis.fork_timestamp_ms);
    let origin_name = genesis.origin_board_name.clone();
    let origin_owner_id = genesis.origin_owner_id;
    let current_expanded = *expanded_topic.read();
    let current_editing = *editing_target.read();

    rsx! {
        div { class: "mt-6 space-y-2.5",
            div { class: "flex items-center justify-between gap-2",
                div { class: "flex items-center gap-2 text-xs font-semibold text-text-muted uppercase tracking-wide",
                    Ld { icon: LdArchive, size: 14, class: "text-accent" }
                    span {
                        {tf(
                            "Archived pre-fork topics ({count})",
                            &[("count", &matching_topics.len().to_string())]
                        )}
                    }
                }
                span { class: "text-[11px] text-text-muted",
                    {tf("Frozen from {name}", &[("name", &origin_name)])}
                }
            }

            div { class: "space-y-2",
                for topic in matching_topics {
                    {
                        let orig_tid = topic.origin_topic_id;
                        let topic_overlay = fork_state.overlay_for(&orig_tid, None).cloned();
                        let (eff_title, eff_body, topic_deleted, topic_edited_on_fork) = match &topic_overlay {
                            Some(ov) => match &ov.kind {
                                ForkOverlayKind::EditTopic { title, body } => (title.clone(), body.clone(), false, true),
                                ForkOverlayKind::DeleteTopic => (topic.title.clone(), String::new(), true, true),
                                _ => (topic.title.clone(), topic.body.clone(), false, false),
                            },
                            None => (topic.title.clone(), topic.body.clone(), false, false),
                        };
                        let is_expanded = current_expanded == Some(orig_tid);
                        let continuation = fork_state.continuation_for(&orig_tid).cloned();
                        let is_my_topic = my_member_ids.contains(&topic.author_id);
                        let is_orig_founder = topic.author_id == origin_owner_id;
                        let topic_date = format_date_short(topic.created_at_ms);
                        let reply_count = topic.replies.len();
                        let title_for_edit = eff_title.clone();
                        let body_for_edit = eff_body.clone();
                        let cont_href = continuation.as_ref().map(|c| {
                            format!(
                                "#/forum/{}/topic/{}",
                                board_b58,
                                bs58::encode(&c.fork_topic_id).into_string()
                            )
                        });
                        let origin_name_inner = origin_name.clone();
                        let fork_date_inner = fork_date.clone();
                        let my_ids_inner = my_member_ids.clone();
                        let fork_state_inner = fork_state.clone();
                        let board_b58_nav = board_b58.clone();
                        let is_editing_op = current_editing == Some((orig_tid, None));

                        rsx! {
                            div {
                                key: "archived-topic-{bs58::encode(&orig_tid).into_string()}",
                                class: "rounded-xl border border-border bg-panel overflow-hidden",

                                // Clickable summary row
                                button {
                                    r#type: "button",
                                    class: "w-full text-left px-4 py-3 hover:bg-surface-hover/60 transition-colors flex items-center justify-between gap-3",
                                    onclick: move |_| {
                                        if *expanded_topic.peek() == Some(orig_tid) {
                                            expanded_topic.set(None);
                                        } else {
                                            expanded_topic.set(Some(orig_tid));
                                            continue_draft.set(String::new());
                                            editing_target.set(None);
                                        }
                                    },
                                    div { class: "min-w-0 flex-1",
                                        div { class: "flex items-center gap-2 flex-wrap",
                                            span { class: "text-sm font-medium text-text line-clamp-2 break-words",
                                                title: "{eff_title}",
                                                if topic_deleted {
                                                    {t("[Deleted by author on this fork]")}
                                                } else {
                                                    "{eff_title}"
                                                }
                                            }
                                            if continuation.is_some() {
                                                span { class: "px-1.5 py-0.5 rounded bg-accent-soft text-accent text-[10px] font-medium flex-shrink-0",
                                                    {t("Continued on fork")}
                                                }
                                            }
                                        }
                                        div { class: "flex items-center gap-2 text-[11px] text-text-muted mt-1 flex-wrap",
                                            span { "{topic.author_name}" }
                                            if is_orig_founder {
                                                span { class: "px-1.5 py-0.5 rounded bg-surface border border-border text-[10px]",
                                                    {t("Original Founder")}
                                                }
                                            }
                                            if !topic_date.is_empty() {
                                                span { "· {topic_date}" }
                                            }
                                            span {
                                                "· "
                                                {tf("{count} archived replies", &[("count", &reply_count.to_string())])}
                                            }
                                        }
                                    }
                                    span { class: "text-xs text-accent flex-shrink-0",
                                        {if is_expanded { t("Hide") } else { t("Read") }}
                                    }
                                }

                                if is_expanded {
                                    div { class: "border-t border-border px-4 py-3.5 space-y-3 bg-surface/30",
                                        // Archived OP body
                                        div { class: "rounded-lg border border-border bg-panel p-3 space-y-2",
                                            div { class: "flex items-center justify-between gap-2 flex-wrap text-xs text-text-muted",
                                                div { class: "flex items-center gap-1.5 flex-wrap",
                                                    span { class: "font-semibold text-text", "{topic.author_name}" }
                                                    if is_orig_founder {
                                                        span { class: "px-1.5 py-0.5 rounded bg-surface border border-border text-[10px]",
                                                            {t("Original Founder")}
                                                        }
                                                    }
                                                    if topic.edited || topic_edited_on_fork {
                                                        span { class: "italic", "· " {t("edited")} }
                                                    }
                                                }
                                                if is_my_topic && !topic_deleted {
                                                    div { class: "flex items-center gap-1.5",
                                                        button {
                                                            r#type: "button",
                                                            class: "inline-flex items-center gap-1 px-2 py-0.5 rounded border border-border bg-surface hover:bg-surface-hover text-[11px] text-text",
                                                            onclick: move |_| {
                                                                edit_title_buf.set(title_for_edit.clone());
                                                                edit_body_buf.set(body_for_edit.clone());
                                                                editing_target.set(Some((orig_tid, None)));
                                                            },
                                                            Ld { icon: LdPencil, size: 11 }
                                                            {t("Edit on fork")}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "inline-flex items-center gap-1 px-2 py-0.5 rounded border border-border bg-surface hover:bg-error-bg text-[11px] text-danger-fg",
                                                            disabled: *overlay_busy.read(),
                                                            onclick: move |_| {
                                                                overlay_busy.set(true);
                                                                spawn(async move {
                                                                    match submit_fork_post_overlay(
                                                                        board_vk,
                                                                        orig_tid,
                                                                        None,
                                                                        ForkOverlayKind::DeleteTopic,
                                                                    )
                                                                    .await
                                                                    {
                                                                        Ok(()) => crate::components::app::toasts::show(t(
                                                                            "Archived topic deleted on this fork (original forum untouched).",
                                                                        )),
                                                                        Err(e) => crate::components::app::toasts::show_error(e),
                                                                    }
                                                                    overlay_busy.set(false);
                                                                });
                                                            },
                                                            Ld { icon: LdTrash2, size: 11 }
                                                            {t("Delete on fork")}
                                                        }
                                                    }
                                                }
                                            }

                                            if is_editing_op {
                                                div { class: "space-y-2 pt-1",
                                                    input {
                                                        r#type: "text",
                                                        class: "w-full px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text",
                                                        value: "{edit_title_buf}",
                                                        oninput: move |evt| edit_title_buf.set(evt.value()),
                                                    }
                                                    textarea {
                                                        class: "w-full min-h-20 px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text resize-y",
                                                        value: "{edit_body_buf}",
                                                        oninput: move |evt| edit_body_buf.set(evt.value()),
                                                    }
                                                    div { class: "flex justify-end gap-2",
                                                        button {
                                                            r#type: "button",
                                                            class: "px-2.5 py-1 rounded border border-border text-xs text-text",
                                                            onclick: move |_| editing_target.set(None),
                                                            {t("Cancel")}
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: "px-3 py-1 rounded bg-accent text-white text-xs font-medium disabled:opacity-50",
                                                            disabled: *overlay_busy.read(),
                                                            onclick: move |_| {
                                                                let next_t = edit_title_buf.peek().clone();
                                                                let next_b = edit_body_buf.peek().clone();
                                                                overlay_busy.set(true);
                                                                spawn(async move {
                                                                    match submit_fork_post_overlay(
                                                                        board_vk,
                                                                        orig_tid,
                                                                        None,
                                                                        ForkOverlayKind::EditTopic {
                                                                            title: next_t,
                                                                            body: next_b,
                                                                        },
                                                                    )
                                                                    .await
                                                                    {
                                                                        Ok(()) => {
                                                                            editing_target.set(None);
                                                                            crate::components::app::toasts::show(t(
                                                                                "Archived topic updated on this fork.",
                                                                            ));
                                                                        }
                                                                        Err(e) => crate::components::app::toasts::show_error(e),
                                                                    }
                                                                    overlay_busy.set(false);
                                                                });
                                                            },
                                                            {t("Save on fork")}
                                                        }
                                                    }
                                                }
                                            } else if topic_deleted {
                                                p { class: "text-xs italic text-text-muted",
                                                    {t("This archived topic was deleted by its author on this fork.")}
                                                }
                                            } else {
                                                p { class: "text-sm text-text whitespace-pre-wrap break-words",
                                                    "{eff_body}"
                                                }
                                            }
                                        }

                                        // Archived replies
                                        for reply in topic.replies.iter().cloned() {
                                            {
                                                let pid = reply.origin_post_id;
                                                let post_ov = fork_state_inner.overlay_for(&orig_tid, Some(pid)).cloned();
                                                let (eff_text, post_deleted, post_edited_fork) = match &post_ov {
                                                    Some(ov) => match &ov.kind {
                                                        ForkOverlayKind::EditPost { text } => (text.clone(), false, true),
                                                        ForkOverlayKind::DeletePost => (String::new(), true, true),
                                                        _ => (reply.text.clone(), false, false),
                                                    },
                                                    None => (reply.text.clone(), false, false),
                                                };
                                                let is_my_reply = my_ids_inner.contains(&reply.author_id);
                                                let is_reply_founder = reply.author_id == origin_owner_id;
                                                let is_editing_this = current_editing == Some((orig_tid, Some(pid)));
                                                let text_for_edit = eff_text.clone();
                                                rsx! {
                                                    div {
                                                        key: "arch-reply-{bs58::encode(&pid).into_string()}",
                                                        class: "rounded-lg border border-border/80 bg-panel/80 p-2.5 space-y-1.5 ml-2 sm:ml-4",
                                                        div { class: "flex items-center justify-between gap-2 text-[11px] text-text-muted flex-wrap",
                                                            div { class: "flex items-center gap-1.5 flex-wrap",
                                                                span { class: "font-medium text-text", "{reply.author_name}" }
                                                                if is_reply_founder {
                                                                    span { class: "px-1.5 py-0.5 rounded bg-surface border border-border text-[10px]",
                                                                        {t("Original Founder")}
                                                                    }
                                                                }
                                                                if reply.edited || post_edited_fork {
                                                                    span { class: "italic", "· " {t("edited")} }
                                                                }
                                                            }
                                                            if is_my_reply && !post_deleted {
                                                                div { class: "flex items-center gap-1.5",
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-border bg-surface hover:bg-surface-hover text-[10px] text-text",
                                                                        onclick: move |_| {
                                                                            edit_body_buf.set(text_for_edit.clone());
                                                                            editing_target.set(Some((orig_tid, Some(pid))));
                                                                        },
                                                                        Ld { icon: LdPencil, size: 10 }
                                                                        {t("Edit on fork")}
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-border bg-surface hover:bg-error-bg text-[10px] text-danger-fg",
                                                                        disabled: *overlay_busy.read(),
                                                                        onclick: move |_| {
                                                                            overlay_busy.set(true);
                                                                            spawn(async move {
                                                                                match submit_fork_post_overlay(
                                                                                    board_vk,
                                                                                    orig_tid,
                                                                                    Some(pid),
                                                                                    ForkOverlayKind::DeletePost,
                                                                                )
                                                                                .await
                                                                                {
                                                                                    Ok(()) => crate::components::app::toasts::show(t(
                                                                                        "Archived reply deleted on this fork.",
                                                                                    )),
                                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                                }
                                                                                overlay_busy.set(false);
                                                                            });
                                                                        },
                                                                        Ld { icon: LdTrash2, size: 10 }
                                                                        {t("Delete on fork")}
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        if is_editing_this {
                                                            div { class: "space-y-1.5",
                                                                textarea {
                                                                    class: "w-full min-h-16 px-2.5 py-1.5 rounded-lg bg-surface border border-border text-xs text-text resize-y",
                                                                    value: "{edit_body_buf}",
                                                                    oninput: move |evt| edit_body_buf.set(evt.value()),
                                                                }
                                                                div { class: "flex justify-end gap-2",
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "px-2 py-0.5 rounded border border-border text-xs text-text",
                                                                        onclick: move |_| editing_target.set(None),
                                                                        {t("Cancel")}
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "px-2.5 py-0.5 rounded bg-accent text-white text-xs font-medium",
                                                                        disabled: *overlay_busy.read(),
                                                                        onclick: move |_| {
                                                                            let next_text = edit_body_buf.peek().clone();
                                                                            overlay_busy.set(true);
                                                                            spawn(async move {
                                                                                match submit_fork_post_overlay(
                                                                                    board_vk,
                                                                                    orig_tid,
                                                                                    Some(pid),
                                                                                    ForkOverlayKind::EditPost { text: next_text },
                                                                                )
                                                                                .await
                                                                                {
                                                                                    Ok(()) => {
                                                                                        editing_target.set(None);
                                                                                        crate::components::app::toasts::show(t(
                                                                                            "Archived reply updated on this fork.",
                                                                                        ));
                                                                                    }
                                                                                    Err(e) => crate::components::app::toasts::show_error(e),
                                                                                }
                                                                                overlay_busy.set(false);
                                                                            });
                                                                        },
                                                                        {t("Save on fork")}
                                                                    }
                                                                }
                                                            }
                                                        } else if post_deleted {
                                                            p { class: "text-xs italic text-text-muted",
                                                                {t("This archived reply was deleted by its author on this fork.")}
                                                            }
                                                        } else {
                                                            p { class: "text-xs text-text whitespace-pre-wrap break-words",
                                                                "{eff_text}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        // Clear temporal fork divider
                                        div { class: "flex items-center gap-2 py-1 text-[11px] text-text-muted",
                                            div { class: "flex-1 h-px bg-border" }
                                            span { class: "px-2 text-center",
                                                {tf(
                                                    "Forked from \"{name}\" on {date} · Replies below belong to this fork",
                                                    &[
                                                        ("name", &origin_name_inner),
                                                        ("date", &fork_date_inner),
                                                    ]
                                                )}
                                            }
                                            div { class: "flex-1 h-px bg-border" }
                                        }

                                        // Copy-on-Write continuation link or quick reply creator
                                        if let Some(href) = cont_href {
                                            div { class: "flex items-center justify-end",
                                                a {
                                                    href: "{href}",
                                                    class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent/85 text-white text-xs font-medium transition-colors",
                                                    Ld { icon: LdMessageSquare, size: 13 }
                                                    {t("Open live continuation topic")}
                                                }
                                            }
                                        } else if can_participate {
                                            div { class: "space-y-2",
                                                textarea {
                                                    class: "w-full min-h-16 px-3 py-2 rounded-lg bg-panel border border-border text-xs text-text resize-y",
                                                    placeholder: t("Write a reply to continue this archived topic on the fork…"),
                                                    value: "{continue_draft}",
                                                    disabled: *continue_busy.read(),
                                                    oninput: move |evt| continue_draft.set(evt.value()),
                                                }
                                                div { class: "flex justify-end",
                                                    button {
                                                        r#type: "button",
                                                        class: "inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-accent hover:bg-accent/85 text-white text-xs font-medium disabled:opacity-50 transition-colors",
                                                        disabled: *continue_busy.read() || continue_draft.read().trim().is_empty(),
                                                        onclick: move |_| {
                                                            if *continue_busy.peek() {
                                                                return;
                                                            }
                                                            let text = continue_draft.peek().clone();
                                                            let b58 = board_b58_nav.clone();
                                                            continue_busy.set(true);
                                                            spawn(async move {
                                                                match continue_archived_topic(board_vk, orig_tid, text).await {
                                                                    Ok(new_tid) => {
                                                                        continue_draft.set(String::new());
                                                                        let tid_b58 = bs58::encode(new_tid.as_bytes()).into_string();
                                                                        if let Some(win) = web_sys::window() {
                                                                            let _ = win.location().set_hash(&format!("/forum/{b58}/topic/{tid_b58}"));
                                                                        }
                                                                    }
                                                                    Err(err) => {
                                                                        crate::components::app::toasts::show_error(err);
                                                                    }
                                                                }
                                                                continue_busy.set(false);
                                                            });
                                                        },
                                                        Ld { icon: LdMessageSquare, size: 13 }
                                                        {if *continue_busy.read() { t("Continuing…") } else { t("Continue discussion on fork") }}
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
