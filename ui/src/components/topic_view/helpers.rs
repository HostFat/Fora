//! Mention and formatting helpers for `TopicView`.

use super::*;

pub(super) fn refresh_topic_reply_mentions(
    mut mention_autocomplete: Signal<Option<MentionAutocomplete>>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        let next = crate::util::mentions::textarea_context(TOPIC_REPLY_INPUT_ID);
        mention_autocomplete.set(next);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = &mut mention_autocomplete;
    }
}

pub(super) fn reactor_names_map(
    board: &crate::board_data::BoardData,
    reactions: &BTreeMap<String, Vec<MemberId>>,
) -> HashMap<MemberId, String> {
    let mut names = HashMap::new();
    for members in reactions.values() {
        for member in members {
            names.entry(*member).or_insert_with(|| {
                board
                    .display_nickname(*member)
                    .unwrap_or_else(|| short_id(*member))
            });
        }
    }
    names
}

pub(crate) fn short_id(id: MemberId) -> String {
    id.to_string().chars().take(8).collect()
}

pub(super) fn short_topic(id: MessageId) -> String {
    id.to_string().chars().take(8).collect()
}

pub(crate) fn format_time(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    crate::util::format_utc_as_local_time(ms)
}

pub(crate) fn format_full_time(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    crate::util::format_utc_as_full_datetime(ms)
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum AuthorRoleBadge {
    Owner,
    Admin,
    Custom(Vec<(String, String)>),
    Member,
}

pub(super) fn author_role_badge(
    board: &crate::board_data::BoardData,
    member_id: MemberId,
) -> AuthorRoleBadge {
    if board.is_public_owner_member(member_id) {
        return AuthorRoleBadge::Owner;
    }
    if fora_core::board_state::roles::is_board_admin(&board.board_state, &member_id) {
        return AuthorRoleBadge::Admin;
    }
    let mut custom: Vec<(String, String)> = board
        .board_state
        .roles
        .active_roles_of(&member_id)
        .into_iter()
        .filter_map(|role| {
            let name = role.name.trim();
            if name.is_empty() {
                return None;
            }
            let tooltip = if role.scope.is_empty() {
                name.to_string()
            } else {
                let scopes: Vec<String> = role
                    .scope
                    .iter()
                    .filter_map(|sid| topic_contract::section_name(board, sid))
                    .collect();
                if scopes.is_empty() {
                    name.to_string()
                } else {
                    format!("{name} ({})", scopes.join(", "))
                }
            };
            Some((name.to_string(), tooltip))
        })
        .collect();
    if !custom.is_empty() {
        custom.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
        return AuthorRoleBadge::Custom(custom);
    }
    AuthorRoleBadge::Member
}

#[component]
pub(super) fn AuthorRoleBadges(role: AuthorRoleBadge, compact: bool) -> Element {
    match role {
        AuthorRoleBadge::Owner => rsx! {
            span {
                class: "text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/30 text-icon-warn font-medium w-fit leading-tight",
                {t("Owner")}
            }
        },
        AuthorRoleBadge::Admin => rsx! {
            span {
                class: "text-[10px] px-1.5 py-0.5 rounded bg-sky-500/15 border border-sky-500/30 text-accent font-medium w-fit leading-tight",
                {t("Admin")}
            }
        },
        AuthorRoleBadge::Custom(roles) => {
            let max_visible = if compact { 1 } else { 2 };
            let visible: Vec<(String, String)> = roles.iter().take(max_visible).cloned().collect();
            let hidden_count = roles.len().saturating_sub(max_visible);
            let all_tooltip = roles
                .iter()
                .map(|(_, tip)| tip.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            rsx! {
                div { class: "flex items-center gap-1 flex-wrap min-w-0",
                    for (name, tip) in visible {
                        span {
                            class: "text-[10px] px-1.5 py-0.5 rounded bg-surface border border-border text-text-muted font-medium max-w-full truncate leading-tight",
                            title: "{tip}",
                            "{name}"
                        }
                    }
                    if hidden_count > 0 {
                        span {
                            class: "text-[10px] px-1 py-0.5 rounded bg-surface border border-border text-text-muted leading-tight",
                            title: "{all_tooltip}",
                            "+{hidden_count}"
                        }
                    }
                }
            }
        }
        AuthorRoleBadge::Member => rsx! {
            span {
                class: "text-[10px] text-text-muted leading-tight w-fit",
                {t("Member")}
            }
        },
    }
}

#[component]
pub(super) fn AuthorStatsLine(
    topics: u32,
    replies: u32,
    inconsistent: bool,
    compact: bool,
) -> Element {
    let topics_s = topics.to_string();
    let replies_s = replies.to_string();
    if compact {
        rsx! {
            div { class: "flex items-center gap-1.5 flex-wrap text-[10px] text-text-muted leading-tight",
                span { {tf("Topics: {count}", &[("count", &topics_s)])} }
                span { "·" }
                span { {tf("Replies: {count}", &[("count", &replies_s)])} }
                if inconsistent {
                    span {
                        class: "text-icon-warn font-semibold",
                        title: t("Declared counts exceed visible forum activity"),
                        "⚠"
                    }
                }
            }
        }
    } else {
        rsx! {
            div { class: "flex flex-col gap-0.5 text-[10px] text-text-muted leading-tight",
                div { class: "flex items-center gap-1",
                    span { {tf("Topics: {count}", &[("count", &topics_s)])} }
                    if inconsistent {
                        span {
                            class: "text-icon-warn font-semibold",
                            title: t("Declared counts exceed visible forum activity"),
                            "⚠"
                        }
                    }
                }
                span { {tf("Replies: {count}", &[("count", &replies_s)])} }
            }
        }
    }
}
