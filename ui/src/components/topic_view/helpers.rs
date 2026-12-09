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
    if topics == 0 && replies == 0 && !inconsistent {
        return rsx! {};
    }
    let topics_s = topics.to_string();
    let replies_s = replies.to_string();
    if compact {
        rsx! {
            div { class: "flex items-center gap-1.5 flex-wrap text-[10px] text-text-muted leading-tight",
                if topics > 0 {
                    span { {tf("Topics: {count}", &[("count", &topics_s)])} }
                }
                if topics > 0 && replies > 0 {
                    span { "·" }
                }
                if replies > 0 {
                    span { {tf("Replies: {count}", &[("count", &replies_s)])} }
                }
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
                if topics > 0 {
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
                }
                if replies > 0 {
                    div { class: "flex items-center gap-1",
                        span { {tf("Replies: {count}", &[("count", &replies_s)])} }
                        if topics == 0 && inconsistent {
                            span {
                                class: "text-icon-warn font-semibold",
                                title: t("Declared counts exceed visible forum activity"),
                                "⚠"
                            }
                        }
                    }
                }
                if topics == 0 && replies == 0 && inconsistent {
                    span {
                        class: "text-icon-warn font-semibold",
                        title: t("Declared counts exceed visible forum activity"),
                        "⚠"
                    }
                }
            }
        }
    }
}

/// Format a multi-line safe Markdown blockquote for inserting into Quick Reply.
pub(super) fn format_blockquote(author: &str, body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return format!("> {author}:\n\n");
    }
    let mut lines = trimmed.lines();
    let first = lines.next().unwrap_or("");
    let mut out = format!("> {author}: {first}\n");
    for line in lines {
        if line.trim().is_empty() {
            out.push_str(">\n");
        } else {
            out.push_str(&format!("> {line}\n"));
        }
    }
    out.push('\n');
    out
}

/// Append a quote into `reply` and scroll/focus the Quick Reply textarea.
pub(super) fn insert_quote_into_reply(mut reply: Signal<String>, author: &str, body: &str) {
    let block = format_blockquote(author, body);
    reply.with_mut(|cur| {
        if !cur.trim().is_empty() {
            if cur.ends_with("\n\n") {
                // already separated
            } else if cur.ends_with('\n') {
                cur.push('\n');
            } else {
                cur.push_str("\n\n");
            }
        } else {
            cur.clear();
        }
        cur.push_str(&block);
    });
    focus_quick_reply();
}

/// Scroll the inline Quick Reply textarea into view and focus it at the end.
pub(super) fn focus_quick_reply() {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id("topic-quick-reply"))
        {
            el.scroll_into_view();
            if let Ok(ta) = el.dyn_into::<web_sys::HtmlTextAreaElement>() {
                let _ = ta.focus();
                let len = ta.value().encode_utf16().count() as u32;
                let _ = ta.set_selection_range(len, len);
            }
        }
    }
}

/// Smoothly scroll a DOM element (such as `#topic-unread-divider`) into view.
pub(super) fn scroll_to_element_id(id: &str) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(el) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id(id))
        {
            el.scroll_into_view();
            return true;
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
    }
    false
}

/// Read the active text selection if it lies inside an `<article data-quote-author="...">`,
/// returning `(author, selected_text, clamped_x_px, clamped_y_px)` for the floating
/// "Quote selection" pill.
pub(super) fn read_post_selection() -> Option<(String, String, f64, f64)> {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::prelude::*;

        #[wasm_bindgen(inline_js = "
            export function fora_read_post_selection() {
                const sel = window.getSelection();
                if (!sel || sel.isCollapsed || sel.rangeCount === 0) return null;
                const text = sel.toString().trim();
                if (!text || text.length < 2) return null;
                let node = sel.anchorNode;
                if (!node) return null;
                if (node.nodeType === 3) node = node.parentElement;
                if (!node || typeof node.closest !== 'function') return null;
                // Ignore selections inside inputs/textareas/code editors
                if (node.closest('textarea, input, [contenteditable]')) return null;
                const article = node.closest('article[data-quote-author]');
                if (!article) return null;
                const author = article.getAttribute('data-quote-author') || '';
                if (!author) return null;
                const range = sel.getRangeAt(0);
                const rect = range.getBoundingClientRect();
                if (!rect || (rect.width === 0 && rect.height === 0)) return null;
                const vw = window.innerWidth || 1024;
                const x = Math.max(12, Math.min(vw - 170, rect.left + rect.width / 2 - 70));
                const y = Math.max(56, rect.top - 40);
                return JSON.stringify([author, text.slice(0, 2000), x, y]);
            }
            export function fora_clear_selection() {
                const sel = window.getSelection();
                if (sel && typeof sel.removeAllRanges === 'function') {
                    sel.removeAllRanges();
                }
            }
        ")]
        extern "C" {
            fn fora_read_post_selection() -> Option<String>;
            fn fora_clear_selection();
        }
        let _ = fora_clear_selection;
        let raw = fora_read_post_selection()?;
        let parsed: (String, String, f64, f64) =
            freenet_stdlib::prelude::serde_json::from_str(&raw).ok()?;
        Some(parsed)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        None
    }
}

pub(super) fn clear_post_selection() {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        if let Some(win) = web_sys::window() {
            if let Ok(sel_val) = js_sys::Reflect::get(&win, &wasm_bindgen::JsValue::from_str("getSelection")) {
                if let Some(f) = sel_val.dyn_ref::<js_sys::Function>() {
                    if let Ok(sel) = f.call0(&win) {
                        if let Ok(rem) = js_sys::Reflect::get(&sel, &wasm_bindgen::JsValue::from_str("removeAllRanges")) {
                            if let Some(rf) = rem.dyn_ref::<js_sys::Function>() {
                                let _ = rf.call0(&sel);
                            }
                        }
                    }
                }
            }
        }
    }
}
