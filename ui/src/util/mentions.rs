//! @mention parsing, chips and composer autocomplete helpers.
//!
//! Messages carry plain `@Nickname` text. The composer inserts an explicit
//! `@[Nickname](mention:<member-id>)` token so a chip stays attached to the
//! member even after a rename. Both forms are rendered as one chip.

use fora_core::sort::CompactSort;
use crate::board_data::BoardData;
use fora_core::board_state::member::MemberId;
use std::collections::HashSet;
use std::str::FromStr;

const OPEN: char = '\u{E000}';
const CLOSE: char = '\u{E001}';
const MAX_QUERY: u32 = 48;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MentionDirectory {
    members: Vec<MentionMember>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MentionMember {
    pub id: MemberId,
    pub name: String,
    lower: String,
    lower_chars: Vec<char>,
}

impl MentionDirectory {
    pub fn from_names(names: impl IntoIterator<Item = (MemberId, String)>) -> Self {
        let mut seen = HashSet::new();
        let mut members: Vec<MentionMember> = names
            .into_iter()
            .filter(|(_, name)| {
                let name = name.trim();
                !name.is_empty() && name != "Unknown"
            })
            .filter(|(id, _)| seen.insert(*id))
            .map(|(id, name)| {
                let lower = name.to_lowercase();
                let lower_chars = lower.chars().collect();
                MentionMember {
                    id,
                    lower,
                    lower_chars,
                    name,
                }
            })
            .collect();
        members.compact_sort_by(|a, b| {
            b.name
                .chars()
                .count()
                .cmp(&a.name.chars().count())
                .then_with(|| a.name.cmp(&b.name))
        });
        Self { members }
    }

    /// Every member with a usable nickname, including the owner when the owner
    /// has no member record.
    pub fn from_board(board: &BoardData) -> Self {
        let mut names: Vec<(MemberId, String)> = board
            .board_state
            .member_info
            .member_info
            .iter()
            .map(|info| {
                let id = info.member_info.member_id;
                (
                    id,
                    board
                        .display_nickname(id)
                        .unwrap_or_else(|| id.to_string()),
                )
            })
            .collect();
        for member in &board.board_state.members.members {
            let id = member.member.id();
            names.push((
                id,
                board
                    .display_nickname(id)
                    .unwrap_or_else(|| id.to_string()),
            ));
        }
        let owner = MemberId::from(&board.owner_vk);
        names.push((
            owner,
            board
                .display_nickname(owner)
                .unwrap_or_else(|| "Unknown".to_string()),
        ));
        Self::from_names(names)
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Members matching the text after `@`, best matches first.
    pub fn search(&self, query: &str) -> Vec<MentionMember> {
        let query = query.trim().to_lowercase();
        let mut matches: Vec<MentionMember> = self
            .members
            .iter()
            .filter(|member| query.is_empty() || member.lower.contains(&query))
            .cloned()
            .collect();
        matches.compact_sort_by(|a, b| {
            b.lower
                .starts_with(&query)
                .cmp(&a.lower.starts_with(&query))
                .then_with(|| a.name.cmp(&b.name))
        });
        matches.truncate(8);
        matches
    }

    /// Markdown plus mention chips. Plain `@Nickname` and explicit tokens both
    /// become a `fora-mention` span with a data-member-id.
    pub fn render_html(&self, text: &str, self_id: Option<MemberId>) -> String {
        let (open_delim, close_delim) = choose_placeholder_delimiters(text);
        let (masked, mut chips) = self.mask_mentions(text, &open_delim, &close_delim);
        // Never trust the name written in a token: resolve it from the ID so
        // `@[OwnerP](mention:<attacker>)` cannot render as the real owner.
        // If the ID is unknown, also ensure the untrusted label cannot mimic a
        // known member's name (or lookalike).
        for (id, name) in chips.iter_mut() {
            if let Some(member) = self.members.iter().find(|member| member.id == *id) {
                *name = member.name.clone();
            } else {
                let candidate_key = confusable_key(name.trim());
                let impersonates_known = !candidate_key.is_empty()
                    && self
                        .members
                        .iter()
                        .any(|member| confusable_key(member.name.trim()) == candidate_key);
                if impersonates_known {
                    let short = id.to_string();
                    *name = format!("user-{}", &short[..short.len().min(8)]);
                }
            }
        }
        let html = crate::util::markdown::text_to_html(&masked);
        restore_chips(&html, &chips, self_id, &open_delim, &close_delim)
    }

    fn mask_mentions(
        &self,
        text: &str,
        open_delim: &str,
        close_delim: &str,
    ) -> (String, Vec<(MemberId, String)>) {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut chips: Vec<(MemberId, String)> = Vec::new();
        let mut fence: Option<(char, usize)> = None;
        let mut line_start = true;
        let mut i = 0;
        while i < chars.len() {
            // Check fenced code block open/close at the start of a line
            // (CommonMark allows 0..=3 leading spaces before 3+ '`' or '~').
            if line_start {
                let mut indent = 0;
                while indent < 3 && i + indent < chars.len() && chars[i + indent] == ' ' {
                    indent += 1;
                }
                if let Some(&fch) = chars.get(i + indent) {
                    if fch == '`' || fch == '~' {
                        let mut run = 1;
                        while i + indent + run < chars.len() && chars[i + indent + run] == fch {
                            run += 1;
                        }
                        if run >= 3 {
                            // Find end of this line.
                            let mut line_end = i + indent + run;
                            while line_end < chars.len() && chars[line_end] != '\n' {
                                line_end += 1;
                            }
                            let rest_of_line = &chars[i + indent + run..line_end];
                            match fence {
                                None => {
                                    // Info string on a backtick fence cannot contain backticks.
                                    let valid_open = fch == '~' || !rest_of_line.contains(&'`');
                                    if valid_open {
                                        fence = Some((fch, run));
                                        for &c in &chars[i..line_end] {
                                            out.push(c);
                                        }
                                        i = line_end;
                                        line_start = false;
                                        continue;
                                    }
                                }
                                Some((open_ch, open_len)) => {
                                    // Closing fence must use same char, >= length, and only whitespace after.
                                    let valid_close = fch == open_ch
                                        && run >= open_len
                                        && rest_of_line
                                            .iter()
                                            .all(|&c| c == ' ' || c == '\t' || c == '\r');
                                    if valid_close {
                                        fence = None;
                                        for &c in &chars[i..line_end] {
                                            out.push(c);
                                        }
                                        i = line_end;
                                        line_start = false;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let ch = chars[i];
            if ch == '\n' {
                out.push(ch);
                i += 1;
                line_start = true;
                continue;
            }

            // CommonMark inline code spans: a run of N backticks opens a code
            // span only if a matching run of EXACTLY N backticks follows before
            // a blank line (paragraph break) or EOF.
            if fence.is_none() && ch == '`' {
                let mut run = 1;
                while i + run < chars.len() && chars[i + run] == '`' {
                    run += 1;
                }
                if let Some(close_pos) = find_matching_backtick_run(&chars, i + run, run) {
                    let end = close_pos + run;
                    for &c in &chars[i..end] {
                        out.push(c);
                    }
                    i = end;
                    line_start = false;
                    continue;
                } else {
                    // Unmatched backticks are literal text, not an inline code span.
                    for _ in 0..run {
                        out.push('`');
                    }
                    i += run;
                    line_start = false;
                    continue;
                }
            }

            // Skip bare/markdown http(s) URLs verbatim so `@Nickname` inside URL
            // paths/queries (e.g. `https://example.com/@Alice`) is never masked
            // with PUA delimiters that markdown-rs would percent-encode.
            if fence.is_none()
                && (ch == 'h' || ch == 'H')
                && (i == 0 || !chars[i - 1].is_alphanumeric())
                && starts_with_http_scheme(&chars[i..])
            {
                let mut end = i;
                while end < chars.len()
                    && !chars[end].is_whitespace()
                    && !matches!(chars[end], ')' | ']' | '>' | '"' | '\'' | '<')
                {
                    end += 1;
                }
                for &c in &chars[i..end] {
                    out.push(c);
                }
                i = end;
                line_start = false;
                continue;
            }

            if fence.is_none() && ch == '@' {
                if let Some((end, id, name)) = parse_explicit(&chars, i) {
                    out.push_str(open_delim);
                    out.push_str(&chips.len().to_string());
                    out.push_str(close_delim);
                    chips.push((id, name));
                    i = end;
                    line_start = false;
                    continue;
                }
                let prev_ok = i == 0 || {
                    let prev = chars[i - 1];
                    !prev.is_alphanumeric() && prev != '_' && prev != '@' && prev != '/'
                };
                if prev_ok {
                    let rest = &chars[i + 1..];
                    let matched = self.members.iter().find_map(|member| {
                        let consumed =
                            match_case_insensitive_prefix(rest, &member.lower_chars)?;
                        let boundary_ok = match rest.get(consumed) {
                            Some(&after) => !after.is_alphanumeric() && after != '_',
                            None => true,
                        };
                        boundary_ok.then_some((member, consumed))
                    });
                    if let Some((member, consumed)) = matched {
                        out.push_str(open_delim);
                        out.push_str(&chips.len().to_string());
                        out.push_str(close_delim);
                        chips.push((member.id, member.name.clone()));
                        i += 1 + consumed;
                        line_start = false;
                        continue;
                    }
                }
            }
            out.push(ch);
            i += 1;
            line_start = false;
        }
        (out, chips)
    }
}

/// Choose placeholder delimiters guaranteed not to appear anywhere in `text`,
/// preventing user-supplied PUA characters (`\u{E000}` / `\u{E001}`) from
/// colliding with mention chip placeholders.
fn choose_placeholder_delimiters(text: &str) -> (String, String) {
    let mut nonce = 0u32;
    loop {
        let open = format!("{OPEN}FM{nonce}X");
        let close = format!("X{nonce}MF{CLOSE}");
        if !text.contains(&open) && !text.contains(&close) {
            return (open, close);
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Find the start index of the next run of EXACTLY `target_run` backticks in
/// `chars[start..]`, stopping at a blank line (paragraph boundary).
fn find_matching_backtick_run(chars: &[char], start: usize, target_run: usize) -> Option<usize> {
    let mut j = start;
    while j < chars.len() {
        if chars[j] == '\n' {
            // Stop at blank line (optional spaces/tabs/CR between two newlines).
            let mut k = j + 1;
            while k < chars.len() && (chars[k] == ' ' || chars[k] == '\t' || chars[k] == '\r') {
                k += 1;
            }
            if k < chars.len() && chars[k] == '\n' {
                return None;
            }
            j += 1;
            continue;
        }
        if chars[j] == '`' {
            let mut run = 1;
            while j + run < chars.len() && chars[j + run] == '`' {
                run += 1;
            }
            if run == target_run {
                return Some(j);
            }
            j += run;
            continue;
        }
        j += 1;
    }
    None
}

/// Match `lower_target` against a prefix of `rest` case-insensitively without
/// allocating, returning the number of `char`s consumed from `rest`.
fn match_case_insensitive_prefix(rest: &[char], lower_target: &[char]) -> Option<usize> {
    let mut ti = 0;
    let mut ri = 0;
    while ti < lower_target.len() {
        let &ch = rest.get(ri)?;
        ri += 1;
        for lc in ch.to_lowercase() {
            if lower_target.get(ti) != Some(&lc) {
                return None;
            }
            ti += 1;
        }
    }
    Some(ri)
}

/// Case-insensitive check for `http://` or `https://` at the start of `slice`.
fn starts_with_http_scheme(slice: &[char]) -> bool {
    const HTTP: &[u8] = b"http://";
    const HTTPS: &[u8] = b"https://";
    let matches_ascii = |prefix: &[u8]| {
        slice.len() >= prefix.len()
            && slice[..prefix.len()]
                .iter()
                .zip(prefix.iter())
                .all(|(&c, &p)| c.is_ascii() && (c as u8).to_ascii_lowercase() == p)
    };
    matches_ascii(HTTPS) || matches_ascii(HTTP)
}

/// Parse `@[Name](mention:<id>)` starting at `start` (the `@`).
/// Handles backslash-escaped brackets (`\]`, `\[`, `\\`) and `@` inside `Name`,
/// returning the unescaped display name.
fn parse_explicit(chars: &[char], start: usize) -> Option<(usize, MemberId, String)> {
    const MAX_EXPLICIT_NAME_CHARS: usize = 256;
    // Base58-encoded 32-byte MemberId is at most 44 chars; cap scan to prevent O(N^2) DoS.
    const MAX_EXPLICIT_ID_CHARS: usize = 64;
    if start + 2 >= chars.len() || chars[start + 1] != '[' {
        return None;
    }
    // Find unescaped `]` while unescaping `\\`, `\[`, `\]` into `name`.
    let mut close = start + 2;
    let mut name = String::new();
    while close < chars.len() && chars[close] != ']' {
        if name.len() >= MAX_EXPLICIT_NAME_CHARS * 4 {
            return None;
        }
        let c = chars[close];
        if c == '\n' {
            return None;
        }
        if c == '\\' {
            let next = *chars.get(close + 1)?;
            if next == '\n' {
                return None;
            }
            name.push(next);
            close += 2;
            continue;
        }
        name.push(c);
        close += 1;
    }
    if close >= chars.len() || chars[close] != ']' || close + 9 >= chars.len() {
        return None;
    }
    let opener: String = chars[close + 1..close + 10].iter().collect();
    if opener != "(mention:" {
        return None;
    }
    let id_start = close + 10;
    let id_limit = (id_start + MAX_EXPLICIT_ID_CHARS).min(chars.len());
    let mut end = id_start;
    while end < id_limit && chars[end] != ')' {
        if chars[end] == '\n' || chars[end] == ' ' {
            return None;
        }
        end += 1;
    }
    if end >= chars.len() || chars[end] != ')' {
        return None;
    }
    let id_text: String = chars[id_start..end].iter().collect();
    let id = MemberId::from_str(&id_text).ok()?;
    Some((end + 1, id, name))
}

fn restore_chips(
    html: &str,
    chips: &[(MemberId, String)],
    self_id: Option<MemberId>,
    open_delim: &str,
    close_delim: &str,
) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    let mut in_tag = false;
    while let Some(open_at) = rest.find(open_delim) {
        let prefix = &rest[..open_at];
        for ch in prefix.chars() {
            match ch {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ => {}
            }
        }
        out.push_str(prefix);
        let after = &rest[open_at + open_delim.len()..];
        let Some(close_at) = after.find(close_delim) else {
            out.push_str(&rest[open_at..]);
            return out;
        };
        let index = &after[..close_at];
        let consumed = open_at + open_delim.len() + index.len() + close_delim.len();
        match index.parse::<usize>().ok().and_then(|index| chips.get(index)) {
            Some((id, name)) => {
                if in_tag {
                    out.push('@');
                    out.push_str(&escape_attr(name));
                } else {
                    out.push_str(&chip_html(id, name, self_id == Some(*id)));
                }
            }
            None => out.push_str(&rest[open_at..consumed]),
        }
        rest = &rest[consumed..];
    }
    out.push_str(rest);
    out
}

fn chip_html(id: &MemberId, name: &str, is_self: bool) -> String {
    let class = if is_self {
        "fora-mention fora-mention-self"
    } else {
        "fora-mention"
    };
    format!(
        r#"<span class="{class}" data-member-id="{id}" title="View {}">@{}</span>"#,
        escape_attr(name),
        escape_html(name)
    )
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn escape_attr(text: &str) -> String {
    escape_html(text)
}

/// Token inserted by the composer. Brackets in the name are escaped so the
/// markdown link syntax stays intact.
pub fn mention_token(member: &MentionMember) -> String {
    let name = member
        .name
        .replace('\\', "\\\\")
        .replace('[', "\\[")
        .replace(']', "\\]");
    format!("@[{}](mention:{})", name, member.id)
}

pub fn mention_token_for(id: &MemberId, name: &str) -> String {
    let lower = name.to_lowercase();
    let lower_chars = lower.chars().collect();
    mention_token(&MentionMember {
        id: *id,
        name: name.to_string(),
        lower,
        lower_chars,
    })
}

/// Current `@query` at the textarea caret, with UTF-16 range for replacement.
#[cfg(target_arch = "wasm32")]
pub fn textarea_context(id: &str) -> Option<MentionAutocomplete> {
    let start = crate::util::textarea_mention_start(id, MAX_QUERY);
    if start < 0 {
        return None;
    }
    let query = crate::util::textarea_mention_query(id);
    let end = crate::util::textarea_mention_end(id);
    Some(MentionAutocomplete {
        start: start as u32,
        end,
        query,
        selected: 0,
    })
}

/// Replace the active `@query` with a mention token and return the new value.
pub fn replace_context(id: &str, context: &MentionAutocomplete, member: &MentionMember) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        crate::util::textarea_replace_range(
            id,
            context.start,
            context.end,
            &mention_token(member),
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (id, context, member);
        String::new()
    }
}

/// Skeleton used to compare lookalike names. It folds common Cyrillic/Greek
/// homoglyphs, zero-width/combining characters and digit substitutions.
pub fn confusable_key(name: &str) -> String {
    let folded: String = name
        .chars()
        .filter(|ch| {
            !matches!(
                ch,
                '\u{200B}'..='\u{200D}'
                    | '\u{FEFF}'
                    | '\u{0300}'..='\u{036F}'
                    | '\u{1AB0}'..='\u{1AFF}'
            )
        })
        .map(|ch| match ch {
            'А' | 'Α' | 'а' | 'α' => 'a',
            'В' | 'Β' | 'Ь' | 'β' => 'b',
            'С' | 'Ϲ' | 'с' | 'ϲ' => 'c',
            'Е' | 'Ε' | 'е' | 'ε' => 'e',
            'Н' | 'Η' | 'н' | 'η' => 'h',
            'І' | 'Ι' | 'і' | 'ι' => 'i',
            'Ј' | 'ϳ' => 'j',
            'К' | 'Κ' | 'к' | 'κ' => 'k',
            'М' | 'Μ' | 'м' | 'μ' => 'm',
            'О' | 'Ο' | 'о' | 'ο' => 'o',
            'Р' | 'Ρ' | 'р' | 'ρ' => 'p',
            'Ѕ' | 'ѕ' => 's',
            'Т' | 'Τ' | 'т' | 'τ' => 't',
            'Х' | 'Χ' | 'х' | 'χ' => 'x',
            'У' | 'Υ' | 'у' | 'υ' => 'y',
            'З' | 'Ζ' | 'з' | 'ζ' => 'z',
            other => other,
        })
        .flat_map(|ch| ch.to_lowercase())
        .collect();
    folded
        .replace('0', "o")
        .replace('1', "l")
        .replace("rn", "m")
        .replace("vv", "w")
}

/// Return the existing name that `candidate` could be mistaken for.
pub fn similar_name<'a>(
    candidate: &str,
    existing: impl IntoIterator<Item = &'a str>,
) -> Option<String> {
    let key = confusable_key(candidate.trim());
    if key.is_empty() {
        return None;
    }
    existing.into_iter().find_map(|name| {
        (confusable_key(name.trim()) == key && name.trim() != candidate.trim())
            .then(|| name.to_string())
    })
}

/// Turn explicit tokens back into readable `@Name` text for the edit form.
pub fn readable_mentions(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '@' {
            if let Some((end, _, name)) = parse_explicit(&chars, index) {
                out.push('@');
                out.push_str(&name);
                index = end;
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// Whether a message mentions this member, using either a plain `@Nickname`
/// or the explicit `@[Nickname](mention:<id>)` token inserted by autocomplete.
pub fn mentions_member(text: &str, member_id: MemberId, nickname: &str) -> bool {
    if text.contains(&format!("](mention:{member_id})")) {
        return true;
    }
    if nickname.is_empty() {
        return false;
    }
    let needle = format!("@{}", nickname.to_lowercase());
    let lower = text.to_lowercase();
    let mut from = 0;
    while let Some(offset) = lower[from..].find(&needle) {
        let start = from + offset;
        let before_ok = lower[..start]
            .chars()
            .next_back()
            .map(|ch| !ch.is_alphanumeric() && ch != '_' && ch != '@')
            .unwrap_or(true);
        let after_ok = lower[start + needle.len()..]
            .chars()
            .next()
            .map(|ch| !ch.is_alphanumeric() && ch != '_')
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        from = start + needle.len();
    }
    false
}

#[derive(Clone, Debug, PartialEq)]
pub struct MentionAutocomplete {
    pub start: u32,
    pub end: u32,
    pub query: String,
    pub selected: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(n: u8, name: &str) -> (MemberId, String) {
        (MemberId::from_bytes([n; 32]), name.to_string())
    }

    fn directory() -> MentionDirectory {
        MentionDirectory::from_names(vec![
            member(1, "Alice"),
            member(2, "Alice Smith"),
            member(3, "Bob"),
        ])
    }

    #[test]
    fn plain_mentions_become_chips() {
        let html = directory().render_html("hi @Alice and @Bob", Some(MemberId::from_bytes([3; 32])));
        assert!(html.contains("data-member-id="));
        assert!(html.contains("fora-mention-self"));
        assert!(html.contains(">@Alice</span>"), "{html}");
        assert!(html.contains(">@Bob</span>"), "{html}");
    }

    #[test]
    fn longest_name_wins() {
        let html = directory().render_html("@Alice Smith", None);
        assert!(html.contains(">@Alice Smith</span>"), "{html}");
        assert!(!html.contains(">@Alice</span>"), "{html}");
    }

    #[test]
    fn explicit_token_survives_rename() {
        let id = MemberId::from_bytes([7; 32]);
        let text = format!("@[Old Name](mention:{id})");
        let html = directory().render_html(&text, None);
        assert!(html.contains(">@Old Name</span>"), "{html}");
        assert!(html.contains(&format!(r#"data-member-id="{id}""#)), "{html}");
    }

    #[test]
    fn lookalike_names_are_flagged() {
        assert_eq!(confusable_key("Аlice"), confusable_key("Alice"));
        assert_eq!(
            similar_name("Аlice", ["Alice", "Bob"]),
            Some("Alice".to_string())
        );
        assert!(similar_name("Carol", ["Alice", "Bob"]).is_none());
    }

    #[test]
    fn a_token_cannot_spoof_another_name() {
        let id = MemberId::from_bytes([7; 32]);
        let directory = MentionDirectory::from_names(vec![(id, "Alice".to_string())]);
        let html = directory.render_html(
            &format!("@[OwnerP](mention:{id})"),
            None,
        );
        assert!(html.contains(">@Alice</span>"), "{html}");
        assert!(!html.contains(">@OwnerP</span>"), "{html}");
    }

    #[test]
    fn code_is_not_touched() {
        let html = directory().render_html("`@Alice`\n```\n@Alice\n```", None);
        assert!(!html.contains("data-member-id"), "{html}");
        assert!(html.contains("@Alice"), "{html}");
    }

    #[test]
    fn email_is_not_a_mention() {
        let html = directory().render_html("write to a@Alice.com", None);
        assert!(!html.contains("data-member-id"), "{html}");
    }

    #[test]
    fn search_orders_prefix_matches_first() {
        let found = directory().search("ali");
        assert_eq!(found[0].name, "Alice");
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn notification_matching_understands_tokens_and_plain_names() {
        let id = MemberId::from_bytes([4; 32]);
        assert!(mentions_member("hello @Bob", id, "Bob"));
        assert!(mentions_member(
            &format!("hello @[Bob](mention:{id})"),
            id,
            "Bob"
        ));
        assert!(mentions_member("hello @bob", id, "Bob"));
        assert!(!mentions_member("mail me at a@Bob.com", id, "Bob"));
        assert!(!mentions_member("hello @Bobby", id, "Bob"));
    }

    #[test]
    fn unknown_id_cannot_impersonate_known_member() {
        let fake_id = MemberId::from_bytes([99; 32]);
        let html = directory().render_html(&format!("@[Alice](mention:{fake_id})"), None);
        assert!(
            !html.contains(">@Alice</span>"),
            "unknown ID must not render as a known member's name: {html}"
        );
        assert!(
            html.contains(">@user-"),
            "impersonating unknown ID should fall back to user-<id>: {html}"
        );
    }

    #[test]
    fn mention_inside_markdown_link_title_does_not_break_attributes() {
        let html = directory().render_html(r#"[click](https://freenet.org "hi @Alice")"#, None);
        assert!(
            !html.contains(r#"title="hi <span"#),
            "mention chip must not be injected inside an HTML attribute: {html}"
        );
        assert!(
            html.contains(r#"title="hi @Alice""#),
            "mention inside attribute should stay plain text: {html}"
        );
    }

    #[test]
    fn escaped_brackets_and_at_in_explicit_mention_round_trip() {
        let id = MemberId::from_bytes([11; 32]);
        let name = r#"A[B]\@C"#;
        let tok = mention_token_for(&id, name);
        assert_eq!(readable_mentions(&tok), format!("@{name}"));
        let dir = MentionDirectory::from_names(vec![(id, name.to_string())]);
        let html = dir.render_html(&format!("hello {tok}!"), None);
        assert!(html.contains(&format!(r#"data-member-id="{id}""#)), "{html}");
        assert!(html.contains(">@A[B]\\@C</span>"), "{html}");
    }

    #[test]
    fn multi_backtick_inline_code_and_unmatched_backticks_behave_per_commonmark() {
        // Double-backtick span protects @Alice even with inner single backtick.
        let html = directory().render_html("``use `@Alice` here`` and @Bob", None);
        assert!(!html.contains(">@Alice</span>"), "{html}");
        assert!(html.contains(">@Bob</span>"), "{html}");

        // Unmatched single backtick does NOT swallow subsequent mentions.
        let html2 = directory().render_html("typo ` hello @Alice", None);
        assert!(html2.contains(">@Alice</span>"), "{html2}");
    }

    #[test]
    fn fenced_code_blocks_respect_char_length_and_indent() {
        // 4-backtick fence is not closed by 3 backticks; ~~~~ is not closed by ```.
        let text = "   ````\n```\n@Alice\n````\n@Bob\n~~~\n```\n@Alice\n~~~\n";
        let html = directory().render_html(text, None);
        assert!(!html.contains(">@Alice</span>"), "{html}");
        assert!(html.contains(">@Bob</span>"), "{html}");
    }

    #[test]
    fn literal_pua_characters_do_not_collide_with_mention_placeholders() {
        let text = "raw \u{E000}0\u{E001} and \u{E000}FM0X0X0MF\u{E001} ping @Alice";
        let html = directory().render_html(text, None);
        assert!(html.contains("\u{E000}0\u{E001}"), "{html}");
        assert!(html.contains("\u{E000}FM0X0X0MF\u{E001}"), "{html}");
        assert!(html.contains(">@Alice</span>"), "{html}");
    }

    #[test]
    fn crlf_code_fences_and_urls_and_unclosed_explicit_mentions_behave_safely() {
        // CRLF closing fence must close the code block so subsequent mentions render.
        let crlf = "```rust\r\n@Alice\r\n```\r\nping @Bob";
        let html = directory().render_html(crlf, None);
        assert!(!html.contains(">@Alice</span>"), "{html}");
        assert!(html.contains(">@Bob</span>"), "{html}");

        // Plain @Nickname inside a URL must NOT be masked/corrupted into percent-encoded PUA.
        let url_md = "see [profile](https://example.com/@Alice) and https://x.com/?u=@Alice ping @Bob";
        let html_url = directory().render_html(url_md, None);
        assert!(
            html_url.contains(r#"href="https://example.com/@Alice""#),
            "{html_url}"
        );
        assert!(!html_url.contains("%EE%80%80"), "{html_url}");
        assert!(html_url.contains(">@Bob</span>"), "{html_url}");

        // Repeated unclosed explicit mention prefixes must stay linear time.
        let hostile = format!("{} @Alice", "@[a](mention:".repeat(2_000));
        let html_hostile = directory().render_html(&hostile, None);
        assert!(html_hostile.contains(">@Alice</span>"), "{html_hostile}");
    }
}
