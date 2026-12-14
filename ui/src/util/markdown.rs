//! Utilities for converting text to HTML with markdown and URL linkification.

/// Convert message text to HTML with clickable links that open in new tabs.
///
/// Uses GFM autolink literals to linkify plain URLs while correctly
/// skipping URLs inside code spans and other non-text contexts.
fn is_http_url(url: &str) -> bool {
    let bytes = url.as_bytes();
    bytes
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
        || bytes
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
}

/// Normalize CRLF/CR line endings and turn single newlines outside fenced code
/// blocks into Markdown hard breaks (`  \n`) without corrupting code fences.
fn add_hard_breaks_outside_fences(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(normalized.len() + 32);
    let mut fence_char: Option<(u8, usize)> = None;
    let mut lines = normalized.split('\n').peekable();

    while let Some(line) = lines.next() {
        let trimmed = line.trim_start_matches(' ');
        let leading_spaces = line.len() - trimmed.len();
        let fence_marker = if leading_spaces <= 3 {
            let first = trimmed.as_bytes().first().copied();
            if matches!(first, Some(b'`') | Some(b'~')) {
                let ch = first.unwrap();
                let count = trimmed.bytes().take_while(|&b| b == ch).count();
                (count >= 3).then_some((ch, count, &trimmed[count..]))
            } else {
                None
            }
        } else {
            None
        };

        let in_fence_before = fence_char.is_some();
        if let Some((open_ch, open_len)) = fence_char {
            if let Some((ch, count, rest)) = fence_marker {
                if ch == open_ch && count >= open_len && rest.trim().is_empty() {
                    fence_char = None;
                }
            }
        } else if let Some((ch, count, rest)) = fence_marker {
            // Backtick info strings cannot contain backticks in CommonMark.
            if ch != b'`' || !rest.contains('`') {
                fence_char = Some((ch, count));
            }
        }

        out.push_str(line);
        if let Some(next_line) = lines.peek() {
            if !in_fence_before
                && fence_char.is_none()
                && !line.trim().is_empty()
                && !next_line.trim().is_empty()
            {
                out.push_str("  \n");
            } else {
                out.push('\n');
            }
        }
    }
    out
}

pub fn text_to_html(text: &str) -> String {
    // Convert single newlines outside fenced code blocks to hard breaks
    // (two spaces + newline) so chat line breaks render as expected without
    // injecting trailing spaces into code blocks.
    let with_hard_breaks = add_hard_breaks_outside_fences(text);

    // Be explicit about the two safety switches rather than relying on the
    // library defaults: raw HTML is escaped and dangerous URL protocols are
    // dropped. Both are off in markdown-rs today, and a silent default change
    // must not turn user content into markup.
    let mut options = markdown::Options::gfm();
    options.compile.allow_dangerous_html = false;
    options.compile.allow_dangerous_protocol = false;

    let html = markdown::to_html_with_options(&with_hard_breaks, &options)
        .unwrap_or_else(|_| markdown::to_html(&with_hard_breaks));

    // A message is not a document: a `#` heading must not out-rank the page
    // headings, so cap what the content can produce.
    let html = clamp_headings(&html);

    // Block automatic image loads from Markdown (`![alt](url)`) so remote URLs
    // cannot leak the reader's IP address or track reads. Convert http(s) URLs
    // into ordinary clickable links; drop all other image tags to plain text.
    let html = rewrite_markdown_images(&html);

    // Colour fenced code blocks whose language is known.
    let html = highlight_code_blocks(&html);

    // Render inline spoilers (`||hidden text||`) outside code blocks and HTML tags.
    let html = render_spoilers(&html);

    // Add target="_blank" and rel="noopener noreferrer" to all links
    make_links_open_in_new_tab(&html)
}

/// Replace `||spoiler||` and `[spoiler]...[/spoiler]` spans in text nodes
/// (skipping `<pre>`, `<code>`, and HTML tag attributes) with pure-CSS
/// click/keyboard-toggleable spoiler chips.
fn render_spoilers(html: &str) -> String {
    let has_pipes = html.contains("||");
    let has_bbcode = html.to_ascii_lowercase().contains("[spoiler]");
    if !has_pipes && !has_bbcode {
        return html.to_string();
    }
    let mut out = String::with_capacity(html.len() + 64);
    let mut rest = html;
    let mut code_depth = 0usize;

    while !rest.is_empty() {
        if rest.starts_with('<') {
            if let Some(end) = rest.find('>') {
                let tag = &rest[..=end];
                let lower = tag.to_ascii_lowercase();
                if lower.starts_with("<code") || lower.starts_with("<pre") {
                    code_depth += 1;
                } else if lower.starts_with("</code") || lower.starts_with("</pre") {
                    code_depth = code_depth.saturating_sub(1);
                }
                out.push_str(tag);
                rest = &rest[end + 1..];
                continue;
            }
        }
        let next_tag = rest.find('<').unwrap_or(rest.len());
        let text_chunk = &rest[..next_tag];
        if code_depth > 0 {
            out.push_str(text_chunk);
        } else {
            render_spoilers_in_text_chunk(text_chunk, &mut out);
        }
        rest = &rest[next_tag..];
    }
    out
}

fn render_spoilers_in_text_chunk(text_chunk: &str, out: &mut String) {
    let mut cursor = text_chunk;
    while !cursor.is_empty() {
        let lower = cursor.to_ascii_lowercase();
        let next_pipe = cursor.find("||");
        let next_bb = lower.find("[spoiler]");
        let chosen = match (next_pipe, next_bb) {
            (Some(p), Some(b)) => {
                if p <= b {
                    Some((p, false))
                } else {
                    Some((b, true))
                }
            }
            (Some(p), None) => Some((p, false)),
            (None, Some(b)) => Some((b, true)),
            (None, None) => None,
        };
        let Some((open, is_bb)) = chosen else {
            out.push_str(cursor);
            return;
        };
        out.push_str(&cursor[..open]);
        if is_bb {
            let open_len = "[spoiler]".len();
            let close_len = "[/spoiler]".len();
            let after_open = &cursor[open + open_len..];
            let after_lower = &lower[open + open_len..];
            if let Some(close) = after_lower.find("[/spoiler]") {
                let inner = &after_open[..close];
                if !inner.trim().is_empty() {
                    out.push_str(
                        "<label class=\"fora-spoiler\"><input type=\"checkbox\" class=\"fora-spoiler-toggle\" /><span class=\"fora-spoiler-body\">",
                    );
                    out.push_str(inner);
                    out.push_str("</span></label>");
                } else {
                    out.push_str(&cursor[open..open + open_len + close + close_len]);
                }
                cursor = &after_open[close + close_len..];
            } else {
                out.push_str(&cursor[open..open + open_len]);
                cursor = after_open;
            }
        } else {
            let after_open = &cursor[open + 2..];
            if let Some(close) = after_open.find("||") {
                let inner = &after_open[..close];
                if !inner.trim().is_empty() {
                    out.push_str(
                        "<label class=\"fora-spoiler\"><input type=\"checkbox\" class=\"fora-spoiler-toggle\" /><span class=\"fora-spoiler-body\">",
                    );
                    out.push_str(inner);
                    out.push_str("</span></label>");
                } else {
                    out.push_str("||||");
                }
                cursor = &after_open[close + 2..];
            } else {
                out.push_str("||");
                cursor = after_open;
            }
        }
    }
}

fn unescape_html(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Post-process markdown's `<pre><code class="language-x">` blocks. The code
/// text is escaped by markdown; the highlighter receives the plain form and
/// escapes it again in its own spans.
fn highlight_code_blocks(html: &str) -> String {
    const CLOSE: &str = "</code></pre>";
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    while let Some(start) = rest.find("<pre><code") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        // Close on the `<code ...>` tag, not on the `<pre>` tag.
        let Some(code_tag) = after.find("<code") else {
            out.push_str(after);
            return out;
        };
        let Some(open_end) = after[code_tag..].find('>').map(|offset| code_tag + offset) else {
            out.push_str(after);
            return out;
        };
        let open = &after[..=open_end];
        let Some(close) = after.find(CLOSE) else {
            out.push_str(after);
            return out;
        };
        let inner = &after[open_end + 1..close];
        let lang = open
            .split("language-")
            .nth(1)
            .and_then(|tail| {
                tail.split(['"', ' ', '>'])
                    .next()
            })
            .unwrap_or("");
        let lang_label = lang
            .trim()
            .trim_start_matches("language-")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '#' | '-' | '_' | '.'))
            .take(24)
            .collect::<String>();
        out.push_str("<div class=\"fora-code-wrap\"><div class=\"fora-code-head\"><span class=\"fora-code-lang\">");
        if lang_label.is_empty() {
            out.push_str("code");
        } else {
            out.push_str(&lang_label);
        }
        out.push_str("</span><button type=\"button\" class=\"fora-code-copy\" data-copy-code=\"1\" aria-label=\"Copy code\">Copy</button></div>");
        out.push_str(&open.replacen("<pre>", "<pre class=\"code-block\">", 1));
        if let Some(highlighted) = crate::util::highlight::highlight_html(lang, &unescape_html(inner))
        {
            out.push_str(&highlighted);
        } else {
            out.push_str(inner);
        }
        out.push_str(CLOSE);
        out.push_str("</div>");
        rest = &after[close + CLOSE.len()..];
    }
    out.push_str(rest);
    out
}

/// Cap heading levels in rendered content: h1/h2/h3 become h3, h4-h6 become h4.
///
/// Escaped markup inside code spans is `&lt;h1&gt;`, so it is not touched.
fn clamp_headings(html: &str) -> String {
    let mut out = html.to_string();
    for (from, to) in [("h1", "h3"), ("h2", "h3"), ("h5", "h4"), ("h6", "h4")] {
        out = out.replace(&format!("<{from}>"), &format!("<{to}>"));
        out = out.replace(&format!("</{from}>"), &format!("</{to}>"));
    }
    out
}

/// Replace every `<img ...>` tag emitted by Markdown with either a safe
/// clickable link (for `http://`/`https://` URLs) or plain text (for any other
/// scheme/empty src) so no automatic network request can leak the user's IP.
/// When an image already sits inside an `<a>...</a>` (e.g. `[![alt](img)](url)`),
/// emit plain text instead of an invalid nested `<a>`.
fn rewrite_markdown_images(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    let mut anchor_depth: usize = 0;

    fn update_anchor_depth(chunk: &str, depth: &mut usize) {
        let mut s = chunk;
        while let Some(idx) = s.find('<') {
            s = &s[idx + 1..];
            if s.starts_with("a ") || s.starts_with("a>") {
                *depth = depth.saturating_add(1);
            } else if s.starts_with("/a>") {
                *depth = depth.saturating_sub(1);
            }
        }
    }

    while let Some(start) = rest.find("<img ") {
        let prefix = &rest[..start];
        update_anchor_depth(prefix, &mut anchor_depth);
        out.push_str(prefix);
        let after = &rest[start..];
        let Some(end) = after.find('>') else {
            out.push_str(after);
            return out;
        };
        let tag = &after[..=end];
        let src = extract_html_attr(tag, "src").unwrap_or("");
        let alt = extract_html_attr(tag, "alt").unwrap_or("");
        let is_http = is_http_url(src);
        if is_http && anchor_depth == 0 {
            let label = if alt.is_empty() { src } else { alt };
            out.push_str("<a href=\"");
            out.push_str(src);
            out.push_str("\">[Image: ");
            out.push_str(label);
            out.push_str("]</a>");
        } else if !alt.is_empty() {
            out.push_str("[Image: ");
            out.push_str(alt);
            out.push(']');
        } else if is_http {
            out.push_str("[Image: ");
            out.push_str(src);
            out.push(']');
        } else {
            out.push_str("[Image]");
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn extract_html_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let needle = format!("{name}=\"");
    let idx = tag.find(&needle)?;
    let value_start = idx + needle.len();
    let tail = &tag[value_start..];
    let value_end = tail.find('"')?;
    Some(&tail[..value_end])
}

/// Add target="_blank" and rel="noopener noreferrer" to all anchor tags in HTML.
pub fn make_links_open_in_new_tab(html: &str) -> String {
    html.replace(
        "<a href=\"",
        "<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"",
    )
}

/// Convert a single-line board news notice into safe inline HTML.
///
/// - Collapses newlines into spaces and strips block wrappers (`<p>`, headings,
///   blockquotes, lists, code blocks) so the banner stays compact on one flow.
/// - Disallows raw HTML, images (degraded to safe links/text), and dangerous
///   URL protocols (`javascript:`, `data:`, etc.).
/// - Internal Fora hash links (`#/forum/...`) stay in-app (no `target="_blank"`),
///   while `http://`/`https://` links open in a new tab with `noopener noreferrer`.
pub fn notice_to_html(text: &str) -> String {
    let single_line = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if single_line.is_empty() {
        return String::new();
    }

    // Neutralize leading Markdown block syntax (`# `, `> `, `- `, `1. `) so
    // the notice always renders as inline text.
    let mut options = markdown::Options::gfm();
    options.compile.allow_dangerous_html = false;
    options.compile.allow_dangerous_protocol = false;
    options.parse.constructs.heading_atx = false;
    options.parse.constructs.heading_setext = false;
    options.parse.constructs.block_quote = false;
    options.parse.constructs.code_fenced = false;
    options.parse.constructs.code_indented = false;
    options.parse.constructs.list_item = false;
    options.parse.constructs.thematic_break = false;
    options.parse.constructs.gfm_table = false;

    let html = markdown::to_html_with_options(&single_line, &options)
        .unwrap_or_else(|_| markdown::to_html(&single_line));

    let html = rewrite_markdown_images(&html);
    let trimmed = html.trim();
    let inline = trimmed
        .strip_prefix("<p>")
        .and_then(|s| s.strip_suffix("</p>"))
        .unwrap_or(trimmed);

    rewrite_notice_links(inline)
}

fn rewrite_notice_links(html: &str) -> String {
    let mut out = String::with_capacity(html.len() + 64);
    let mut rest = html;
    while let Some(start) = rest.find("<a ") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find('>') else {
            out.push_str(after);
            return out;
        };
        let tag = &after[..=end];
        let href = extract_html_attr(tag, "href").unwrap_or("");
        let title_attr = extract_html_attr(tag, "title")
            .map(|t| format!(" title=\"{t}\""))
            .unwrap_or_default();
        if href.starts_with("#/") {
            out.push_str("<a class=\"underline decoration-accent/60 hover:text-accent font-medium\" href=\"");
            out.push_str(href);
            out.push('"');
            out.push_str(&title_attr);
            out.push('>');
        } else if is_http_url(href) {
            out.push_str("<a class=\"underline decoration-accent/60 hover:text-accent font-medium\" target=\"_blank\" rel=\"noopener noreferrer\" href=\"");
            out.push_str(href);
            out.push('"');
            out.push_str(&title_attr);
            out.push('>');
        } else {
            // Drop disallowed/relative schemes to plain text (closing the matching </a>).
            let after_open = &after[end + 1..];
            if let Some(close_idx) = after_open.find("</a>") {
                out.push_str(&after_open[..close_idx]);
                rest = &after_open[close_idx + "</a>".len()..];
                continue;
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_url_is_linkified() {
        let html = text_to_html("check out https://freenet.org for more info");
        assert!(
            html.contains(
                r#"<a target="_blank" rel="noopener noreferrer" href="https://freenet.org">"#
            ),
            "bare URL should be linkified with target=_blank: {html}"
        );
    }

    #[test]
    fn url_in_code_span_not_linkified() {
        let html = text_to_html("did you do `curl -fsSL https://freenet.org/install.sh | sh`?");
        assert!(
            !html.contains("<a "),
            "URL inside backticks should NOT be linkified: {html}"
        );
    }

    #[test]
    fn url_in_fenced_code_block_not_linkified() {
        let html = text_to_html("```\ncurl https://freenet.org/install.sh\n```");
        assert!(
            !html.contains("<a "),
            "URL in code block should NOT be linkified: {html}"
        );
    }

    #[test]
    fn fenced_code_gets_syntax_classes() {
        let html = text_to_html("```rust\nlet x = 1; // note\n```");
        assert!(html.contains("code-block"), "{html}");
        assert!(html.contains("tok-keyword"), "{html}");
        assert!(html.contains("tok-comment"), "{html}");
    }

    #[test]
    fn unknown_fence_stays_plain_code() {
        let html = text_to_html("```brainfuck\n+++\n```");
        assert!(html.contains("<code"), "{html}");
        assert!(!html.contains("tok-"), "{html}");
    }

    #[test]
    fn markdown_link_preserved() {
        let html = text_to_html("see [Freenet](https://freenet.org)");
        assert!(
            html.contains(r#"href="https://freenet.org">"#),
            "markdown link should be preserved: {html}"
        );
        assert!(
            html.contains(">Freenet</a>"),
            "markdown link text should be preserved: {html}"
        );
    }

    #[test]
    fn newlines_become_hard_breaks() {
        let html = text_to_html("line one\nline two");
        assert!(
            html.contains("<br"),
            "newlines should become hard breaks: {html}"
        );
    }

    #[test]
    fn raw_html_is_escaped() {
        let html = text_to_html("<script>alert(1)</script>");
        assert!(
            !html.contains("<script>"),
            "raw HTML must not survive as markup: {html}"
        );
        assert!(
            html.contains("&lt;script&gt;"),
            "raw HTML should appear as text: {html}"
        );
    }

    #[test]
    fn dangerous_protocols_are_dropped() {
        let html = text_to_html("[click](javascript:alert(1))");
        assert!(
            !html.contains("javascript:alert"),
            "javascript: URLs must not reach an href: {html}"
        );
    }

    #[test]
    fn headings_are_capped() {
        let h1 = text_to_html("# Big title");
        assert!(h1.contains("<h3>"), "h1 should render as h3: {h1}");
        assert!(!h1.contains("<h1>"), "h1 must not appear: {h1}");

        let h5 = text_to_html("##### Small title");
        assert!(h5.contains("<h4>"), "h5 should render as h4: {h5}");
        assert!(!h5.contains("<h5>"), "h5 must not appear: {h5}");
    }

    #[test]
    fn heading_text_in_code_is_not_rewritten() {
        let html = text_to_html("`<h1>`");
        assert!(
            html.contains("&lt;h1&gt;"),
            "escaped heading markup stays literal: {html}"
        );
    }

    #[test]
    fn external_markdown_images_never_emit_img_tags() {
        let html = text_to_html("![tracker](https://attacker.example/pixel.png)");
        assert!(
            !html.contains("<img"),
            "external Markdown images must never emit <img> tags: {html}"
        );
        assert!(
            html.contains(
                r#"<a target="_blank" rel="noopener noreferrer" href="https://attacker.example/pixel.png">[Image: tracker]</a>"#
            ),
            "http(s) Markdown images should degrade to safe links: {html}"
        );
    }

    #[test]
    fn non_http_markdown_images_become_plain_text() {
        let html = text_to_html("![x](data:image/svg+xml,<svg/>)");
        assert!(
            !html.contains("<img"),
            "non-http Markdown images must not emit <img> tags: {html}"
        );
        assert!(
            !html.contains("data:image"),
            "data: URI must not leak into href or img: {html}"
        );
    }

    #[test]
    fn notice_inline_supports_internal_and_external_links() {
        let html = notice_to_html(
            "Latest release: **[32.1](https://bitcoincore.org)** [[Discussion]](#/forum/abc/topic/def)",
        );
        assert!(!html.starts_with("<p>"), "outer <p> should be stripped: {html}");
        assert!(
            html.contains("<strong><a class=\"underline decoration-accent/60 hover:text-accent font-medium\" target=\"_blank\" rel=\"noopener noreferrer\" href=\"https://bitcoincore.org\">32.1</a></strong>"),
            "external link should open in new tab: {html}"
        );
        assert!(
            html.contains("<a class=\"underline decoration-accent/60 hover:text-accent font-medium\" href=\"#/forum/abc/topic/def\">[Discussion]</a>"),
            "internal hash link should stay in-app without target=_blank: {html}"
        );
        assert!(!html.contains("target=\"_blank\" rel=\"noopener noreferrer\" href=\"#/forum/abc/topic/def\""));
    }

    #[test]
    fn notice_strips_headings_html_and_dangerous_urls() {
        let html = notice_to_html("# Heading <script>x</script> [bad](javascript:alert(1))");
        assert!(!html.contains("<h1>"), "headings must be disabled: {html}");
        assert!(!html.contains("<script>"), "raw html must be escaped: {html}");
        assert!(!html.contains("javascript:"), "dangerous scheme must be dropped: {html}");
    }

    #[test]
    fn crlf_and_fenced_code_blocks_do_not_get_trailing_spaces() {
        let html = text_to_html("line1\r\nline2\r\n```\r\nlet x = 1;\r\nlet y = 2;\r\n```");
        assert!(html.contains("line1<br />\nline2"), "CRLF outside fences becomes <br />: {html}");
        assert!(
            html.contains("let x = 1;\nlet y = 2;"),
            "code inside fences must not gain trailing spaces: {html}"
        );
    }

    #[test]
    fn linked_markdown_image_does_not_nest_anchors() {
        let html = text_to_html("[![logo](HTTPS://example.com/a.png)](https://example.com)");
        assert!(!html.contains("<img"), "image tag must be stripped: {html}");
        assert_eq!(
            html.matches("<a ").count(),
            1,
            "linked image must not produce nested <a> tags: {html}"
        );
        assert!(html.contains("[Image: logo]"), "alt text preserved: {html}");
    }

    #[test]
    fn uppercase_http_schemes_work_in_notice_and_images() {
        let notice = notice_to_html("[Docs](HTTPS://example.com/docs)");
        assert!(
            notice.contains("href=\"HTTPS://example.com/docs\""),
            "uppercase HTTPS must remain clickable in notice: {notice}"
        );
        let img = text_to_html("![pic](HTTP://example.com/p.png)");
        assert!(
            img.contains("href=\"HTTP://example.com/p.png\""),
            "uppercase HTTP image must degrade to clickable link: {img}"
        );
    }

    #[test]
    fn double_newlines_create_separate_paragraphs() {
        let html = text_to_html("First paragraph\n\nSecond paragraph\nSame paragraph line 2");
        assert!(
            html.contains("<p>First paragraph</p>\n<p>Second paragraph<br />\nSame paragraph line 2</p>"),
            "double newline must create distinct <p> elements without stray <br /> before blank line: {html}"
        );
    }

    #[test]
    fn renders_both_pipe_and_bbcode_spoilers_outside_code() {
        let html = text_to_html("Look ||secret 1|| and [spoiler]secret 2[/spoiler] and [SPOILER]èù[/SPOILER] but `[spoiler]code[/spoiler]`");
        assert_eq!(html.matches("class=\"fora-spoiler\"").count(), 3, "got: {html}");
        assert!(html.contains(">secret 1</span>"), "got: {html}");
        assert!(html.contains(">secret 2</span>"), "got: {html}");
        assert!(html.contains(">èù</span>"), "got: {html}");
        assert!(html.contains("<code>[spoiler]code[/spoiler]</code>"), "code span untouched: {html}");
    }
}
