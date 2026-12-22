//! Parses GitHub Flavored Markdown release notes into clean structured blocks for Slint UI
//! rendering (headings, bullet points with bold lead-ins, GitHub callouts, code blocks, paragraphs).

use crate::i18n::{t, tf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoteBlockKind {
    Heading,
    Subheading,
    Bullet,
    CalloutWarn,
    CalloutInfo,
    Code,
    Paragraph,
}

impl NoteBlockKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NoteBlockKind::Heading => "h1",
            NoteBlockKind::Subheading => "h2",
            NoteBlockKind::Bullet => "bullet",
            NoteBlockKind::CalloutWarn => "callout-warn",
            NoteBlockKind::CalloutInfo => "callout-info",
            NoteBlockKind::Code => "code",
            NoteBlockKind::Paragraph => "paragraph",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteBlock {
    pub kind: NoteBlockKind,
    pub lead: String,
    pub text: String,
}

/// Converts Markdown inline formatting into clean readable prose (links -> label, strips `**`/`\``).
fn strip_inline_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    // Position of the next `]` / `)` at or after each index, filled in one backward pass, so a
    // line full of unmatched brackets stays linear (the notes come from the network).
    let mut next_bracket = vec![usize::MAX; chars.len() + 1];
    let mut next_paren = vec![usize::MAX; chars.len() + 1];
    for k in (0..chars.len()).rev() {
        next_bracket[k] = if chars[k] == ']' { k } else { next_bracket[k + 1] };
        next_paren[k] = if chars[k] == ')' { k } else { next_paren[k + 1] };
    }
    let mut i = 0;
    while i < chars.len() {
        // Markdown link: [text](url). The label holds no `]`, so the recursion finds no link.
        if chars[i] == '[' {
            let end_b = next_bracket[i + 1];
            if end_b != usize::MAX && end_b + 1 < chars.len() && chars[end_b + 1] == '(' {
                let close_paren = next_paren[end_b + 2];
                if close_paren != usize::MAX {
                    let label: String = chars[i + 1..end_b].iter().collect();
                    out.push_str(&strip_inline_markdown(&label));
                    i = close_paren + 1;
                    continue;
                }
            }
        }
        // Bold / italic markers `**` or `__`
        if (chars[i] == '*' || chars[i] == '_') && i + 1 < chars.len() && chars[i + 1] == chars[i] {
            i += 2;
            continue;
        }
        // Inline code backtick
        if chars[i] == '`' {
            i += 1;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out.trim().to_string()
}

/// Splits a bullet like `**Title.** Body text` or `**Title**: Body text` into `(lead, rest)`.
fn split_bold_lead(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("**") {
        if let Some(end) = after_open.find("**") {
            let lead_raw = &after_open[..end];
            let rest_raw = after_open[end + 2..].trim_start();
            let (lead, rest) = if let Some(r) = rest_raw.strip_prefix(':') {
                (format!("{}:", lead_raw.trim()), r.trim())
            } else if let Some(r) = rest_raw.strip_prefix("—") {
                (lead_raw.trim().to_string(), r.trim())
            } else if let Some(r) = rest_raw.strip_prefix('-') {
                (lead_raw.trim().to_string(), r.trim())
            } else {
                (lead_raw.trim().to_string(), rest_raw)
            };
            if !rest.is_empty() {
                return (strip_inline_markdown(&lead), strip_inline_markdown(rest));
            }
        }
    }
    (String::new(), strip_inline_markdown(trimmed))
}

fn strip_ordered_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b' ' {
        Some(&s[i + 2..])
    } else {
        None
    }
}

pub fn parse_markdown_notes(md: &str) -> Vec<NoteBlock> {
    let mut blocks = Vec::new();
    let lines: Vec<&str> = md.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i].trim();
        if line.is_empty() || line.starts_with("<!--") || line == "---" || line == "***" {
            i += 1;
            continue;
        }

        // Fenced code block
        if line.starts_with("```") {
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                code_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1; // consume closing ```
            }
            let code = code_lines.join("\n").trim().to_string();
            if !code.is_empty() {
                blocks.push(NoteBlock {
                    kind: NoteBlockKind::Code,
                    lead: String::new(),
                    text: code,
                });
            }
            continue;
        }

        // Headings `#`..`######` (`#` and `##` are headings, deeper levels subheadings). A `#`
        // line that is no heading (`#tag`, `#123`) is plain paragraph text below.
        let level = line.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&level) && (line.len() == level || line.as_bytes()[level] == b' ') {
            let text = strip_inline_markdown(&line[level..]);
            if !text.is_empty() {
                blocks.push(NoteBlock {
                    kind: if level <= 2 { NoteBlockKind::Heading } else { NoteBlockKind::Subheading },
                    lead: String::new(),
                    text,
                });
            }
            i += 1;
            continue;
        }

        // GitHub callout / blockquote
        if line.starts_with('>') {
            let mut kind = NoteBlockKind::CalloutInfo;
            let mut lead = String::new();
            let mut body_parts = Vec::new();
            while i < lines.len() {
                let cur = lines[i].trim();
                let Some(inner) = cur.strip_prefix('>') else {
                    break;
                };
                let inner = inner.trim();
                if inner.eq_ignore_ascii_case("[!WARNING]") || inner.eq_ignore_ascii_case("[!CAUTION]") {
                    kind = NoteBlockKind::CalloutWarn;
                    lead = if inner.eq_ignore_ascii_case("[!CAUTION]") {
                        "Caution".into()
                    } else {
                        "Warning".into()
                    };
                } else if inner.eq_ignore_ascii_case("[!NOTE]")
                    || inner.eq_ignore_ascii_case("[!TIP]")
                    || inner.eq_ignore_ascii_case("[!IMPORTANT]")
                {
                    kind = NoteBlockKind::CalloutInfo;
                    lead = if inner.eq_ignore_ascii_case("[!IMPORTANT]") {
                        "Important".into()
                    } else if inner.eq_ignore_ascii_case("[!TIP]") {
                        "Tip".into()
                    } else {
                        "Note".into()
                    };
                } else if !inner.is_empty() {
                    body_parts.push(strip_inline_markdown(inner));
                }
                i += 1;
            }
            let text = body_parts.join(" ");
            if !text.is_empty() {
                blocks.push(NoteBlock { kind, lead, text });
            }
            continue;
        }

        // Unordered or ordered bullet
        if let Some(item) = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .or_else(|| strip_ordered_prefix(line))
        {
            let (lead, text) = split_bold_lead(item);
            blocks.push(NoteBlock {
                kind: NoteBlockKind::Bullet,
                lead,
                text,
            });
            i += 1;
            continue;
        }

        // Plain paragraph (accumulate contiguous plain lines). The first line always belongs to it:
        // the outer checks already ruled it out as anything else, and the loop must advance.
        let mut para = Vec::new();
        while i < lines.len() {
            let cur = lines[i].trim();
            if !para.is_empty()
                && (cur.is_empty()
                    || cur.starts_with('#')
                    || cur.starts_with('>')
                    || cur.starts_with("```")
                    || cur.starts_with("- ")
                    || cur.starts_with("* ")
                    || strip_ordered_prefix(cur).is_some()
                    || cur == "---"
                    || cur == "***")
            {
                break;
            }
            para.push(strip_inline_markdown(cur));
            i += 1;
        }
        let text = para.join(" ");
        if !text.is_empty() {
            blocks.push(NoteBlock {
                kind: NoteBlockKind::Paragraph,
                lead: String::new(),
                text,
            });
        }
    }

    blocks
}

/// Formats an ISO-8601 timestamp (`2026-04-12T18:22:10Z`) into `"April 12, 2026"`.
pub fn format_release_date(iso: &str) -> String {
    let date_part = iso.trim().split('T').next().unwrap_or("");
    let mut parts = date_part.split('-');
    let (Some(y), Some(m), Some(d)) = (parts.next(), parts.next(), parts.next()) else {
        return String::new();
    };
    let Ok(month) = m.parse::<u32>() else {
        return String::new();
    };
    let Ok(day) = d.parse::<u32>() else {
        return String::new();
    };
    let month_name = match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => return String::new(),
    };
    tf(
        "{month} {day}, {year}",
        &[
            ("month", t(month_name)),
            ("day", &day.to_string()),
            ("year", y),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review 83c26f4c: a `#` line that is no `#`/`##`/`###` heading used to loop forever.
    #[test]
    fn hash_lines_always_advance() {
        let b = parse_markdown_notes("#### Details\n#tag and #12\n##\nplain\n####### seven");
        assert_eq!(b[0].kind, NoteBlockKind::Subheading);
        assert_eq!(b[0].text, "Details");
        assert_eq!(b[1].kind, NoteBlockKind::Paragraph);
        assert_eq!(b[1].text, "#tag and #12");
        assert_eq!(b[2].text, "plain");
        assert_eq!(b[3].text, "####### seven");
        assert_eq!(b.len(), 4);
    }

    /// Review 83c26f4c: many unmatched brackets must stay linear.
    #[test]
    fn unmatched_brackets_are_linear() {
        let s = "[".repeat(200_000) + "](x)";
        let t0 = std::time::Instant::now();
        let out = strip_inline_markdown(&s);
        assert!(t0.elapsed() < std::time::Duration::from_secs(2), "{:?}", t0.elapsed());
        assert_eq!(out.len(), 199_999, "outer link label keeps the inner brackets");
        assert_eq!(strip_inline_markdown("see [docs](https://x/y) and [x"), "see docs and [x");
    }

    #[test]
    fn parses_real_release_notes_markdown() {
        let md = r#"
## OpenWinCache 0.2.0 Alpha 1: tray icon

This release makes caching easier.

> [!WARNING]
> **This is still an alpha.** Keep backups.

### What's new

- **Tray icon.** Shows cache status in the taskbar.
- **Feedback** on the [issue tracker](https://github.com/openwincache/openwincache/issues).

```powershell
Get-FileHash setup.exe
```
"#;
        let blocks = parse_markdown_notes(md);
        assert_eq!(blocks[0].kind, NoteBlockKind::Heading);
        assert_eq!(blocks[0].text, "OpenWinCache 0.2.0 Alpha 1: tray icon");
        assert_eq!(blocks[1].kind, NoteBlockKind::Paragraph);
        assert_eq!(blocks[2].kind, NoteBlockKind::CalloutWarn);
        assert_eq!(blocks[2].lead, "Warning");
        assert_eq!(blocks[2].text, "This is still an alpha. Keep backups.");
        assert_eq!(blocks[3].kind, NoteBlockKind::Subheading);
        assert_eq!(blocks[4].kind, NoteBlockKind::Bullet);
        assert_eq!(blocks[4].lead, "Tray icon.");
        assert_eq!(blocks[4].text, "Shows cache status in the taskbar.");
        assert_eq!(blocks[5].kind, NoteBlockKind::Bullet);
        assert_eq!(blocks[5].lead, "Feedback");
        assert_eq!(blocks[5].text, "on the issue tracker.");
        assert_eq!(blocks[6].kind, NoteBlockKind::Code);
        assert_eq!(blocks[6].text, "Get-FileHash setup.exe");
    }

    #[test]
    fn formats_iso_release_date() {
        assert_eq!(format_release_date("2026-04-12T18:22:10Z"), "April 12, 2026");
        assert_eq!(format_release_date(""), "");
    }
}
