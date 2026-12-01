//! Readable titles for tasks, derived from the first thing the person asked.
//!
//! A task is stored under an opaque id (`task-eee3e201`). People recognise their own words,
//! not ids, so the interface shows a short sentence-case title taken from the first request:
//! filler such as "can you" or "please" is dropped, only the first sentence is kept, and the
//! result is capped at [`MAX_CHARS`]. Nothing is sent anywhere: the title is derived locally
//! from text the person already typed and is only displayed back to them.

use serde_json::Value;

const MAX_CHARS: usize = 60;
const MAX_WORD: usize = 32;

/// Leading filler, tried repeatedly. Matched case-insensitively on a word boundary.
const LEADS: &[&str] = &[
    "hey jani",
    "hi jani",
    "hello jani",
    "jani",
    "hey",
    "hi",
    "hello",
    "ok",
    "okay",
    "so",
    "also",
    "please",
    "kindly",
    "just",
    "can you please",
    "could you please",
    "would you please",
    "can you",
    "could you",
    "would you",
    "will you",
    "can i get you to",
    "i need you to",
    "i want you to",
    "i would like you to",
    "i'd like you to",
    "i would like to",
    "i'd like to",
    "i want to",
    "i need to",
    "i'm looking to",
    "help me to",
    "help me",
    "let's",
    "lets",
    "go ahead and",
];

/// A short title for a task, or `None` when the text is empty, a slash command, or only filler.
/// `raw` is the saved message content: plain text, or JSON for a list of content parts.
pub fn smart_title(raw: &str) -> Option<String> {
    let text = flatten(raw);
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("```"))?;
    if line.starts_with('/') {
        return None;
    }
    let mut s = collapse(&strip_markup(line));
    for _ in 0..6 {
        let next = strip_lead(&s);
        if next == s {
            break;
        }
        s = next;
    }
    let s = first_sentence(&s);
    let s = mask_long_tokens(s.trim_end_matches(['.', '?', '!', ':', ';', ',', ' ']));
    let s = capitalise(&s);
    let s = truncate(&s);
    (s.chars().filter(|c| c.is_alphanumeric()).count() >= 2).then_some(s)
}

/// Saved content is either a string or a JSON list of parts such as `{"type":"text","text":"…"}`.
fn flatten(raw: &str) -> String {
    let t = raw.trim_start();
    if t.starts_with('[') {
        if let Ok(Value::Array(parts)) = serde_json::from_str::<Value>(t) {
            return parts
                .iter()
                .filter_map(|p| p.get("text").and_then(Value::as_str).or_else(|| p.as_str()))
                .collect::<Vec<_>>()
                .join("\n");
        }
    }
    raw.to_string()
}

fn strip_markup(line: &str) -> String {
    let mut s = line.replace('`', "");
    loop {
        let t = s.trim_start_matches(['#', '>', '-', '*', '•', ' ']);
        let t = t
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .trim_start_matches(['.', ')']);
        let t = t.trim_start();
        if t.len() == s.len() {
            break;
        }
        s = t.to_string();
    }
    s.trim_matches(['"', '\'', '“', '”', '‘', '’', ' '])
        .to_string()
}

fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn strip_lead(s: &str) -> String {
    for lead in LEADS {
        let Some(head) = s.get(..lead.len()) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(lead) {
            continue;
        }
        let rest = &s[lead.len()..];
        // Only a whole word: the next character must be a separator, not part of another word.
        if rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || c == ',' || c == ':')
        {
            return rest
                .trim_start_matches([',', ':', '-', '.', ' '])
                .to_string();
        }
    }
    s.to_string()
}

/// Keep the first sentence. A dot only ends one when whitespace follows, so `auth.rs` and
/// `v0.1.2` stay whole, and a very short opening fragment does not end the title early.
fn first_sentence(s: &str) -> &str {
    let bytes = s.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if matches!(b, b'.' | b'?' | b'!')
            && i >= 8
            && bytes.get(i + 1).is_none_or(u8::is_ascii_whitespace)
        {
            return &s[..i];
        }
    }
    s
}

/// A pasted key or hash is not a title. A long run of plain token characters (ASCII letters,
/// digits and `_-+=`) is replaced by an ellipsis. Paths and file names are left alone, and so
/// is any language written without spaces, where a long unbroken run is just a sentence.
fn mask_long_tokens(s: &str) -> String {
    s.split(' ')
        .map(|w| {
            let token = w.chars().count() >= MAX_WORD
                && w.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '='));
            if token {
                "…"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

fn truncate(s: &str) -> String {
    if s.chars().count() <= MAX_CHARS {
        return s.to_string();
    }
    let cut: String = s.chars().take(MAX_CHARS).collect();
    let keep = match cut.rfind(' ') {
        Some(i) if cut[..i].chars().count() >= MAX_CHARS / 2 => &cut[..i],
        _ => cut.as_str(),
    };
    format!(
        "{}…",
        keep.trim_end_matches(['.', '?', '!', ':', ';', ',', '-', ' '])
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Option<String> {
        smart_title(s)
    }

    #[test]
    fn drops_filler_and_keeps_the_first_sentence() {
        assert_eq!(
            t("Can you look for security and quality risks and cite the files. Read only: do not make changes.").as_deref(),
            Some("Look for security and quality risks and cite the files")
        );
        assert_eq!(
            t("please summarise the README").as_deref(),
            Some("Summarise the README")
        );
        assert_eq!(
            t("hey jani, could you plan the next piece of work?").as_deref(),
            Some("Plan the next piece of work")
        );
        assert_eq!(
            t("I need you to find what is not tested").as_deref(),
            Some("Find what is not tested")
        );
        assert_eq!(t("Map this project").as_deref(), Some("Map this project"));
    }

    #[test]
    fn keeps_paths_and_versions_whole() {
        assert_eq!(
            t("Fix the failing test in cloud/src/auth.rs").as_deref(),
            Some("Fix the failing test in cloud/src/auth.rs")
        );
        assert_eq!(
            t("Upgrade to v0.1.2 before Friday").as_deref(),
            Some("Upgrade to v0.1.2 before Friday")
        );
    }

    #[test]
    fn cleans_markdown_quotes_and_lists() {
        assert_eq!(
            t("# Audit the billing module").as_deref(),
            Some("Audit the billing module")
        );
        assert_eq!(
            t("\"Review the migration plan\"").as_deref(),
            Some("Review the migration plan")
        );
        assert_eq!(
            t("1. check the deploy script").as_deref(),
            Some("Check the deploy script")
        );
    }

    #[test]
    fn only_whole_words_count_as_filler() {
        assert_eq!(
            t("Hire a plumber for the office").as_deref(),
            Some("Hire a plumber for the office")
        );
        assert_eq!(
            t("Justify the retention policy").as_deref(),
            Some("Justify the retention policy")
        );
        assert_eq!(
            t("Hi-fi audio pipeline review").as_deref(),
            Some("Hi-fi audio pipeline review")
        );
    }

    #[test]
    fn truncates_on_a_word_without_splitting_characters() {
        let long = "Review every database migration for destructive operations and missing rollbacks across all services";
        let got = t(long).unwrap();
        assert!(
            got.ends_with('…') && got.chars().count() <= MAX_CHARS + 1,
            "{got}"
        );
        assert!(
            !got.contains("  ") && !got.trim_end_matches('…').ends_with(' '),
            "{got}"
        );
        let wide = "Überprüfe die Sicherheitsrichtlinien aller Dienste gründlich und vollständig heute noch";
        let got = t(wide).unwrap();
        assert!(
            got.ends_with('…') && got.chars().count() <= MAX_CHARS + 1,
            "{got}"
        );
        let cjk = "请检查所有服务的安全策略并列出需要立即修复的高风险问题以及相关文件的完整路径和行号说明";
        assert!(t(cjk).unwrap().chars().count() <= MAX_CHARS + 1);
    }

    #[test]
    fn nothing_useful_gives_none() {
        for s in ["", "   ", "/status", "/new", "hello", "ok", "...", "?!"] {
            assert_eq!(t(s), None, "{s:?}");
        }
    }

    #[test]
    fn reads_content_parts() {
        let parts = r#"[{"type":"text","text":"Find the biggest risks"},{"type":"image_url","image_url":"x"}]"#;
        assert_eq!(t(parts).as_deref(), Some("Find the biggest risks"));
    }

    #[test]
    fn long_unspaced_text_and_paths_are_not_mistaken_for_secrets() {
        let thai = "ตรวจสอบนโยบายความปลอดภัยของทุกบริการและรายงานความเสี่ยงสูง";
        let got = t(thai).unwrap();
        assert!(
            got.starts_with("ตรวจสอบ") && got.chars().count() <= MAX_CHARS + 1,
            "{got}"
        );
        let long_path =
            "Read backend/server/src/ui/some_extremely_long_directory_name_for_tests/handler.rs";
        let got = t(long_path).unwrap();
        assert!(
            got.contains("backend/server/src/ui/some_extremely_long"),
            "{got}"
        );
    }

    #[test]
    fn a_pasted_secret_is_not_shown() {
        // A long unspaced run of token characters is masked whatever vendor it resembles.
        let got = t("use key Zq8vK2mR9xTa4LcWd7NpYb3HfJs6UeGo1Xi5 to call the API").unwrap();
        assert!(!got.contains("Zq8vK2mR9xTa"), "{got}");
        assert!(got.contains('…'));
    }
}
