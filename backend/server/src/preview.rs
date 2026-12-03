//! What an edit would change, worked out before anything is written, so the
//! person asked to approve it can read it first.
//!
//! Both sides pass output inspection **whole** before they are compared or cut.
//! A side that may not be shown withholds the preview; a value that has to be
//! masked is said to be masked, because a change inside it would not be visible.
//! Characters that can disguise what a line says are written out in full.

/// Most lines one preview carries.
pub const MAX_LINES: usize = 400;
const MAX_LINE_CHARS: usize = 400;
const CONTEXT: usize = 3;
/// Largest table the line comparison will build; beyond it the whole changed
/// region is shown as removed, then added.
const MAX_CELLS: usize = 4_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Same,
    Added,
    Removed,
    /// Unchanged lines left out between two changes.
    Gap,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub mark: Mark,
    /// Line number before the edit.
    pub old: Option<usize>,
    /// Line number after the edit.
    pub new: Option<usize>,
    pub text: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    pub new_file: bool,
    pub added: usize,
    pub removed: usize,
    pub lines: Vec<Line>,
    /// Some lines, or the ends of long ones, are not in `lines`.
    pub cut: bool,
    /// Why there is nothing, or not everything, to show.
    pub note: Option<String>,
}

impl Preview {
    pub fn unavailable(note: &str) -> Self {
        Self {
            note: Some(note.into()),
            ..Self::default()
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        let lines: Vec<serde_json::Value> = self
            .lines
            .iter()
            .map(|line| {
                let mark = match line.mark {
                    Mark::Same => " ",
                    Mark::Added => "+",
                    Mark::Removed => "-",
                    Mark::Gap => "~",
                };
                serde_json::json!([mark, line.old, line.new, line.text])
            })
            .collect();
        serde_json::json!({
            "newFile": self.new_file,
            "added": self.added,
            "removed": self.removed,
            "lines": lines,
            "cut": self.cut,
            "note": self.note,
        })
    }
}

/// Compare the file as it is (`None` when it does not exist yet) with what the
/// edit would leave. `inspect` returns the text if it may be shown.
pub fn of(before: Option<&str>, after: &str, inspect: &dyn Fn(&str) -> Option<String>) -> Preview {
    let shown_before = match before {
        Some(text) => match inspect(text) {
            Some(shown) => Some(shown),
            None => return Preview::unavailable(RESTRICTED),
        },
        None => None,
    };
    let Some(shown_after) = inspect(after) else {
        return Preview::unavailable(RESTRICTED);
    };
    let masked = shown_after != after || before.is_some_and(|b| shown_before.as_deref() != Some(b));
    let old: Vec<&str> = shown_before.as_deref().unwrap_or("").lines().collect();
    let new: Vec<&str> = shown_after.lines().collect();
    let full = compare(&old, &new);
    let mut preview = Preview {
        new_file: before.is_none(),
        added: full.iter().filter(|l| l.mark == Mark::Added).count(),
        removed: full.iter().filter(|l| l.mark == Mark::Removed).count(),
        ..Preview::default()
    };
    preview.lines = hunks(full);
    if preview.lines.len() > MAX_LINES {
        preview.lines.truncate(MAX_LINES);
        preview.cut = true;
    }
    for line in &mut preview.lines {
        let (text, cut) = legible(&line.text);
        line.text = text;
        preview.cut |= cut;
    }
    preview.note = if masked {
        Some("Values that look secret or personal are masked here, so a change inside one will not show.".into())
    } else if preview.added == 0 && preview.removed == 0 && before.is_some_and(|b| b != after) {
        Some("Only line endings or the final newline change.".into())
    } else if preview.added == 0 && preview.removed == 0 && before.is_some() {
        Some("The file would be left exactly as it is.".into())
    } else {
        None
    };
    preview
}

const RESTRICTED: &str = "This content is restricted, so it is not shown here.";

/// Spell out control and direction-changing characters, and shorten long lines.
fn legible(text: &str) -> (String, bool) {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count == MAX_LINE_CHARS {
            out.push('…');
            return (out, true);
        }
        let disguising = (c.is_control() && c != '\t')
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
        if disguising {
            out.push_str(&format!("\\u{{{:04X}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    (out, false)
}

fn line(mark: Mark, old: Option<usize>, new: Option<usize>, text: &str) -> Line {
    Line {
        mark,
        old,
        new,
        text: text.into(),
    }
}

/// A line-by-line comparison: shared start and end are matched directly, and
/// the part between them by longest common subsequence.
fn compare(old: &[&str], new: &[&str]) -> Vec<Line> {
    let head = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let tail = old[head..]
        .iter()
        .rev()
        .zip(new[head..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let a = &old[head..old.len() - tail];
    let b = &new[head..new.len() - tail];
    let mut out: Vec<Line> = (0..head)
        .map(|i| line(Mark::Same, Some(i + 1), Some(i + 1), old[i]))
        .collect();
    let (mut i, mut j) = (0, 0);
    if a.len().saturating_mul(b.len()) <= MAX_CELLS {
        let width = b.len() + 1;
        // common[i][j]: longest shared run of lines in a[i..] and b[j..].
        let mut common = vec![0u32; (a.len() + 1) * width];
        for x in (0..a.len()).rev() {
            for y in (0..b.len()).rev() {
                common[x * width + y] = if a[x] == b[y] {
                    common[(x + 1) * width + y + 1] + 1
                } else {
                    common[(x + 1) * width + y].max(common[x * width + y + 1])
                };
            }
        }
        while i < a.len() && j < b.len() {
            if a[i] == b[j] {
                out.push(line(
                    Mark::Same,
                    Some(head + i + 1),
                    Some(head + j + 1),
                    a[i],
                ));
                i += 1;
                j += 1;
            } else if common[(i + 1) * width + j] >= common[i * width + j + 1] {
                out.push(line(Mark::Removed, Some(head + i + 1), None, a[i]));
                i += 1;
            } else {
                out.push(line(Mark::Added, None, Some(head + j + 1), b[j]));
                j += 1;
            }
        }
    }
    out.extend((i..a.len()).map(|x| line(Mark::Removed, Some(head + x + 1), None, a[x])));
    out.extend((j..b.len()).map(|y| line(Mark::Added, None, Some(head + y + 1), b[y])));
    out.extend((0..tail).map(|k| {
        let x = old.len() - tail + k;
        let y = new.len() - tail + k;
        line(Mark::Same, Some(x + 1), Some(y + 1), old[x])
    }));
    out
}

/// Keep the changes and a few lines around each.
fn hunks(lines: Vec<Line>) -> Vec<Line> {
    let changed: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.mark != Mark::Same)
        .map(|(i, _)| i)
        .collect();
    let mut keep = vec![false; lines.len()];
    for at in changed {
        let from = at.saturating_sub(CONTEXT);
        let to = (at + CONTEXT + 1).min(lines.len());
        keep[from..to].iter_mut().for_each(|k| *k = true);
    }
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for (kept, entry) in keep.into_iter().zip(lines) {
        if !kept {
            skipped += 1;
            continue;
        }
        if skipped > 0 {
            out.push(line(Mark::Gap, None, None, &unchanged(skipped)));
            skipped = 0;
        }
        out.push(entry);
    }
    if skipped > 0 && !out.is_empty() {
        out.push(line(Mark::Gap, None, None, &unchanged(skipped)));
    }
    out
}

fn unchanged(n: usize) -> String {
    format!("{n} unchanged {}", if n == 1 { "line" } else { "lines" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(text: &str) -> Option<String> {
        Some(text.into())
    }

    fn drawn(preview: &Preview) -> Vec<String> {
        preview
            .lines
            .iter()
            .map(|l| {
                let mark = match l.mark {
                    Mark::Same => ' ',
                    Mark::Added => '+',
                    Mark::Removed => '-',
                    Mark::Gap => '~',
                };
                format!("{mark}{}", l.text)
            })
            .collect()
    }

    #[test]
    fn a_change_is_shown_with_its_surroundings_and_numbers() {
        let before: String = (1..=20).map(|i| format!("line {i}\n")).collect();
        let after = before.replace("line 10\n", "line ten\nline ten and a half\n");
        let preview = of(Some(&before), &after, &plain);
        assert_eq!((preview.added, preview.removed), (2, 1));
        assert_eq!(
            drawn(&preview),
            [
                "~6 unchanged lines",
                " line 7",
                " line 8",
                " line 9",
                "-line 10",
                "+line ten",
                "+line ten and a half",
                " line 11",
                " line 12",
                " line 13",
                "~7 unchanged lines",
            ]
        );
        let removed = preview.lines.iter().find(|l| l.mark == Mark::Removed);
        assert_eq!(removed.unwrap().old, Some(10));
        let added = preview.lines.iter().find(|l| l.mark == Mark::Added);
        assert_eq!(added.unwrap().new, Some(10));
    }

    #[test]
    fn a_new_file_is_all_additions() {
        let preview = of(None, "a\nb\n", &plain);
        assert!(preview.new_file);
        assert_eq!((preview.added, preview.removed), (2, 0));
        assert_eq!(drawn(&preview), ["+a", "+b"]);
    }

    #[test]
    fn restricted_content_is_withheld_and_masked_values_are_declared() {
        let withheld = of(Some("a"), "top secret", &|t| {
            (!t.contains("top")).then(|| t.to_string())
        });
        assert!(withheld.lines.is_empty());
        assert_eq!(withheld.note.as_deref(), Some(RESTRICTED));
        let mask = |t: &str| Some(t.replace("hunter2", "***").replace("swordfish", "***"));
        let masked = of(Some("key=hunter2\n"), "key=swordfish\n", &mask);
        assert!(!masked.to_json().to_string().contains("swordfish"));
        assert!(masked.note.unwrap().contains("will not show"));
    }

    #[test]
    fn disguising_characters_are_written_out_and_size_is_bounded() {
        let preview = of(None, "if admin \u{202E}// safe\n", &plain);
        assert_eq!(preview.lines[0].text, "if admin \\u{202E}// safe");
        let long = of(None, &"x\n".repeat(MAX_LINES + 50), &plain);
        assert_eq!(long.lines.len(), MAX_LINES);
        assert_eq!(long.added, MAX_LINES + 50);
        assert!(long.cut);
    }

    #[test]
    fn line_ending_only_changes_say_so() {
        let preview = of(Some("a\r\nb\r\n"), "a\nb\n", &plain);
        assert!(preview.lines.is_empty());
        assert!(preview.note.unwrap().contains("line endings"));
    }

    #[test]
    fn a_very_large_rewrite_still_accounts_for_every_line() {
        let before: String = (0..3000).map(|i| format!("a{i}\n")).collect();
        let after: String = (0..3000).map(|i| format!("b{i}\n")).collect();
        let preview = of(Some(&before), &after, &plain);
        assert_eq!((preview.added, preview.removed), (3000, 3000));
        assert!(preview.cut);
    }
}
