//! What the model has actually been shown of each file.
//!
//! `write` replaces a whole file, so it is only safe when whoever writes it has
//! seen all of what is being replaced, as it is now. This keeps that account for
//! one conversation. It is a guard against losing work, not an authority: it can
//! only refuse. Anything that removes text from the model's context (a trimmed
//! turn, a cleared tool result, a rolled-back turn) must also forget it here.

use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
struct Seen {
    digest: String,
    total: usize,
    /// Inclusive 1-based line ranges, kept sorted and merged.
    ranges: Vec<(usize, usize)>,
    /// Part of what was read came back altered (a secret redacted, a long line cut).
    altered: bool,
}

impl Seen {
    fn complete(&self) -> bool {
        !self.altered && (self.total == 0 || self.ranges == [(1, self.total)])
    }
}

#[derive(Clone, Debug, Default)]
pub struct SeenFiles {
    files: HashMap<String, Seen>,
}

impl SeenFiles {
    /// Record one page of `path` as it was when its digest was `digest`.
    /// `faithful` is false when the page did not reach the model as it is on disk.
    pub fn read(
        &mut self,
        path: &str,
        digest: &str,
        total: usize,
        lines: (usize, usize),
        faithful: bool,
    ) {
        let entry = self.files.entry(path.to_string()).or_default();
        if entry.digest != digest {
            *entry = Seen {
                digest: digest.to_string(),
                total,
                ..Default::default()
            };
        }
        entry.altered |= !faithful;
        if lines.0 == 0 || lines.1 < lines.0 {
            return;
        }
        entry.ranges.push(lines);
        entry.ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(entry.ranges.len());
        for (start, end) in entry.ranges.drain(..) {
            match merged.last_mut() {
                Some(last) if start <= last.1 + 1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        entry.ranges = merged;
    }

    /// The model supplied the whole of this content itself.
    pub fn authored(&mut self, path: &str, digest: &str) {
        self.files.insert(
            path.to_string(),
            Seen {
                digest: digest.to_string(),
                ..Default::default()
            },
        );
    }

    pub fn knows(&self, path: &str, digest: &str) -> bool {
        self.files
            .get(path)
            .is_some_and(|seen| seen.digest == digest && seen.complete())
    }

    /// May the file now at `path`, with digest `current`, be replaced whole?
    /// `None` means there is no file, so nothing can be lost.
    pub fn may_replace(&self, path: &str, current: Option<&str>) -> Result<(), String> {
        let Some(current) = current else {
            return Ok(());
        };
        let advice = "To change part of it, use edit with the exact text to replace; to replace all of it, first read every line (follow nextOffset)";
        match self.files.get(path) {
            None => Err(format!(
                "`{path}` already exists and you have not read it, so write would discard content you have not seen. {advice}"
            )),
            Some(seen) if seen.digest != current => Err(format!(
                "`{path}` changed since you read it, so write would discard someone's change. Read it again, or use edit"
            )),
            Some(seen) if seen.altered => Err(format!(
                "part of `{path}` was withheld or cut when you read it, so write would destroy it. Use edit on text you can see"
            )),
            Some(seen) if !seen.complete() => {
                let shown: Vec<String> = seen
                    .ranges
                    .iter()
                    .map(|(a, b)| format!("{a}-{b}"))
                    .collect();
                Err(format!(
                    "you have read only lines {} of {} in `{path}`, so write would discard the rest. {advice}",
                    shown.join(", "),
                    seen.total
                ))
            }
            Some(_) => Ok(()),
        }
    }

    pub fn forget(&mut self, path: &str) {
        self.files.remove(path);
    }

    pub fn forget_all(&mut self) {
        self.files.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_files_may_be_written_without_reading() {
        assert!(SeenFiles::default().may_replace("a", None).is_ok());
    }

    #[test]
    fn unread_partial_changed_and_altered_files_are_refused() {
        let mut seen = SeenFiles::default();
        assert!(seen
            .may_replace("a", Some("d1"))
            .unwrap_err()
            .contains("not read"));
        seen.read("a", "d1", 10, (1, 4), true);
        assert!(seen
            .may_replace("a", Some("d1"))
            .unwrap_err()
            .contains("1-4 of 10"));
        seen.read("a", "d1", 10, (8, 10), true);
        assert!(seen.may_replace("a", Some("d1")).is_err());
        seen.read("a", "d1", 10, (5, 7), true);
        assert!(seen.may_replace("a", Some("d1")).is_ok());
        assert!(seen
            .may_replace("a", Some("d2"))
            .unwrap_err()
            .contains("changed"));
        seen.read("a", "d1", 10, (1, 1), false);
        assert!(seen
            .may_replace("a", Some("d1"))
            .unwrap_err()
            .contains("withheld"));
    }

    #[test]
    fn a_new_digest_starts_the_account_again() {
        let mut seen = SeenFiles::default();
        seen.read("a", "d1", 4, (1, 4), true);
        seen.read("a", "d2", 4, (1, 1), true);
        assert!(seen.may_replace("a", Some("d2")).is_err());
    }

    #[test]
    fn empty_and_authored_files_are_complete_until_forgotten() {
        let mut seen = SeenFiles::default();
        seen.read("empty", "d0", 0, (0, 0), true);
        assert!(seen.may_replace("empty", Some("d0")).is_ok());
        seen.authored("new", "d3");
        assert!(seen.may_replace("new", Some("d3")).is_ok());
        seen.forget_all();
        assert!(seen.may_replace("new", Some("d3")).is_err());
    }
}
