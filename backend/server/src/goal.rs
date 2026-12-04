//! A goal that has to cover the whole project.
//!
//! Asked to "review the entire project", a model reads what it likes and stops
//! when it feels finished. Here the runtime decides what "entire" means: it lists
//! the files, splits them into parts small enough to read, counts the reads that
//! actually succeeded, and says what was left out.
//!
//! A counted read means the file's text reached the model. It does not mean the
//! review of it was any good.

use crate::config::{validate_relative, Config, JResult};
use crate::permissions::{Request, Verdict};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

pub mod saved;

/// Files and bytes one part asks for, so its reads fit in the conversation.
const PART_FILES: usize = 12;
const PART_BYTES: u64 = 120_000;
/// Parts one goal may run. Anything beyond is reported, never silently skipped.
pub const MAX_PARTS: usize = 40;
/// A read result longer than this reaches the model clipped.
const WHOLE_READ_BYTES: u64 = 60_000;
/// The read tool refuses anything larger.
const MAX_READ_BYTES: u64 = 180_000;
/// Room for earlier findings in the closing request.
const FINDINGS_BYTES: usize = 90_000;
const NAMED_IN_REPORT: usize = 20;
pub const MAX_GOAL_CHARS: usize = 2000;

const SOURCE: &[&str] = &[
    "rs", "py", "js", "mjs", "cjs", "ts", "tsx", "jsx", "go", "java", "kt", "kts", "swift", "c",
    "h", "cc", "cpp", "hpp", "cs", "rb", "php", "scala", "sh", "bash", "ps1", "sql", "proto",
    "graphql", "html", "css", "scss", "vue", "svelte", "md", "toml", "yaml", "yml", "tf", "gradle",
    "xml", "ini", "cfg",
];
const SOURCE_NAMES: &[&str] = &["Dockerfile", "Makefile", "Procfile", "Justfile"];
const GENERATED_NAMES: &[&str] = &["package-lock.json", "pnpm-lock.yaml"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub path: String,
    pub bytes: u64,
}

#[derive(Debug, Default)]
pub struct Inventory {
    pub files: Vec<File>,
    /// Source files the runtime will not let the model read, by name.
    pub protected: Vec<String>,
    pub too_large: Vec<String>,
    /// Tracked files that are not source: images, locks, data.
    pub other: usize,
}

fn is_source(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    if GENERATED_NAMES.contains(&name) {
        return false;
    }
    SOURCE_NAMES.contains(&name)
        || name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| SOURCE.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Sort listed paths into what can be reviewed and what cannot, and why.
pub fn classify(
    paths: impl IntoIterator<Item = String>,
    size: impl Fn(&str) -> Option<u64>,
    allowed: impl Fn(&str) -> bool,
) -> Inventory {
    let mut found = Inventory::default();
    for path in paths {
        if !is_source(&path) {
            found.other += 1;
            continue;
        }
        if validate_relative(Path::new(&path)).is_err() || !allowed(&path) {
            found.protected.push(path);
            continue;
        }
        match size(&path) {
            None => found.other += 1,
            Some(bytes) if bytes > MAX_READ_BYTES => found.too_large.push(path),
            Some(bytes) => found.files.push(File { path, bytes }),
        }
    }
    found.files.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// The project's own files: tracked, plus new ones git does not ignore.
pub fn inventory(cfg: &Config) -> JResult<Inventory> {
    let mut git = Command::new("git");
    for variable in ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"] {
        git.env_remove(variable);
    }
    // fsmonitor and hooks are repository-supplied programs; neither may run.
    git.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
    ])
    .current_dir(&cfg.root);
    let out = git
        .output()
        .map_err(|e| format!("could not list the project's files: {e}"))?;
    if !out.status.success() {
        return Err("could not list the project's files with git".into());
    }
    let state = cfg.state_dir.strip_prefix(&cfg.root).ok();
    let paths = String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|p| !p.is_empty() && !state.is_some_and(|s| Path::new(p).starts_with(s)))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    Ok(classify(
        paths,
        |path| {
            std::fs::symlink_metadata(cfg.root.join(path))
                .ok()
                .filter(std::fs::Metadata::is_file)
                .map(|m| m.len())
        },
        |path| {
            cfg.permissions.as_ref().is_none_or(|policy| {
                let request = Request::Read {
                    path,
                    directory: false,
                };
                !matches!(
                    policy.check(Some(&request), crate::types::Effect::Read),
                    Verdict::Deny { .. } | Verdict::Ask { .. }
                )
            })
        },
    ))
}

/// Split into parts, keeping neighbours together.
pub fn parts(files: &[File]) -> Vec<Vec<File>> {
    let mut out: Vec<Vec<File>> = Vec::new();
    let mut bytes = 0;
    for file in files {
        let cost = file.bytes.min(WHOLE_READ_BYTES);
        let full = out
            .last()
            .is_none_or(|part| part.len() >= PART_FILES || bytes + cost > PART_BYTES);
        if full {
            out.push(Vec::new());
            bytes = 0;
        }
        bytes += cost;
        if let Some(part) = out.last_mut() {
            part.push(file.clone());
        }
    }
    out
}

fn names(files: &[File]) -> String {
    files
        .iter()
        .map(|f| format!("- {}", f.path))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn part_prompt(goal: &str, index: usize, total: usize, files: &[File]) -> String {
    format!(
        "Goal: {goal}\n\nPart {index} of {total}. Read every file below with the read tool before you answer. Then report findings for these files only. For each finding give the file and line, how serious it is (high, medium or low), what is wrong and why it matters. If a file shows nothing worth reporting, say so; do not invent findings. Do not keep a task list for this part.\n\n{}",
        names(files)
    )
}

pub fn retry_prompt(goal: &str, index: usize, files: &[File]) -> String {
    format!(
        "Goal: {goal}\n\nPart {index}: these files have not been read yet. Read each one with the read tool, then add your findings for them. If one cannot be read, say why.\n\n{}",
        names(files)
    )
}

/// `changed` names files that were edited after some of the notes were written.
pub fn closing_prompt(goal: &str, findings: &[String], changed: &[String]) -> String {
    let share = FINDINGS_BYTES / findings.len().max(1);
    let body = findings
        .iter()
        .enumerate()
        .map(|(i, text)| {
            format!(
                "### Notes {}\n{}",
                i + 1,
                crate::process::truncate(text, share)
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    let stale = if changed.is_empty() {
        String::new()
    } else {
        format!(
            " These files changed after earlier notes about them were written: {}. Where notes disagree about them, only the latest holds.",
            crate::process::truncate(&changed.join(", "), 4_000)
        )
    };
    format!(
        "Goal: {goal}\n\nAll parts are done. Write one consolidated report from the notes below, most serious first, merging duplicates and keeping file and line. Say plainly which points you could not confirm. Do not add findings that are not in the notes. Jani appends the measured file coverage itself, so do not estimate it.{stale}\n\n{body}"
    )
}

/// What was asked for against what was actually read.
#[derive(Debug, Default)]
pub struct Coverage {
    wanted: Vec<File>,
    read: BTreeSet<String>,
}

impl Coverage {
    pub fn new(files: &[File]) -> Self {
        Self {
            wanted: files.to_vec(),
            read: BTreeSet::new(),
        }
    }

    /// Record a read that succeeded. Only files that were asked for count, and
    /// the listed name of one is returned.
    pub fn saw(&mut self, path: &str) -> Option<String> {
        let path = path.replace('\\', "/");
        let path = path.strip_prefix("./").unwrap_or(&path);
        let wanted = self.wanted.iter().any(|f| f.path == path);
        wanted.then(|| {
            self.read.insert(path.to_owned());
            path.to_owned()
        })
    }

    pub fn counts(&self) -> (usize, usize) {
        (self.read.len(), self.wanted.len())
    }

    pub fn unread(&self, files: &[File]) -> Vec<File> {
        files
            .iter()
            .filter(|f| !self.read.contains(&f.path))
            .cloned()
            .collect()
    }

    /// The runtime's own account, appended after the model's report.
    pub fn report(&self, inventory: &Inventory) -> String {
        let (read, total) = self.counts();
        let mut out = format!("Coverage, measured by Jani: read {read} of {total} source files.");
        let mut list = |title: &str, paths: Vec<&str>| {
            if paths.is_empty() {
                return;
            }
            out.push_str(&format!("\n{title} ({}):", paths.len()));
            for path in paths.iter().take(NAMED_IN_REPORT) {
                out.push_str(&format!("\n- {path}"));
            }
            if paths.len() > NAMED_IN_REPORT {
                out.push_str(&format!("\n- and {} more", paths.len() - NAMED_IN_REPORT));
            }
        };
        list(
            "Not read",
            self.unread(&self.wanted)
                .iter()
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>()
                .to_vec(),
        );
        list(
            "Only partly seen, because they are long",
            self.wanted
                .iter()
                .filter(|f| f.bytes > WHOLE_READ_BYTES && self.read.contains(&f.path))
                .map(|f| f.path.as_str())
                .collect(),
        );
        list(
            "Not opened: protected by name or by your rules",
            inventory.protected.iter().map(String::as_str).collect(),
        );
        list(
            "Not opened: larger than 180 KB",
            inventory.too_large.iter().map(String::as_str).collect(),
        );
        if inventory.other > 0 {
            out.push_str(&format!(
                "\nLeft out as not source (images, lock files, data): {}.",
                inventory.other
            ));
        }
        out.push_str(
            "\nA file counted as read reached the model. That is not proof it was reviewed well.",
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, bytes: u64) -> File {
        File {
            path: path.into(),
            bytes,
        }
    }

    #[test]
    fn files_are_sorted_by_what_can_be_done_with_them() {
        let found = classify(
            [
                "src/b.rs",
                "src/a.rs",
                "tools/secret_scan.py",
                "logo.png",
                "package-lock.json",
                "big.sql",
                "private/x.rs",
            ]
            .map(String::from),
            |p| Some(if p == "big.sql" { 200_000 } else { 10 }),
            |p| !p.starts_with("private/"),
        );
        let readable: Vec<&str> = found.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(readable, ["src/a.rs", "src/b.rs"]);
        assert_eq!(found.protected, ["tools/secret_scan.py", "private/x.rs"]);
        assert_eq!(found.too_large, ["big.sql"]);
        assert_eq!(found.other, 2);
    }

    #[test]
    fn every_file_lands_in_exactly_one_part_within_the_limits() {
        let files: Vec<File> = (0..40)
            .map(|i| file(&format!("f{i:02}.rs"), 25_000))
            .collect();
        let split = parts(&files);
        assert!(split.iter().all(|p| !p.is_empty() && p.len() <= PART_FILES));
        assert!(split
            .iter()
            .all(|p| p.iter().map(|f| f.bytes).sum::<u64>() <= PART_BYTES));
        assert_eq!(split.concat(), files);
        assert!(parts(&[]).is_empty());
    }

    #[test]
    fn only_asked_for_reads_count_and_the_rest_is_named() {
        let files = [file("a.rs", 10), file("b.rs", 70_000), file("c.rs", 10)];
        let mut seen = Coverage::new(&files);
        seen.saw("./a.rs");
        seen.saw("b.rs");
        seen.saw("b.rs");
        seen.saw("elsewhere.rs");
        assert_eq!(seen.counts(), (2, 3));
        assert_eq!(seen.unread(&files), [file("c.rs", 10)]);
        let report = seen.report(&Inventory {
            protected: vec!["secret_scan.py".into()],
            ..Default::default()
        });
        assert!(report.contains("read 2 of 3"), "{report}");
        assert!(report.contains("Not read (1):\n- c.rs"), "{report}");
        assert!(report.contains("partly seen") && report.contains("- b.rs"));
        assert!(report.contains("- secret_scan.py"));
    }

    #[test]
    fn the_closing_request_stays_bounded() {
        let long = vec!["x".repeat(100_000); 30];
        assert!(closing_prompt("review", &long, &[]).len() < FINDINGS_BYTES + 4_000);
        let changed = vec!["src/some/file.rs".to_string(); 2_000];
        assert!(closing_prompt("review", &long, &changed).len() < FINDINGS_BYTES + 9_000);
    }
}
