//! What a goal has covered so far, kept so it can be taken up again.
//!
//! Saved after every part: the notes the model wrote, and the hash of each file
//! those notes cover. Resuming lists the project again and reads only what no
//! note covers, including files that have changed since they were read.

use super::Coverage;
use crate::config::{Config, JResult};
use crate::data::redact_text;
use crate::interrupted::TurnLock;
use crate::types::{now_unix, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const PROCESS_ENDED: &str = "Jani's process ended";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Saved {
    tenant: String,
    pub task_id: String,
    workspace: String,
    pub goal: String,
    /// Files the notes cover, each with the hash of what was read.
    read: BTreeMap<String, String>,
    pub notes: Vec<String>,
    /// Source files listed when the goal last ran.
    pub total: usize,
    /// The consolidated report was written.
    pub reported: bool,
    /// Why it stopped short of the report. Unset while it runs.
    pub why: Option<String>,
    pub updated_at: u64,
    /// The operator set it aside; running it again brings it back.
    dismissed: bool,
}

/// The text without secrets, unless one survives redaction.
fn safe(text: &str) -> Option<String> {
    let (clean, found) = redact_text(text);
    (found == 0 || redact_text(&clean).1 == 0).then_some(clean)
}

fn hash(root: &Path, path: &str) -> Option<String> {
    let path = root.join(path);
    std::fs::symlink_metadata(&path)
        .ok()
        .filter(std::fs::Metadata::is_file)?;
    std::fs::read(path).ok().map(|bytes| sha256_hex(&bytes))
}

fn folder(cfg: &Config) -> PathBuf {
    cfg.state_dir.join("goals")
}

fn file(cfg: &Config, tenant: &str, task: &str) -> PathBuf {
    let key = sha256_hex(format!("{tenant}\u{0}{task}").as_bytes());
    folder(cfg).join(format!("{}.json", &key[..32]))
}

fn parse(path: &Path) -> Option<Saved> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Held for as long as a goal runs, between its parts too.
pub fn lock(cfg: &Config, tenant: &str, task: &str) -> JResult<TurnLock> {
    crate::interrupted::lock(cfg, tenant, &format!("goal\u{0}{task}"))
}

impl Saved {
    pub fn new(cfg: &Config, tenant: &str, task: &str, goal: &str) -> Self {
        Self {
            tenant: tenant.into(),
            task_id: task.into(),
            workspace: cfg.root.display().to_string(),
            goal: safe(goal).unwrap_or_else(|| "Goal withheld: it held a secret".into()),
            ..Self::default()
        }
    }

    /// The goal of this task in this worktree, if one was saved.
    pub fn load(cfg: &Config, tenant: &str, task: &str) -> Option<Self> {
        parse(&file(cfg, tenant, task)).filter(|saved| saved.belongs(cfg, tenant))
    }

    fn belongs(&self, cfg: &Config, tenant: &str) -> bool {
        self.tenant == tenant && self.workspace == cfg.root.display().to_string()
    }

    pub fn save(&mut self, cfg: &Config) -> JResult<()> {
        self.updated_at = now_unix();
        self.dismissed = false;
        self.write(cfg)
    }

    fn write(&self, cfg: &Config) -> JResult<()> {
        let bytes = serde_json::to_vec(self).map_err(|e| format!("saved goal: {e}"))?;
        crate::interrupted::replace(&file(cfg, &self.tenant, &self.task_id), &bytes)
    }

    /// Add one part's findings and the files they cover. A note that cannot be
    /// stored safely is left out, so its files are read again.
    pub fn keep(&mut self, cfg: &Config, paths: &[String], note: &str) {
        let Some(note) = safe(note) else {
            return;
        };
        self.notes.push(note);
        for path in paths {
            if let Some(hash) = hash(&cfg.root, path) {
                self.read.insert(path.clone(), hash);
            }
        }
    }

    /// Count the files still as they were read. Returns the ones that are not.
    pub fn restore(&mut self, cfg: &Config, coverage: &mut Coverage) -> Vec<String> {
        let mut changed = Vec::new();
        self.read.retain(|path, then| {
            let same = hash(&cfg.root, path).as_ref() == Some(then);
            if same {
                coverage.saw(path);
            } else {
                changed.push(path.clone());
            }
            same
        });
        changed
    }

    pub fn covered(&self) -> usize {
        self.read.len()
    }

    /// Something is left: the report, or files no note covers.
    pub fn unfinished(&self) -> bool {
        !self.reported || self.read.len() < self.total
    }

    pub fn reason(&self) -> &str {
        self.why.as_deref().unwrap_or(PROCESS_ENDED)
    }

    /// Set the goal aside until it runs again.
    pub fn dismiss(cfg: &Config, tenant: &str, task: &str) -> JResult<()> {
        let Some(mut saved) = Self::load(cfg, tenant, task) else {
            return Ok(());
        };
        saved.dismissed = true;
        saved.write(cfg)
    }

    /// Goals of this worktree that never reached their report and that nobody
    /// is running, newest first.
    pub fn waiting(cfg: &Config, tenant: &str) -> Vec<Self> {
        let mut found: Vec<Self> = std::fs::read_dir(folder(cfg))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| parse(&entry.path()))
            .filter(|saved| {
                saved.belongs(cfg, tenant)
                    && !saved.reported
                    && !saved.dismissed
                    && lock(cfg, tenant, &saved.task_id).is_ok()
            })
            .collect();
        found.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| a.task_id.cmp(&b.task_id))
        });
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goal::File;

    fn project() -> (Config, PathBuf) {
        let dir = std::env::temp_dir().join(format!("jani-goal-{}", crate::types::new_id("t")));
        std::fs::create_dir_all(dir.join("repo")).unwrap();
        for name in ["a.rs", "b.rs"] {
            std::fs::write(dir.join("repo").join(name), name).unwrap();
        }
        let mut cfg = Config::baseline();
        cfg.root = dir.join("repo");
        cfg.state_dir = dir.join("state");
        (cfg, dir)
    }

    fn files() -> Vec<File> {
        ["a.rs", "b.rs"]
            .map(|path| File {
                path: path.into(),
                bytes: 4,
            })
            .to_vec()
    }

    #[test]
    fn only_files_still_as_they_were_read_stay_covered() {
        let (cfg, dir) = project();
        let mut saved = Saved::new(&cfg, "t", "task", "review");
        saved.total = 2;
        saved.keep(&cfg, &["a.rs".into(), "b.rs".into()], "notes");
        saved.save(&cfg).unwrap();
        std::fs::write(cfg.root.join("b.rs"), "edited").unwrap();
        let mut saved = Saved::load(&cfg, "t", "task").unwrap();
        let mut coverage = Coverage::new(&files());
        assert_eq!(saved.restore(&cfg, &mut coverage), ["b.rs"]);
        assert_eq!(coverage.counts(), (1, 2));
        assert_eq!(saved.covered(), 1);
        assert_eq!(saved.notes, ["notes"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_saved_goal_stays_with_its_owner_and_does_not_hold_secrets() {
        let (cfg, dir) = project();
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let mut saved = Saved::new(&cfg, "t", "task", &format!("check {secret}"));
        saved.keep(&cfg, &["a.rs".into()], &format!("found {secret}"));
        saved.save(&cfg).unwrap();
        let stored = std::fs::read_to_string(file(&cfg, "t", "task")).unwrap();
        assert!(!stored.contains(secret), "{stored}");
        assert!(Saved::load(&cfg, "u", "task").is_none());
        let mut elsewhere = cfg.clone();
        elsewhere.root = dir.join("other");
        assert!(Saved::load(&elsewhere, "t", "task").is_none());
        assert!(Saved::waiting(&elsewhere, "t").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_goal_waits_until_it_reports_or_is_set_aside_and_never_while_running() {
        let (cfg, dir) = project();
        let mut saved = Saved::new(&cfg, "t", "task", "review");
        saved.save(&cfg).unwrap();
        let held = lock(&cfg, "t", "task").unwrap();
        assert!(Saved::waiting(&cfg, "t").is_empty());
        drop(held);
        assert_eq!(Saved::waiting(&cfg, "t")[0].reason(), PROCESS_ENDED);
        Saved::dismiss(&cfg, "t", "task").unwrap();
        assert!(Saved::waiting(&cfg, "t").is_empty());
        // Running it again brings it back; a report ends the wait.
        let mut saved = Saved::load(&cfg, "t", "task").unwrap();
        saved.save(&cfg).unwrap();
        assert_eq!(Saved::waiting(&cfg, "t").len(), 1);
        saved.reported = true;
        saved.save(&cfg).unwrap();
        assert!(Saved::waiting(&cfg, "t").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
