//! Undo for the files the agent changed.
//!
//! Before `write` or `edit` touches a file, what was there is kept under
//! `<state-dir>/undo/`. `jani undo` (or `/undo`) puts the latest turn's files
//! back. A file that no longer holds what the agent wrote is left alone, so a
//! change made since is never thrown away. Only the file tools are covered:
//! what a command, plugin or native tool did is not recorded here.

use crate::config::{Config, JResult};
use crate::types::sha256_hex;
use crate::workspace::{replace_file, Workspace};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Per task; the oldest changes are let go first.
const MAX_ENTRIES: usize = 400;
const MAX_STORED_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
struct Entry {
    seq: u64,
    ts: u64,
    run: String,
    workspace: String,
    path: String,
    /// Digest of the earlier contents; `None` if the file did not exist.
    before: Option<String>,
    after: String,
    stored: u64,
    undone: bool,
}

impl Entry {
    fn to_json(&self) -> Value {
        json!({"seq": self.seq, "ts": self.ts, "run": self.run, "workspace": self.workspace,
            "path": self.path, "before": self.before, "after": self.after,
            "stored": self.stored, "undone": self.undone})
    }

    fn from_json(value: &Value) -> Option<Self> {
        let text = |key: &str| value[key].as_str().map(str::to_string);
        Some(Self {
            seq: value["seq"].as_u64()?,
            ts: value["ts"].as_u64()?,
            run: text("run")?,
            workspace: text("workspace")?,
            path: text("path")?,
            before: text("before"),
            after: text("after")?,
            stored: value["stored"].as_u64().unwrap_or(0),
            undone: value["undone"].as_bool()?,
        })
    }
}

struct Log {
    dir: PathBuf,
    tenant: String,
    task: String,
    entries: Vec<Entry>,
}

impl Log {
    fn dir(state_dir: &Path, tenant: &str, task: &str) -> PathBuf {
        // The task id may come from the command line; it never becomes a path.
        let key = sha256_hex(format!("{tenant}\u{0}{task}").as_bytes());
        state_dir.join("undo").join(&key[..32])
    }

    fn read(dir: PathBuf) -> Option<Self> {
        let raw = std::fs::read(dir.join("log.json")).ok()?;
        let value: Value = serde_json::from_slice(&raw).ok()?;
        Some(Self {
            tenant: value["tenant"].as_str()?.to_string(),
            task: value["task"].as_str()?.to_string(),
            entries: value["entries"]
                .as_array()?
                .iter()
                .filter_map(Entry::from_json)
                .collect(),
            dir,
        })
    }

    fn open(state_dir: &Path, tenant: &str, task: &str) -> JResult<Self> {
        let dir = Self::dir(state_dir, tenant, task);
        std::fs::create_dir_all(&dir).map_err(|e| format!("undo store: {e}"))?;
        if dir.join("log.json").exists() {
            return Self::read(dir).ok_or_else(|| "undo log is unreadable".to_string());
        }
        Ok(Self {
            dir,
            tenant: tenant.into(),
            task: task.into(),
            entries: Vec::new(),
        })
    }

    fn blob(&self, seq: u64) -> PathBuf {
        self.dir.join(format!("{seq}.before"))
    }

    fn save(&self) -> JResult<()> {
        let body = json!({"tenant": self.tenant, "task": self.task,
            "entries": self.entries.iter().map(Entry::to_json).collect::<Vec<_>>()});
        replace_file(&self.dir.join("log.json"), body.to_string().as_bytes())
    }

    fn prune(&mut self) {
        let mut stored: u64 = self.entries.iter().map(|e| e.stored).sum();
        while self.entries.len() > 1
            && (self.entries.len() > MAX_ENTRIES || stored > MAX_STORED_BYTES)
        {
            let gone = self.entries.remove(0);
            stored -= gone.stored;
            let _ = std::fs::remove_file(self.blob(gone.seq));
        }
    }
}

fn locked<T>(state_dir: &Path, f: impl FnOnce() -> JResult<T>) -> JResult<T> {
    std::fs::create_dir_all(state_dir.join("undo")).map_err(|e| format!("undo store: {e}"))?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(state_dir.join("undo/lock"))
        .map_err(|e| format!("undo store: {e}"))?;
    lock.lock().map_err(|e| format!("undo lock: {e}"))?;
    let out = f();
    let _ = lock.unlock();
    out
}

fn workspace_name(root: &Path) -> String {
    root.canonicalize()
        .unwrap_or_else(|_| root.to_path_buf())
        .display()
        .to_string()
}

pub struct Change<'a> {
    pub tenant: &'a str,
    pub task: &'a str,
    pub run: &'a str,
    pub path: &'a str,
    pub before: Option<&'a [u8]>,
    pub after: &'a [u8],
}

/// Keep what is about to be replaced. Called before the file changes, so an
/// interrupted write can still be undone.
pub fn record(cfg: &Config, change: &Change<'_>) -> JResult<()> {
    locked(&cfg.state_dir, || {
        let mut log = Log::open(&cfg.state_dir, change.tenant, change.task)?;
        let seq = log.entries.last().map_or(1, |e| e.seq + 1);
        if let Some(bytes) = change.before {
            replace_file(&log.blob(seq), bytes)?;
        }
        log.entries.push(Entry {
            seq,
            ts: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            run: change.run.into(),
            workspace: workspace_name(&cfg.root),
            path: change.path.into(),
            before: change.before.map(sha256_hex),
            after: sha256_hex(change.after),
            stored: change.before.map_or(0, |b| b.len() as u64),
            undone: false,
        });
        log.prune();
        log.save()
    })
}

/// The task of this tenant that most recently changed a file in this worktree.
pub fn latest_task(cfg: &Config, tenant: &str) -> Option<String> {
    let workspace = workspace_name(&cfg.root);
    std::fs::read_dir(cfg.state_dir.join("undo"))
        .ok()?
        .flatten()
        .filter_map(|dir| Log::read(dir.path()))
        .filter(|log| log.tenant == tenant)
        .filter_map(|log| {
            let latest = log
                .entries
                .iter()
                .filter(|e| !e.undone && e.workspace == workspace)
                .map(|e| (e.ts, e.seq))
                .max()?;
            Some((latest, log.task))
        })
        .max()
        .map(|(_, task)| task)
}

/// Turns of a task that can still be undone, oldest first.
pub fn turns(cfg: &Config, tenant: &str, task: &str) -> Vec<Value> {
    let workspace = workspace_name(&cfg.root);
    let Some(log) = Log::read(Log::dir(&cfg.state_dir, tenant, task)) else {
        return Vec::new();
    };
    let mut turns: Vec<(String, u64, Vec<String>)> = Vec::new();
    for entry in log
        .entries
        .iter()
        .filter(|e| !e.undone && e.workspace == workspace)
    {
        match turns.iter_mut().find(|(run, ..)| *run == entry.run) {
            Some((_, _, files)) => {
                if !files.contains(&entry.path) {
                    files.push(entry.path.clone());
                }
            }
            None => turns.push((entry.run.clone(), entry.ts, vec![entry.path.clone()])),
        }
    }
    turns
        .into_iter()
        .map(|(run, ts, files)| json!({"runId": run, "ts": ts, "files": files}))
        .collect()
}

#[derive(Debug, Default)]
pub struct Report {
    pub task: String,
    pub run: String,
    pub restored: Vec<String>,
    pub removed: Vec<String>,
    /// Files left as they are, with the reason.
    pub kept: Vec<(String, String)>,
}

impl Report {
    pub fn to_json(&self) -> Value {
        json!({"taskId": self.task, "runId": self.run, "restored": self.restored,
            "removed": self.removed,
            "kept": self.kept.iter().map(|(path, why)| json!({"path": path, "reason": why})).collect::<Vec<_>>()})
    }

    pub fn summary(&self) -> String {
        let mut text = format!("Undid file changes from run {}.", self.run);
        if !self.restored.is_empty() {
            text.push_str(&format!("\n  restored: {}", self.restored.join(", ")));
        }
        if !self.removed.is_empty() {
            text.push_str(&format!("\n  removed:  {}", self.removed.join(", ")));
        }
        for (path, why) in &self.kept {
            text.push_str(&format!("\n  kept:     {path} ({why})"));
        }
        text.push_str("\nWhat commands or tools did is not undone.");
        text
    }

    /// Paths whose contents this undo changed.
    pub fn changed(&self) -> impl Iterator<Item = &String> {
        self.restored.iter().chain(&self.removed)
    }
}

/// Put back the files one turn changed: `run`, or the latest one.
pub fn undo(cfg: &Config, tenant: &str, task: &str, run: Option<&str>) -> JResult<Report> {
    locked(&cfg.state_dir, || {
        let workspace = workspace_name(&cfg.root);
        let mut log = Log::open(&cfg.state_dir, tenant, task)?;
        let open = |e: &Entry| !e.undone && e.workspace == workspace;
        let run = match run {
            Some(run) => run.to_string(),
            None => log
                .entries
                .iter()
                .rev()
                .find(|e| open(e))
                .map(|e| e.run.clone())
                .ok_or("nothing to undo")?,
        };
        let mut paths: Vec<String> = Vec::new();
        for entry in log.entries.iter().filter(|e| open(e) && e.run == run) {
            if !paths.contains(&entry.path) {
                paths.push(entry.path.clone());
            }
        }
        if paths.is_empty() {
            return Err(format!("run '{run}' has no file changes to undo here"));
        }
        let files = Workspace { cfg };
        let mut report = Report {
            task: task.into(),
            run: run.clone(),
            ..Report::default()
        };
        for path in paths {
            let on_disk = match files.digest(&path) {
                Ok(digest) => digest,
                Err(error) => {
                    report.kept.push((path, error));
                    continue;
                }
            };
            // Walk back through this turn's changes while the file still holds
            // what each one left.
            let mut state = on_disk.clone();
            let mut target: Option<u64> = None;
            let mut reverted = Vec::new();
            let mut blocked = false;
            for index in (0..log.entries.len()).rev() {
                let entry = &log.entries[index];
                if !(open(entry) && entry.run == run && entry.path == path) {
                    continue;
                }
                if state.as_deref() == Some(entry.after.as_str()) {
                    state = entry.before.clone();
                    target = Some(entry.seq);
                } else if state != entry.before {
                    blocked = true;
                    break;
                }
                reverted.push(index);
            }
            if state != on_disk {
                let outcome = match (&state, target) {
                    (None, _) => files.restore(&path, on_disk.as_deref(), None),
                    (Some(digest), Some(seq)) => std::fs::read(log.blob(seq))
                        .map_err(|e| format!("saved copy is missing: {e}"))
                        .and_then(|bytes| {
                            if &sha256_hex(&bytes) != digest {
                                return Err("saved copy does not match its record".into());
                            }
                            files.restore(&path, on_disk.as_deref(), Some(&bytes))
                        }),
                    (Some(_), None) => Err("no saved copy".into()),
                };
                if let Err(error) = outcome {
                    report.kept.push((path, error));
                    continue;
                }
                if state.is_some() {
                    report.restored.push(path.clone());
                } else {
                    report.removed.push(path.clone());
                }
            }
            if blocked {
                report.kept.push((
                    path,
                    "it changed after the agent wrote it, so that change is kept".into(),
                ));
            }
            for index in reverted {
                log.entries[index].undone = true;
            }
        }
        log.save()?;
        Ok(report)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Config {
        let root = std::env::temp_dir().join(format!("jani-undo-{}", crate::types::new_id("t")));
        std::fs::create_dir_all(&root).unwrap();
        let mut cfg = Config::baseline();
        cfg.state_dir = root.join(".jani");
        cfg.root = root;
        cfg
    }

    /// Change a file the way the broker does: record, then write.
    fn change(cfg: &Config, run: &str, path: &str, after: &str) {
        let target = cfg.root.join(path);
        let before = std::fs::read(&target).ok();
        record(
            cfg,
            &Change {
                tenant: "t",
                task: "task",
                run,
                path,
                before: before.as_deref(),
                after: after.as_bytes(),
            },
        )
        .unwrap();
        std::fs::write(target, after).unwrap();
    }

    fn read(cfg: &Config, path: &str) -> Option<String> {
        std::fs::read_to_string(cfg.root.join(path)).ok()
    }

    #[test]
    fn a_turn_is_undone_as_a_whole_and_earlier_turns_one_at_a_time() {
        let cfg = setup();
        std::fs::write(cfg.root.join("a"), "one").unwrap();
        change(&cfg, "r1", "a", "two");
        change(&cfg, "r2", "a", "three");
        change(&cfg, "r2", "a", "four");
        change(&cfg, "r2", "new", "created");
        assert_eq!(latest_task(&cfg, "t").as_deref(), Some("task"));
        assert_eq!(latest_task(&cfg, "other"), None);
        assert_eq!(turns(&cfg, "t", "task").len(), 2);
        let report = undo(&cfg, "t", "task", None).unwrap();
        assert_eq!(report.restored, ["a"]);
        assert_eq!(report.removed, ["new"]);
        assert_eq!(read(&cfg, "a").as_deref(), Some("two"));
        assert_eq!(read(&cfg, "new"), None);
        undo(&cfg, "t", "task", None).unwrap();
        assert_eq!(read(&cfg, "a").as_deref(), Some("one"));
        assert!(undo(&cfg, "t", "task", None).is_err());
        std::fs::remove_dir_all(&cfg.root).unwrap();
    }

    #[test]
    fn a_change_made_since_is_never_thrown_away() {
        let cfg = setup();
        std::fs::write(cfg.root.join("a"), "one").unwrap();
        change(&cfg, "r1", "a", "two");
        std::fs::write(cfg.root.join("a"), "mine").unwrap();
        let report = undo(&cfg, "t", "task", None).unwrap();
        assert!(report.restored.is_empty());
        assert_eq!(report.kept.len(), 1);
        assert_eq!(read(&cfg, "a").as_deref(), Some("mine"));
        // A change made between two of the agent's writes also survives.
        change(&cfg, "r2", "a", "three");
        std::fs::write(cfg.root.join("a"), "mine again").unwrap();
        change(&cfg, "r2", "a", "four");
        let report = undo(&cfg, "t", "task", Some("r2")).unwrap();
        assert_eq!(read(&cfg, "a").as_deref(), Some("mine again"));
        assert_eq!(report.kept.len(), 1);
        std::fs::remove_dir_all(&cfg.root).unwrap();
    }

    #[test]
    fn a_tampered_log_cannot_reach_outside_the_worktree_or_into_protected_files() {
        let cfg = setup();
        std::fs::write(cfg.root.join(".env"), "secret").unwrap();
        for path in ["../escape", ".env", "/etc/hosts"] {
            record(
                &cfg,
                &Change {
                    tenant: "t",
                    task: "task",
                    run: path,
                    path,
                    before: Some(b"planted"),
                    after: b"secret",
                },
            )
            .unwrap();
            let report = undo(&cfg, "t", "task", Some(path)).unwrap();
            assert!(report.restored.is_empty(), "{path}");
            assert_eq!(report.kept.len(), 1, "{path}");
        }
        assert_eq!(read(&cfg, ".env").as_deref(), Some("secret"));
        std::fs::remove_dir_all(&cfg.root).unwrap();
    }
}
