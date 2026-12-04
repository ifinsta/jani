//! Picking up a turn that did not finish.
//!
//! The conversation is checkpointed when the model's reply arrives and after
//! each tool result, so what had run is known. Nothing is ever run again:
//! calls without a result are answered as interrupted, and the model is told to
//! look at the worktree before repeating anything.
//!
//! A turn that was stopped, or that the provider failed, keeps what it did. A
//! turn that a security or data rule blocked is removed, as is any failure this
//! runtime cannot place.
//!
//! A lock file held for the length of a turn tells a dead run from a live one.

use crate::config::{Config, JResult};
use crate::types::sha256_hex;
use jani_store::tasks::TaskStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::File;
use std::path::PathBuf;

pub const STILL_RUNNING: &str =
    "TASK_STILL_RUNNING: another Jani process is working on this task; stop it before resuming";

/// Why a turn whose steps are kept did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    Stopped,
    Provider,
    Rejected,
    Reply,
    Budget,
    Ended,
}

impl Cause {
    pub fn why(self) -> &'static str {
        match self {
            Self::Stopped => "it was stopped",
            Self::Provider => "the model provider could not be reached or returned an error",
            Self::Rejected => "the model provider rejected a request",
            Self::Reply => "the model's reply could not be used",
            Self::Budget => "a budget limit was reached",
            Self::Ended => "Jani's process ended",
        }
    }
}

/// What became of the latest turn, when it did not finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interruption {
    /// Its completed steps are part of the conversation.
    Kept(Cause),
    /// It was removed. `earlier` when the interrupted turn before it went too,
    /// because the conversation could not be sent with it.
    Removed { earlier: bool },
}

impl Interruption {
    pub fn notice(self) -> String {
        match self {
            Self::Kept(cause) => {
                let how = match cause {
                    Cause::Stopped => "This was stopped before it finished.".to_owned(),
                    cause => format!("Stopped before finishing because {}.", cause.why()),
                };
                format!("{how} The steps that completed are kept, so you can continue from here. Nothing is run again; file and external effects remain.")
            }
            Self::Removed { earlier: false } => "This turn was removed from the conversation, so the next one starts from before it. File and external effects may remain; inspect the audit journal and worktree.".into(),
            Self::Removed { earlier: true } => "The conversation could not be sent with the interrupted turn in it, so that turn was removed as well. File and external effects may remain; inspect the audit journal and worktree.".into(),
        }
    }
}

fn note(cause: Cause) -> String {
    format!(
        "[jani runtime] The previous turn stopped before it finished because {}. Nothing has been run again. Look at the current state of the worktree before assuming what was or was not done.",
        cause.why()
    )
}

/// An unfinished turn that can be taken up again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub task_id: String,
    pub cause: Cause,
    pub at: u64,
}

/// What is kept beside the task store about a task that stopped.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Record {
    tenant: String,
    task_id: String,
    workspace: String,
    cause: Option<Cause>,
    at: u64,
    /// The operator set the item aside; anything newer shows again.
    dismissed_at: u64,
}

fn key(tenant: &str, task: &str) -> String {
    sha256_hex(format!("{tenant}\u{0}{task}").as_bytes())[..32].to_string()
}

fn record_path(cfg: &Config, tenant: &str, task: &str) -> PathBuf {
    cfg.state_dir
        .join("stopped")
        .join(format!("{}.json", key(tenant, task)))
}

/// Write a small state file whole or not at all, readable by this user only.
pub(crate) fn replace(path: &std::path::Path, bytes: &[u8]) -> JResult<()> {
    let fail = |e: std::io::Error| format!("state file: {e}");
    let dir = path.parent().ok_or("state file: no directory")?;
    std::fs::create_dir_all(dir).map_err(fail)?;
    let temp = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temp).map_err(fail)?;
    std::io::Write::write_all(&mut file, bytes).map_err(fail)?;
    file.sync_all().map_err(fail)?;
    drop(file);
    std::fs::rename(&temp, path).map_err(fail)
}

fn read_record(path: &std::path::Path) -> Option<Record> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn write_record(cfg: &Config, record: &Record) -> JResult<()> {
    let bytes = serde_json::to_vec(record).map_err(|e| format!("stopped task: {e}"))?;
    replace(&record_path(cfg, &record.tenant, &record.task_id), &bytes)
}

/// Note that a turn of this task stopped with its steps kept.
pub fn remember(cfg: &Config, tenant: &str, task: &str, cause: Cause) -> JResult<()> {
    write_record(
        cfg,
        &Record {
            tenant: tenant.into(),
            task_id: task.into(),
            workspace: cfg.root.display().to_string(),
            cause: Some(cause),
            at: crate::types::now_unix(),
            dismissed_at: 0,
        },
    )
}

/// The task has finished a turn since: there is nothing left to pick up.
pub fn forget(cfg: &Config, tenant: &str, task: &str) {
    let _ = std::fs::remove_file(record_path(cfg, tenant, task));
}

pub fn dismiss(cfg: &Config, tenant: &str, task: &str) -> JResult<()> {
    let mut record = read_record(&record_path(cfg, tenant, task)).unwrap_or_default();
    record.tenant = tenant.into();
    record.task_id = task.into();
    record.workspace = cfg.root.display().to_string();
    record.dismissed_at = crate::types::now_unix();
    write_record(cfg, &record)
}

/// Why this task is waiting to be picked up, if it is.
pub fn pending_one(cfg: &Config, tenant: &str, task: &str) -> Option<Pending> {
    pending(cfg, tenant)
        .into_iter()
        .find(|item| item.task_id == task)
}

/// Unfinished turns of this worktree, newest first.
pub fn pending(cfg: &Config, tenant: &str) -> Vec<Pending> {
    let workspace = cfg.root.display().to_string();
    let mut found: Vec<Pending> = Vec::new();
    if let Ok(tasks) = TaskStore::open(&cfg.state_dir) {
        for task in list(cfg, tenant) {
            let at = tasks
                .load(tenant, &task)
                .ok()
                .flatten()
                .map_or(0, |saved| saved.updated_at);
            found.push(Pending {
                task_id: task,
                cause: Cause::Ended,
                at,
            });
        }
    }
    let records = std::fs::read_dir(cfg.state_dir.join("stopped"));
    for entry in records.into_iter().flatten().flatten() {
        let Some(record) = read_record(&entry.path()) else {
            continue;
        };
        if record.tenant != tenant || record.workspace != workspace {
            continue;
        }
        if let Some(at) = found.iter().position(|item| item.task_id == record.task_id) {
            if record.dismissed_at >= found[at].at {
                found.remove(at);
            }
        } else if let Some(cause) = record.cause {
            if record.dismissed_at < record.at && lock(cfg, tenant, &record.task_id).is_ok() {
                found.push(Pending {
                    task_id: record.task_id,
                    cause,
                    at: record.at,
                });
            }
        }
    }
    found.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.task_id.cmp(&b.task_id)));
    found
}

/// Held while a turn runs; the operating system releases it if the process dies.
pub struct TurnLock(#[allow(dead_code)] File);

pub fn lock(cfg: &Config, tenant: &str, task: &str) -> JResult<TurnLock> {
    let dir = cfg.state_dir.join("live");
    std::fs::create_dir_all(&dir).map_err(|e| format!("task lock: {e}"))?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join(format!("{}.lock", key(tenant, task))))
        .map_err(|e| format!("task lock: {e}"))?;
    match file.try_lock() {
        Ok(()) => Ok(TurnLock(file)),
        Err(std::fs::TryLockError::WouldBlock) => Err(STILL_RUNNING.into()),
        Err(std::fs::TryLockError::Error(error)) => Err(format!("task lock: {error}")),
    }
}

/// Refuse to take over a turn that is still being run.
pub fn require_dead(cfg: &Config, tasks: &TaskStore, tenant: &str, task: &str) -> JResult<()> {
    if tasks
        .load(tenant, task)?
        .is_some_and(|saved| saved.status == "running")
    {
        lock(cfg, tenant, task)?;
    }
    Ok(())
}

/// Interrupted tasks of this worktree, newest first.
pub fn list(cfg: &Config, tenant: &str) -> Vec<String> {
    if !cfg.state_dir.join("tasks").is_dir() {
        return Vec::new();
    }
    let Ok(tasks) = TaskStore::open(&cfg.state_dir) else {
        return Vec::new();
    };
    tasks
        .mid_turn(tenant, &cfg.root.display().to_string())
        .unwrap_or_default()
        .into_iter()
        .filter(|task| lock(cfg, tenant, task).is_ok())
        .collect()
}

/// Make a conversation cut off mid-turn fit to continue, saying why when
/// `cause` is given. Returns how many tool calls had no result.
pub fn close(messages: &mut Vec<Value>, cause: Option<Cause>) -> usize {
    let mut unanswered = Vec::new();
    let mut insert_at = messages.len();
    if let Some(index) = messages.iter().rposition(|m| m["tool_calls"].is_array()) {
        let answered: Vec<&Value> = messages[index + 1..]
            .iter()
            .take_while(|m| m["role"] == "tool")
            .collect();
        insert_at = index + 1 + answered.len();
        unanswered = messages[index]["tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|call| !answered.iter().any(|m| m["tool_call_id"] == call["id"]))
            .map(|call| call["id"].clone())
            .collect();
    }
    let count = unanswered.len();
    for (position, id) in unanswered.into_iter().enumerate() {
        // Calls run one at a time and each result is saved, so only the first
        // unanswered one can have started.
        let error = if position == 0 {
            "interrupted: the turn stopped while this call was in progress. Its outcome is unknown: it may have run partly, completely or not at all. Check the current state before doing it again"
        } else {
            "not run: the turn stopped before reaching this call"
        };
        messages.insert(
            insert_at + position,
            json!({"role": "tool", "tool_call_id": id,
                "content": json!({"status": "interrupted", "error": error}).to_string()}),
        );
    }
    if let Some(cause) = cause {
        messages.push(json!({"role": "user", "content": note(cause)}));
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_unanswered_call_may_have_run() {
        let call = |id: &str| json!({"id": id, "type": "function", "function": {"name": "command", "arguments": "{}"}});
        let mut messages = vec![
            json!({"role": "user", "content": "go"}),
            json!({"role": "assistant", "content": "", "tool_calls": [call("a"), call("b"), call("c")]}),
            json!({"role": "tool", "tool_call_id": "a", "content": "done"}),
        ];
        assert_eq!(close(&mut messages, Some(Cause::Ended)), 2);
        assert_eq!(messages[3]["tool_call_id"], "b");
        assert!(messages[3]["content"].as_str().unwrap().contains("unknown"));
        assert_eq!(messages[4]["tool_call_id"], "c");
        assert!(messages[4]["content"].as_str().unwrap().contains("not run"));
        assert_eq!(messages[5]["content"], note(Cause::Ended));
    }

    #[test]
    fn a_whole_conversation_is_left_alone() {
        let mut messages = vec![
            json!({"role": "user", "content": "go"}),
            json!({"role": "assistant", "content": "done"}),
        ];
        let before = messages.clone();
        assert_eq!(close(&mut messages, None), 0);
        assert_eq!(messages, before);
    }

    #[test]
    fn a_held_turn_cannot_be_taken_over() {
        let dir = std::env::temp_dir().join(format!("jani-live-{}", crate::types::new_id("t")));
        let mut cfg = Config::baseline();
        cfg.state_dir = dir.clone();
        let held = lock(&cfg, "t", "task").unwrap();
        assert_eq!(
            lock(&cfg, "t", "task").err().as_deref(),
            Some(STILL_RUNNING)
        );
        assert!(lock(&cfg, "t", "other").is_ok());
        drop(held);
        assert!(lock(&cfg, "t", "task").is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_stopped_task_is_listed_until_it_finishes_or_is_set_aside() {
        let dir = std::env::temp_dir().join(format!("jani-stop-{}", crate::types::new_id("t")));
        let mut cfg = Config::baseline();
        cfg.state_dir = dir.clone();
        remember(&cfg, "t", "one", Cause::Provider).unwrap();
        assert_eq!(pending(&cfg, "t")[0].cause, Cause::Provider);
        // Another tenant and another worktree see nothing.
        assert!(pending(&cfg, "u").is_empty());
        let mut elsewhere = cfg.clone();
        elsewhere.root = dir.join("other");
        assert!(pending(&elsewhere, "t").is_empty());
        // A task someone is working on is not offered.
        let held = lock(&cfg, "t", "one").unwrap();
        assert!(pending(&cfg, "t").is_empty());
        drop(held);
        dismiss(&cfg, "t", "one").unwrap();
        assert!(pending(&cfg, "t").is_empty());
        remember(&cfg, "t", "one", Cause::Stopped).unwrap();
        assert_eq!(pending(&cfg, "t").len(), 1);
        forget(&cfg, "t", "one");
        assert!(pending(&cfg, "t").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
