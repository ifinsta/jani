//! Picking up a task whose process ended in the middle of a turn.
//!
//! The conversation is checkpointed when the model's reply arrives and after
//! each tool result, so what had run is known. Nothing is ever run again on
//! resume: calls without a result are answered as interrupted, and the model is
//! told to look at the worktree before repeating anything.
//!
//! A lock file held for the length of a turn tells a dead run from a live one.

use crate::config::{Config, JResult};
use crate::types::sha256_hex;
use jani_store::tasks::TaskStore;
use serde_json::{json, Value};
use std::fs::File;

pub const STILL_RUNNING: &str =
    "TASK_STILL_RUNNING: another Jani process is working on this task; stop it before resuming";

const NOTE: &str = "[jani runtime] The previous run of this task stopped before it finished, because its process ended. Nothing has been run again. Look at the current state of the worktree before assuming what was or was not done.";

/// Held while a turn runs; the operating system releases it if the process dies.
pub struct TurnLock(#[allow(dead_code)] File);

pub fn lock(cfg: &Config, tenant: &str, task: &str) -> JResult<TurnLock> {
    let dir = cfg.state_dir.join("live");
    std::fs::create_dir_all(&dir).map_err(|e| format!("task lock: {e}"))?;
    let key = sha256_hex(format!("{tenant}\u{0}{task}").as_bytes());
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(dir.join(format!("{}.lock", &key[..32])))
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

/// Make a conversation saved mid-turn fit to continue. Returns how many tool
/// calls had no result.
pub fn close(messages: &mut Vec<Value>, mid_turn: bool) -> usize {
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
            "interrupted: Jani stopped while this call was in progress. Its outcome is unknown: it may have run partly, completely or not at all. Check the current state before doing it again"
        } else {
            "not run: Jani stopped before reaching this call"
        };
        messages.insert(
            insert_at + position,
            json!({"role": "tool", "tool_call_id": id,
                "content": json!({"status": "interrupted", "error": error}).to_string()}),
        );
    }
    if mid_turn {
        messages.push(json!({"role": "user", "content": NOTE}));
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
        assert_eq!(close(&mut messages, true), 2);
        assert_eq!(messages[3]["tool_call_id"], "b");
        assert!(messages[3]["content"].as_str().unwrap().contains("unknown"));
        assert_eq!(messages[4]["tool_call_id"], "c");
        assert!(messages[4]["content"].as_str().unwrap().contains("not run"));
        assert_eq!(messages[5]["content"], NOTE);
    }

    #[test]
    fn a_whole_conversation_is_left_alone() {
        let mut messages = vec![
            json!({"role": "user", "content": "go"}),
            json!({"role": "assistant", "content": "done"}),
        ];
        let before = messages.clone();
        assert_eq!(close(&mut messages, false), 0);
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
}
