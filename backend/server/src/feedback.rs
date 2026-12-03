//! What the operator thought of an answer, kept on their machine.
//!
//! Feedback is appended to `<state-dir>/feedback.jsonl`, outside the worktree.
//! Nothing sends it anywhere, the model is not shown it, and it changes nothing
//! the agent is allowed to do. Secret-looking text is masked before it is saved.
//! A later line for the same answer replaces the earlier opinion.

use crate::config::JResult;
use serde_json::json;
use std::io::Write;
use std::path::Path;

pub const MAX_REASON_CHARS: usize = 1000;
const EXCERPT_CHARS: usize = 200;
/// Past this the file is refused rather than grown without limit.
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const FILE: &str = "feedback.jsonl";

pub struct Feedback<'a> {
    pub task: &'a str,
    pub entry: u64,
    /// `up`, `down`, or `cleared` when the operator took their opinion back.
    pub rating: &'a str,
    pub reason: &'a str,
    pub answer: &'a str,
    pub model: &'a str,
}

pub fn record(state_dir: &Path, feedback: &Feedback<'_>) -> JResult<()> {
    if !matches!(feedback.rating, "up" | "down" | "cleared") {
        return Err("rating must be up, down or cleared".into());
    }
    let reason = feedback.reason.trim();
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(format!(
            "the reason is longer than {MAX_REASON_CHARS} characters"
        ));
    }
    let (reason, _) = crate::data::redact_text(reason);
    let (answer, _) = crate::data::redact_text(feedback.answer);
    let line = json!({
        "ts": crate::types::now_unix(),
        "task": feedback.task,
        "entry": feedback.entry,
        "rating": feedback.rating,
        "reason": reason,
        "answerStart": answer.chars().take(EXCERPT_CHARS).collect::<String>(),
        "answerSha256": jani_core::types::sha256_hex(feedback.answer.as_bytes()),
        "model": feedback.model,
    });
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    let mut options = std::fs::OpenOptions::new();
    // Read access as well: Windows refuses to lock a handle that may only append.
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(state_dir.join(FILE))
        .map_err(|e| e.to_string())?;
    file.lock().map_err(|e| format!("feedback lock: {e}"))?;
    if file.metadata().map_err(|e| e.to_string())?.len() > MAX_FILE_BYTES {
        return Err(format!(
            "{FILE} is full; move it aside to keep giving feedback"
        ));
    }
    file.write_all(format!("{line}\n").as_bytes())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample<'a>(rating: &'a str, reason: &'a str) -> Feedback<'a> {
        Feedback {
            task: "task-1",
            entry: 4,
            rating,
            reason,
            answer: "I changed the timeout.",
            model: "scripted",
        }
    }

    #[test]
    fn opinions_are_appended_and_secrets_masked() {
        let dir =
            std::env::temp_dir().join(format!("jani-feedback-{}", crate::process::unique_id()));
        record(
            &dir,
            &sample("down", "it printed api_key=sk-live-0123456789abcdef"),
        )
        .unwrap();
        record(&dir, &sample("cleared", "")).unwrap();
        let text = std::fs::read_to_string(dir.join(FILE)).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(!text.contains("sk-live-0123456789abcdef"), "{text}");
        assert!(text.contains("I changed the timeout."));
        assert!(record(&dir, &sample("great", "")).is_err());
        assert!(record(&dir, &sample("up", &"x".repeat(MAX_REASON_CHARS + 1))).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
