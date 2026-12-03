//! The task list the agent shows while it works: recorded as a read-level
//! action, available when planning, and unable to change anything.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;

mod support;
use support::provider::{say, start, tool, Scripted};

fn fixture() -> PathBuf {
    let dir = support::unique_temp_dir("jani-checklist");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("notes.txt"), "hello\n").unwrap();
    dir
}

fn run(dir: &Path, model: &Scripted, extra: &[&str]) -> String {
    let out = support::jani()
        .args(["--print", "tidy the notes"])
        .args(extra)
        .arg("--repo")
        .arg(dir)
        .arg("--state-dir")
        .arg(dir.join(".jani"))
        .env("JANI_API_KEY", "test-key")
        .env("JANI_MODEL", "scripted")
        .env("JANI_API_BASE", &model.base)
        .env_remove("OPENAI_API_KEY")
        .env_remove("JANI_POLICY")
        .env_remove("JANI_IDENTITY")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn journal(dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(dir.join(".jani/journal.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn list(id: usize, first: &str, second: &str) -> Value {
    tool(
        id,
        "checklist",
        json!({"steps": [
            {"title": "Read the notes", "state": first},
            {"title": "Tidy them", "state": second},
        ]}),
    )
}

/// What the model was told after its call, taken from the next request it sent.
fn last_result(model: &Scripted) -> String {
    let requests = model.requests.lock().unwrap();
    let last = requests.last().unwrap();
    last["messages"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .find(|m| m["role"] == "tool")
        .unwrap()["content"]
        .to_string()
}

#[test]
fn a_list_is_recorded_even_when_planning_and_changes_nothing() {
    let dir = fixture();
    let model = start(vec![
        list(0, "active", "pending"),
        list(1, "done", "active"),
        say("Here is the plan."),
    ]);
    let text = run(&dir, &model, &["--permission-mode", "plan"]);
    assert!(text.contains("Here is the plan."), "{text}");
    assert!(last_result(&model).contains("The operator can see this list."));
    let recorded = journal(&dir)
        .iter()
        .filter(|e| e["action"] == "agent.checklist" && e["decision"] == "executed")
        .count();
    assert_eq!(recorded, 2);
    assert_eq!(
        std::fs::read_to_string(dir.join("notes.txt")).unwrap(),
        "hello\n"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_list_with_two_active_steps_is_refused_and_the_model_carries_on() {
    let dir = fixture();
    let model = start(vec![list(0, "active", "active"), say("Carrying on.")]);
    let text = run(&dir, &model, &[]);
    assert!(text.contains("Carrying on."), "{text}");
    assert!(last_result(&model).contains("only one step can be active"));
    assert!(!journal(&dir)
        .iter()
        .any(|e| e["action"] == "agent.checklist" && e["decision"] == "executed"));
    let _ = std::fs::remove_dir_all(dir);
}
