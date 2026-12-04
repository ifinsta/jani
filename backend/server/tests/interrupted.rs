//! What a turn that did not finish leaves behind, through the real binary.

use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Output, Stdio};

mod support;
use support::provider::{fail, say, start, tool, Scripted};

const MARK: &str = "FINDING-ALPHA";

fn workspace() -> PathBuf {
    let root = support::unique_temp_dir("jani-interrupted");
    std::fs::create_dir_all(root.join("repo")).unwrap();
    std::fs::write(root.join("repo/parser.py"), format!("# {MARK}\n")).unwrap();
    root
}

fn jani(root: &std::path::Path, model: &Scripted, args: &[&str], input: &str) -> Output {
    let mut child = support::jani()
        .args(args)
        .arg("--repo")
        .arg(root.join("repo"))
        .arg("--state-dir")
        .arg(root.join("state"))
        .env("JANI_API_KEY", "test-key")
        .env("JANI_API_BASE", &model.base)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// One session in which each line is a turn.
fn session(replies: Vec<Value>, lines: &[&str]) -> (Output, Vec<String>) {
    let root = workspace();
    let model = start(replies);
    let output = jani(&root, &model, &["repl"], &format!("{}\n", lines.join("\n")));
    let sent = conversations(&model);
    let _ = std::fs::remove_dir_all(root);
    (output, sent)
}

/// What each request carried, without the system prompt.
fn conversations(model: &Scripted) -> Vec<String> {
    model
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|request| json!(request["messages"].as_array().unwrap()[1..]).to_string())
        .collect()
}

fn read(id: usize) -> Value {
    tool(id, "read", json!({"path": "parser.py"}))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_provider_failure_keeps_what_the_turn_did() {
    // 402 is not retried, so the script stays in step.
    let (output, sent) = session(
        vec![read(1), fail(402), say("carried on")],
        &["review the parser", "proceed"],
    );
    let last = sent.last().unwrap();
    assert!(last.contains("review the parser"), "{last}");
    assert!(last.contains(MARK), "{last}");
    assert!(last.contains("the model provider could not be reached"));
    assert!(last.contains("proceed"));
    assert!(stderr(&output).contains("The steps that completed are kept"));
}

#[test]
fn a_blocked_reply_still_removes_the_turn() {
    // A private key block that never ends is refused by output inspection.
    let (output, sent) = session(
        vec![
            read(1),
            say("-----BEGIN RSA PRIVATE KEY-----\nMIIB"),
            say("carried on"),
        ],
        &["review the parser", "proceed"],
    );
    let last = sent.last().unwrap();
    assert!(last.contains("proceed"), "{last}");
    assert!(!last.contains("review the parser"), "{last}");
    assert!(!last.contains(MARK), "{last}");
    assert!(stderr(&output).contains("This turn was removed"));
}

#[test]
fn a_request_refused_outright_is_not_kept() {
    let (_, sent) = session(
        vec![fail(400), say("carried on")],
        &["review the parser", "proceed"],
    );
    assert!(!sent.last().unwrap().contains("review the parser"));
}

#[test]
fn an_interrupted_turn_that_cannot_be_sent_is_dropped_the_second_time() {
    let (output, sent) = session(
        vec![read(1), fail(400), fail(400), fail(400), say("carried on")],
        &["review the parser", "first retry", "second retry", "third"],
    );
    // Kept after the first refusal, and tried once more.
    assert!(sent[2].contains(MARK) && sent[2].contains("first retry"));
    assert!(sent[3].contains(MARK) && !sent[3].contains("first retry"));
    // Refused twice with it: it goes, and the session works again.
    let last = sent.last().unwrap();
    assert!(last.contains("third") && !last.contains(MARK), "{last}");
    assert!(stderr(&output).contains("that turn was removed as well"));
}

#[test]
fn a_failed_command_line_run_can_be_resumed_with_its_steps() {
    let root = workspace();
    let model = start(vec![read(1), fail(402)]);
    let first = jani(&root, &model, &["--print", "review the parser"], "");
    assert!(!first.status.success());
    let hint = stderr(&first);
    let task = hint
        .split("jani resume --task ")
        .nth(1)
        .and_then(|rest| rest.split('`').next())
        .unwrap_or_else(|| panic!("no resume hint: {hint}"))
        .to_string();
    let model = start(vec![say("carried on")]);
    let second = jani(&root, &model, &["resume", "--task", &task], "");
    assert!(second.status.success(), "{}", stderr(&second));
    let sent = conversations(&model).remove(0);
    assert!(
        sent.contains("review the parser") && sent.contains(MARK),
        "{sent}"
    );
    // Having finished, the task is no longer waiting.
    assert_eq!(
        std::fs::read_dir(root.join("state/stopped"))
            .unwrap()
            .count(),
        0
    );
    let _ = std::fs::remove_dir_all(root);
}
