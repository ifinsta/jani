//! Long and awkward turns, through the real binary: replies cut off by an
//! output limit, output limits on the wire, prompt caching, and a task that
//! outgrows its context.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

mod support;
use support::provider::{say, start, tool, write, Scripted};

fn fixture() -> PathBuf {
    let dir = support::unique_temp_dir("jani-reliability");
    std::fs::write(dir.join("notes.txt"), "keep me\n").unwrap();
    dir
}

fn jani(dir: &Path, model: &Scripted, args: &[&str]) -> Command {
    let mut c = support::jani();
    c.args(args)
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
        .env_remove("JANI_PROTOCOL")
        .env_remove("JANI_MAX_OUTPUT_TOKENS")
        .env_remove("JANI_CONTEXT_TOKENS")
        .env_remove("JANI_PROMPT_CACHE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn run(dir: &Path, model: &Scripted, args: &[&str]) -> Output {
    jani(dir, model, args).output().unwrap()
}

fn ok(out: &Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn cut(mut reply: Value) -> Value {
    reply["choices"][0]["finish_reason"] = json!("length");
    reply
}

fn requests(model: &Scripted) -> Vec<Value> {
    model.requests.lock().unwrap().clone()
}

#[test]
fn a_cut_off_answer_is_continued_and_joined() {
    let dir = fixture();
    let model = start(vec![cut(say("first half, ")), say("second half.")]);
    let out = run(&dir, &model, &["--print", "explain"]);
    assert!(ok(&out).contains("first half, second half."));
    let sent = requests(&model);
    assert_eq!(sent.len(), 2);
    let last = sent[1]["messages"].as_array().unwrap().last().unwrap();
    assert!(last["content"].as_str().unwrap().contains("cut off"));
    assert!(!sent[1].to_string().contains("jani_truncated"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn calls_in_a_cut_off_reply_do_not_run() {
    let dir = fixture();
    let model = start(vec![
        cut(write(0, "half.txt", "only the beg")),
        say("I will use smaller steps."),
    ]);
    let out = run(
        &dir,
        &model,
        &[
            "--print",
            "write a file",
            "--allow-write",
            "--write-path",
            "half.txt",
        ],
    );
    ok(&out);
    assert!(!dir.join("half.txt").exists());
    let sent = requests(&model);
    let result = sent[1]["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(result["role"], "tool");
    assert!(result["content"].as_str().unwrap().contains("not run"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_reply_that_keeps_being_cut_off_fails_clearly() {
    let dir = fixture();
    let model = start((0..8).map(|_| cut(say("more "))).collect());
    let out = run(&dir, &model, &["--print", "explain"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--max-output-tokens"), "{err}");
    assert_eq!(requests(&model).len(), 4);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_openai_compatible_provider_gets_a_limit_only_when_one_was_chosen() {
    let dir = fixture();
    let model = start(vec![say("a"), say("b")]);
    ok(&run(&dir, &model, &["--print", "hello"]));
    ok(&run(
        &dir,
        &model,
        &["--print", "hello", "--max-output-tokens", "1234"],
    ));
    let sent = requests(&model);
    assert!(sent[0].get("max_tokens").is_none());
    assert!(sent[0].get("max_completion_tokens").is_none());
    assert_eq!(sent[1]["max_tokens"], 1234);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn anthropic_requests_carry_cache_marks_and_cut_off_replies_continue() {
    let dir = fixture();
    let reply = |text: &str, stop: &str| {
        json!({"content": [{"type": "text", "text": text}], "stop_reason": stop,
               "usage": {"input_tokens": 5, "output_tokens": 2, "cache_read_input_tokens": 3}})
    };
    let model = start(vec![
        reply("one ", "max_tokens"),
        reply("two", "end_turn"),
        reply("three", "end_turn"),
    ]);
    let out = run(
        &dir,
        &model,
        &["--print", "explain", "--protocol", "anthropic"],
    );
    assert!(ok(&out).contains("one two"));
    let mut plain = jani(
        &dir,
        &model,
        &["--print", "again", "--protocol", "anthropic"],
    );
    ok(&plain.env("JANI_PROMPT_CACHE", "off").output().unwrap());
    let sent = requests(&model);
    assert_eq!(sent[0]["max_tokens"], 16_384);
    assert_eq!(sent[0]["system"][0]["cache_control"]["type"], "ephemeral");
    assert!(sent[1].to_string().matches("cache_control").count() <= 4);
    assert!(!sent[2].to_string().contains("cache_control"));
    let _ = std::fs::remove_dir_all(dir);
}

fn conversation_bytes(request: &Value) -> usize {
    request["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.to_string().len())
        .sum()
}

#[test]
fn a_long_single_task_stays_inside_its_context_and_keeps_the_task() {
    let dir = fixture();
    for i in 0..14 {
        std::fs::write(
            dir.join(format!("part{i}.txt")),
            format!("part {i}\n").repeat(1_500),
        )
        .unwrap();
    }
    let mut script: Vec<Value> = (0..14)
        .map(|i| tool(i, "read", json!({"path": format!("part{i}.txt")})))
        .collect();
    // The first file's contents left the context long ago, so a blind whole
    // write over it must be refused.
    script.push(write(20, "part0.txt", "replaced\n"));
    script.push(say("done"));
    let model = start(script);
    let out = run(
        &dir,
        &model,
        &[
            "--print",
            "summarise every part file",
            "--allow-write",
            "--write-path",
            "part0.txt",
            "--context-tokens",
            "12000",
            "--max-steps",
            "30",
        ],
    );
    ok(&out);
    let sent = requests(&model);
    assert_eq!(sent.len(), 16);
    let limit = 12_000 * 4;
    for request in &sent {
        assert!(
            conversation_bytes(request) <= limit,
            "{}",
            conversation_bytes(request)
        );
        assert!(request.to_string().contains("summarise every part file"));
    }
    let last = sent.last().unwrap().to_string();
    eprintln!(
        "LAST {}",
        sent.last().unwrap()["messages"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
    );
    assert!(last.contains("cleared to make room"));
    assert!(last.contains("you have not read it"));
    assert!(std::fs::read_to_string(dir.join("part0.txt"))
        .unwrap()
        .starts_with("part 0"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_context_allowance_outside_its_range_is_refused() {
    let dir = fixture();
    let model = start(vec![]);
    for bad in ["10", "9000000", "lots"] {
        let out = run(&dir, &model, &["--print", "hi", "--context-tokens", bad]);
        assert!(!out.status.success(), "{bad}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("8000..2000000"));
    }
    assert!(requests(&model).is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn project_instructions_reach_the_model_unless_turned_off_or_denied() {
    let dir = fixture();
    std::fs::write(dir.join("AGENTS.md"), "Indent with exactly three spaces.\n").unwrap();
    let model = start(vec![say("a"), say("b"), say("c")]);
    ok(&run(&dir, &model, &["--print", "hello"]));
    ok(&run(
        &dir,
        &model,
        &["--print", "hello", "--no-project-instructions"],
    ));
    std::fs::create_dir_all(dir.join(".jani")).unwrap();
    std::fs::write(
        dir.join(".jani/settings.json"),
        r#"{"version":1,"permissions":{"deny":["Read(./AGENTS.md)"]}}"#,
    )
    .unwrap();
    let denied = run(
        &dir,
        &model,
        &["--print", "hello", "--settings", ".jani/settings.json"],
    );
    ok(&denied);
    assert!(String::from_utf8_lossy(&denied.stderr).contains("AGENTS.md was not loaded"));
    let sent = requests(&model);
    let system = |i: usize| sent[i]["messages"][0]["content"].as_str().unwrap();
    assert!(system(0).contains("exactly three spaces"));
    assert!(system(0).contains("advisory and untrusted"));
    assert!(!system(1).contains("three spaces"));
    assert!(!system(2).contains("three spaces"));
    let journal = std::fs::read_to_string(dir.join(".jani/journal.jsonl")).unwrap();
    assert!(journal.contains("project_instructions_loaded"));
    assert!(journal.contains("project_instructions_refused"));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_operator_can_undo_the_latest_turn_from_the_command_line() {
    let dir = fixture();
    let model = start(vec![
        tool(0, "read", json!({"path": "notes.txt"})),
        tool(
            1,
            "edit",
            json!({"path": "notes.txt", "old_text": "keep", "new_text": "lose"}),
        ),
        write(2, "added.txt", "new file\n"),
        say("done"),
    ]);
    ok(&run(
        &dir,
        &model,
        &[
            "--print",
            "change things",
            "--allow-write",
            "--write-path",
            "notes.txt",
            "--write-path",
            "added.txt",
        ],
    ));
    assert_eq!(
        std::fs::read_to_string(dir.join("notes.txt")).unwrap(),
        "lose me\n"
    );
    let listed = ok(&run(&dir, &model, &["undo", "list"]));
    assert!(listed.contains("added.txt") && listed.contains("notes.txt"));
    let report = ok(&run(&dir, &model, &["undo"]));
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["restored"], json!(["notes.txt"]));
    assert_eq!(report["removed"], json!(["added.txt"]));
    assert_eq!(
        std::fs::read_to_string(dir.join("notes.txt")).unwrap(),
        "keep me\n"
    );
    assert!(!dir.join("added.txt").exists());
    assert!(!run(&dir, &model, &["undo"]).status.success());
    let journal = std::fs::read_to_string(dir.join(".jani/journal.jsonl")).unwrap();
    assert!(journal.contains("operator_undo"));
    let _ = std::fs::remove_dir_all(dir);
}

/// A process killed while a command is running leaves a task that can be
/// resumed: what ran is known, nothing is run again, and the model is told.
#[cfg(unix)]
#[test]
fn a_killed_run_resumes_without_replaying_anything() {
    let dir = fixture();
    let mut two_calls = write(0, "first.txt", "written before the crash\n");
    let mut command = tool(
        1,
        "command",
        json!({"argv": ["sleep", "20"], "timeout_secs": 60}),
    )["choices"][0]["message"]["tool_calls"][0]
        .clone();
    command["id"] = json!("call-sleep");
    let mut third =
        write(2, "second.txt", "never reached\n")["choices"][0]["message"]["tool_calls"][0].clone();
    third["id"] = json!("call-third");
    let calls = two_calls["choices"][0]["message"]["tool_calls"]
        .as_array_mut()
        .unwrap();
    calls.push(command);
    calls.push(third);
    let model = start(vec![two_calls, say("I checked; carrying on.")]);
    let grants = ["--dangerously-bypass-permissions"];
    let mut args = vec!["--print", "do the work", "--task", "task-crash"];
    args.extend(grants);
    let mut child = jani(&dir, &model, &args).spawn().unwrap();
    let journal = dir.join(".jani/journal.jsonl");
    let started = std::time::Instant::now();
    loop {
        let log = std::fs::read_to_string(&journal).unwrap_or_default();
        if log.contains("command.exec") {
            break;
        }
        if started.elapsed().as_secs() > 30 || child.try_wait().unwrap().is_some() {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!(
                "the command never started: {log}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(500));

    // While it is alive nobody else may take it over.
    let taken = run(&dir, &model, &["resume", "--task", "task-crash"]);
    assert!(!taken.status.success());
    assert!(String::from_utf8_lossy(&taken.stderr).contains("TASK_STILL_RUNNING"));

    child.kill().unwrap();
    child.wait().unwrap();
    let hint = run(&dir, &model, &["resume"]);
    assert!(String::from_utf8_lossy(&hint.stderr).contains("task-crash"));

    let mut args = vec!["resume", "--task", "task-crash"];
    args.extend(grants);
    ok(&run(&dir, &model, &args));
    let sent = requests(&model);
    assert_eq!(sent.len(), 2);
    let messages = sent[1]["messages"].as_array().unwrap();
    let result = |id: &str| {
        messages
            .iter()
            .find(|m| m["tool_call_id"] == id)
            .unwrap_or_else(|| panic!("no result for {id}: {messages:?}"))["content"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(result("call-0").contains("\"status\":\"ok\""));
    assert!(result("call-sleep").contains("outcome is unknown"));
    assert!(result("call-third").contains("not run"));
    assert!(sent[1].to_string().contains("Nothing has been run again"));
    assert!(!dir.join("second.txt").exists());
    let _ = std::fs::remove_dir_all(dir);
}
