//! Images through the real binary: attached by the operator, opened by the
//! agent, and refused where they may not go.

use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

mod support;
use support::provider::{say, start, tool, Scripted};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nnot much of a picture";
const PNG_URL: &str = "data:image/png;base64,";

struct Repo(PathBuf, PathBuf);

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

impl Repo {
    fn new() -> Self {
        let repo = support::unique_temp_dir("jani-image-repo");
        let outside = support::unique_temp_dir("jani-image-outside");
        std::fs::write(repo.join("design.png"), PNG).unwrap();
        std::fs::write(repo.join("notes.png"), "not a picture\n").unwrap();
        std::fs::write(repo.join(".env"), PNG).unwrap();
        std::fs::write(outside.join("shot.png"), PNG).unwrap();
        Self(repo, outside)
    }

    fn shot(&self) -> String {
        self.1.join("shot.png").display().to_string()
    }

    fn command(&self, model: &Scripted, args: &[&str]) -> Command {
        let mut command = support::jani();
        command
            .args(args)
            .arg("--repo")
            .arg(&self.0)
            .arg("--state-dir")
            .arg(self.0.join(".jani"))
            .env("JANI_API_KEY", "model-secret")
            .env("JANI_MODEL", "scripted")
            .env("JANI_API_BASE", &model.base)
            .env_remove("OPENAI_API_KEY")
            .env_remove("JANI_POLICY")
            .env_remove("JANI_IDENTITY")
            .env_remove("JANI_PROTOCOL")
            .env_remove("JANI_VISION")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, model: &Scripted, args: &[&str], input: &str) -> Output {
        let mut child = self.command(model, args).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }
}

fn request(model: &Scripted, index: usize) -> Value {
    model.requests.lock().unwrap()[index].clone()
}

/// How many pictures each user message of a request carries.
fn pictures(request: &Value) -> Vec<usize> {
    request["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "user")
        .map(|m| {
            m["content"].as_array().map_or(0, |parts| {
                parts
                    .iter()
                    .filter(|part| {
                        part["image_url"]["url"]
                            .as_str()
                            .is_some_and(|url| url.starts_with(PNG_URL))
                    })
                    .count()
            })
        })
        .collect()
}

fn results(request: &Value) -> Vec<Value> {
    request["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| serde_json::from_str(m["content"].as_str().unwrap()).unwrap())
        .collect()
}

fn view(id: usize, path: &str) -> Value {
    tool(id, "view_image", json!({ "path": path }))
}

#[test]
fn an_attached_screenshot_and_an_opened_file_both_reach_the_model() {
    let repo = Repo::new();
    let model = start(vec![view(1, "design.png"), say("done")]);
    repo.run(&model, &["run", "compare", "--image", &repo.shot()], "");

    let first = request(&model, 0);
    assert_eq!(pictures(&first), [1], "{first}");
    assert!(first["tools"].to_string().contains("view_image"));
    // Only the request carries bytes; nothing of the bookkeeping leaves.
    assert!(!first.to_string().contains("jani_images"));

    let second = request(&model, 1);
    assert_eq!(pictures(&second), [1, 1], "{second}");
    assert_eq!(results(&second)[0]["status"], "ok");
    let saved = std::fs::read_to_string(repo.0.join(".jani/journal.jsonl")).unwrap();
    assert!(saved.contains("repo.read"));
}

#[test]
fn the_agent_opens_images_only_where_it_may_read_and_only_real_ones() {
    let repo = Repo::new();
    let model = start(vec![
        view(1, ".env"),
        view(2, "notes.png"),
        view(3, "../shot.png"),
        say("done"),
    ]);
    repo.run(&model, &["--print", "look", "--vision"], "");
    let last = request(&model, 3);
    assert_eq!(pictures(&last), [0], "{last}");
    for result in results(&last) {
        assert_ne!(result["status"], "ok", "{result}");
    }
}

#[test]
fn a_run_sends_no_image_unless_the_model_is_known_to_take_them() {
    let repo = Repo::new();
    let model = start(vec![say("done")]);
    repo.run(&model, &["--print", "hello"], "");
    assert!(!request(&model, 0)["tools"]
        .to_string()
        .contains("view_image"));

    let off = start(vec![view(1, "design.png"), say("done")]);
    repo.run(&off, &["--print", "look", "--no-vision"], "");
    let last = request(&off, 1);
    assert_eq!(pictures(&last), [0]);
    assert_eq!(results(&last)[0]["status"], "denied");
}

#[test]
fn a_session_attaches_with_a_command() {
    let repo = Repo::new();
    let model = start(vec![say("one"), say("two")]);
    let input = format!(
        "/image '{}'\n/image\nwhat is wrong here?\nand now?\n/exit\n",
        repo.shot()
    );
    let out = repo.run(&model, &["repl"], &input);
    assert!(String::from_utf8_lossy(&out.stdout).contains("shot.png"));
    assert_eq!(pictures(&request(&model, 0)), [1]);
    // It stays in the conversation, and is not attached a second time.
    assert_eq!(pictures(&request(&model, 1)), [1, 0]);
}

#[test]
fn a_missing_or_unfit_file_stops_the_run_before_the_model_is_asked() {
    let repo = Repo::new();
    for path in ["nowhere.png", "notes.png"] {
        let model = start(vec![say("unused")]);
        let file = repo.0.join(path).display().to_string();
        let out = repo
            .command(&model, &["run", "x", "--image", &file])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{path}");
        assert!(model.requests.lock().unwrap().is_empty());
    }
}
