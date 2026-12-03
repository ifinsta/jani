//! What Jani is built with belongs in the documentation, not in the product:
//! neither the help text nor the agent's own instructions name it.

use std::process::Stdio;

mod support;
use support::provider::{say, start};

#[test]
fn the_help_text_does_not_name_the_implementation_language() {
    let out = support::jani().arg("--help").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Jani"), "{text}");
    assert!(!text.contains("Rust"), "{text}");
}

#[test]
fn the_agent_is_not_introduced_by_its_implementation_language() {
    let dir = support::unique_temp_dir("jani-wording");
    std::fs::create_dir_all(&dir).unwrap();
    let model = start(vec![say("Hello.")]);
    let out = support::jani()
        .args(["--print", "say hello"])
        .arg("--repo")
        .arg(&dir)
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
    let requests = model.requests.lock().unwrap();
    let first = &requests.first().unwrap()["messages"][0];
    assert_eq!(first["role"], "system");
    let prompt = first["content"].as_str().unwrap();
    assert!(
        prompt.contains("You are Jani, a governed coding agent"),
        "{prompt}"
    );
    assert!(!prompt.contains("Rust"), "{prompt}");
    let _ = std::fs::remove_dir_all(dir);
}
