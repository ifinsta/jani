//! End-to-end checks for `jani ui`: the trust boundary of the local web
//! workspace and its wiring to the real journal, approvals and session.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

#[path = "support/plugins.rs"]
mod plugins;
mod support;

struct Ui {
    child: Child,
    port: u16,
    token: String,
    root: PathBuf,
    // Held open so the server's later prints never hit a closed pipe.
    _stdout: BufReader<std::process::ChildStdout>,
}

impl Drop for Ui {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn start_with_state(root: &std::path::Path) -> Ui {
    let mut child = support::jani()
        .args(["ui", "--port", "0", "--repo"])
        .arg(root.join("repo"))
        .arg("--state-dir")
        .arg(root.join("state"))
        .env("JANI_API_KEY", "test-key")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let url = line.split("http://127.0.0.1:").nth(1).expect(&line);
    let (port, token) = url.trim().split_once("/#token=").expect(&line);
    Ui {
        port: port.parse().unwrap(),
        token: token.to_string(),
        child,
        root: root.to_path_buf(),
        _stdout: stdout,
    }
}

fn start(extra: &[&str]) -> Ui {
    start_with_env(extra, &[])
}

fn start_with_env(extra: &[&str], env: &[(&str, String)]) -> Ui {
    let root = support::unique_temp_dir("jani-ui");
    std::fs::create_dir_all(root.join("repo")).unwrap();
    std::fs::write(root.join("repo/README.md"), "hello\n").unwrap();
    spawn_in(root, extra, env)
}

/// Stop the server without warning and start another over the same files.
fn restart(mut ui: Ui, env: &[(&str, String)]) -> Ui {
    let _ = ui.child.kill();
    let _ = ui.child.wait();
    // Dropping the old handle must leave the files for the new server.
    let root = std::mem::take(&mut ui.root);
    drop(ui);
    spawn_in(root, &[], env)
}

fn spawn_in(root: PathBuf, extra: &[&str], env: &[(&str, String)]) -> Ui {
    let mut child = support::jani()
        .args(["ui", "--port", "0", "--repo"])
        .arg(root.join("repo"))
        .arg("--state-dir")
        .arg(root.join("state"))
        .args(extra)
        .env("JANI_API_KEY", "test-key")
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let url = line.split("http://127.0.0.1:").nth(1).expect(&line);
    let (port, token) = url.trim().split_once("/#token=").expect(&line);
    Ui {
        port: port.parse().unwrap(),
        token: token.to_string(),
        child,
        root,
        _stdout: stdout,
    }
}

struct Reply {
    status: u16,
    headers: String,
    body: String,
}

impl Reply {
    fn json_or_text(&self) -> String {
        self.body.clone()
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not json: {}", self.body))
    }
}

fn request(ui: &Ui, method: &str, path: &str, headers: &[(&str, String)], body: &str) -> Reply {
    request_port(ui.port, method, path, headers, body)
}

fn request_port(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: &str,
) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        head.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .unwrap_or_else(|e| panic!("read failed: {e}; partial={raw:?}"));
    let (h, b) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = h.split_whitespace().nth(1).unwrap().parse().unwrap();
    Reply {
        status,
        headers: h.to_string(),
        body: b.to_string(),
    }
}

fn get(ui: &Ui, path: &str) -> Reply {
    request(ui, "GET", path, &[("X-Jani-Token", ui.token.clone())], "")
}

fn post(ui: &Ui, path: &str, body: Value) -> Reply {
    request(
        ui,
        "POST",
        path,
        &[
            ("X-Jani-Token", ui.token.clone()),
            ("Content-Type", "application/json".into()),
        ],
        &body.to_string(),
    )
}

fn wait_for_entry(ui: &Ui, needle: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let session = get(ui, "/api/session?after=-1").json();
        if let Some(entry) = session["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["text"].as_str().unwrap_or("").contains(needle))
        {
            return entry.clone();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("no transcript entry containing {needle:?}");
}

#[test]
fn the_page_is_served_with_a_nonce_csp_and_no_token_in_it() {
    let ui = start(&[]);
    let reply = request(&ui, "GET", "/", &[], "");
    assert_eq!(reply.status, 200);
    assert!(reply.headers.contains("Content-Security-Policy"));
    assert!(reply.headers.contains("default-src 'none'"));
    assert!(reply.headers.contains("frame-ancestors 'none'"));
    // The only worker is the one the page makes itself, to keep the tab dot's beat.
    assert!(reply.headers.contains("worker-src blob:;"));
    assert!(
        !reply.body.contains(&ui.token),
        "token must never be embedded"
    );
    assert!(!reply.body.contains("__NONCE__"));
    assert!(!reply.body.contains("https://"), "no third-party hosts");
    // The tab icon is the ifinsta mark, carried in the page itself.
    let mark = include_str!("../../../design/brand/ifinsta-favicon.svg")
        .trim()
        .replace('%', "%25")
        .replace('"', "'")
        .replace('#', "%23")
        .replace('<', "%3C")
        .replace('>', "%3E");
    assert!(reply.body.contains(&format!(
        r#"<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,{mark}">"#
    )));
}

#[test]
fn api_requires_the_token_and_the_exact_loopback_host() {
    let ui = start(&[]);
    assert_eq!(request(&ui, "GET", "/api/overview", &[], "").status, 401);
    let wrong = request(
        &ui,
        "GET",
        "/api/overview",
        &[("X-Jani-Token", "0".repeat(ui.token.len()))],
        "",
    );
    assert_eq!(wrong.status, 401);
    let rebound = request(
        &ui,
        "GET",
        "/api/overview",
        &[
            ("Host", "attacker.example".into()),
            ("X-Jani-Token", ui.token.clone()),
        ],
        "",
    );
    assert_eq!(rebound.status, 403, "DNS rebinding must be refused");
    assert_eq!(get(&ui, "/api/overview").status, 200);
}

#[test]
fn mutating_calls_need_json_and_a_same_origin() {
    let ui = start(&[]);
    let plain = request(
        &ui,
        "POST",
        "/api/session/send",
        &[("X-Jani-Token", ui.token.clone())],
        "{\"text\":\"/help\"}",
    );
    assert_eq!(plain.status, 415);
    let foreign = request(
        &ui,
        "POST",
        "/api/session/send",
        &[
            ("X-Jani-Token", ui.token.clone()),
            ("Content-Type", "application/json".into()),
            ("Origin", "http://attacker.example".into()),
        ],
        "{\"text\":\"/help\"}",
    );
    assert_eq!(foreign.status, 403);
    assert_eq!(get(&ui, "/api/nope").status, 404);
    let oversized = post(
        &ui,
        "/api/session/send",
        json!({"text": "x".repeat(70_000)}),
    );
    assert!(oversized.status == 400 || oversized.status == 413);
}

#[test]
fn ambiguous_media_types_and_cross_site_fetch_metadata_are_refused() {
    let ui = start(&[]);
    for content_type in ["application/jsonp", "application/json-evil", "text/plain"] {
        let reply = request(
            &ui,
            "POST",
            "/api/session/cancel",
            &[
                ("X-Jani-Token", ui.token.clone()),
                ("Content-Type", content_type.into()),
            ],
            "{}",
        );
        assert_eq!(reply.status, 415, "{content_type}");
    }
    for site in ["cross-site", "same-site", "unknown"] {
        let reply = request(
            &ui,
            "GET",
            "/api/overview",
            &[
                ("X-Jani-Token", ui.token.clone()),
                ("Sec-Fetch-Site", site.into()),
            ],
            "",
        );
        assert_eq!(reply.status, 403, "{site}");
    }
    assert_eq!(
        request(
            &ui,
            "GET",
            "/api/overview",
            &[
                ("X-Jani-Token", ui.token.clone()),
                ("x-jani-token", ui.token.clone()),
            ],
            "",
        )
        .status,
        400
    );
    assert_eq!(
        request(
            &ui,
            "POST",
            "/api/session/cancel",
            &[
                ("X-Jani-Token", ui.token.clone()),
                ("Content-Type", "application/json; charset=utf-8".into()),
                ("Sec-Fetch-Site", "same-origin".into()),
            ],
            "{}",
        )
        .status,
        202
    );
}

#[test]
fn overview_reports_the_frozen_authority_without_leaking_the_key() {
    let ui = start(&["--allow-write", "--write-path", "out"]);
    let overview = get(&ui, "/api/overview");
    assert!(!overview.body.contains("test-key"));
    let v = overview.json();
    assert_eq!(v["authority"]["allowWrite"], true);
    assert_eq!(v["authority"]["allowExec"], false);
    assert_eq!(v["authority"]["writePaths"], json!(["out"]));
    assert_eq!(v["model"]["keyConfigured"], true);
    assert_eq!(v["identity"]["verified"], false);
    assert_eq!(v["journal"]["ok"], true);
    assert_eq!(v["proxied"], false, "plain jani ui is not behind a gateway");
}

#[test]
fn slash_commands_run_through_the_real_session() {
    let ui = start(&[]);
    assert_eq!(
        post(&ui, "/api/session/send", json!({"text": "/status"})).status,
        202
    );
    let note = wait_for_entry(&ui, "Writes: false");
    assert_eq!(note["kind"], "note");
    assert!(note["text"].as_str().unwrap().contains("Worktree:"));
    // An unknown command is reported, not swallowed.
    post(&ui, "/api/session/send", json!({"text": "/bogus"}));
    let err = wait_for_entry(&ui, "unknown command");
    assert_eq!(err["kind"], "error");
}

#[test]
fn context_changes_the_live_history_limit_without_replacing_the_task() {
    let ui = start(&["--context-tokens", "16000"]);
    let before = wait_until_idle(&ui);
    assert_eq!(before["memory"]["contextTokens"], 16_000);
    assert_eq!(before["memory"]["defaultTokens"], 16_000);
    for invalid in [
        json!(7_999),
        json!(2_000_001),
        json!(8_000.5),
        json!("8000"),
    ] {
        assert_eq!(
            post(&ui, "/api/session/context", json!({"tokens": invalid})).status,
            400
        );
    }
    assert_eq!(
        post(&ui, "/api/session/context", json!({"tokens": 32_000})).status,
        200
    );
    let after = wait_until_idle(&ui);
    assert_eq!(after["memory"]["contextTokens"], 32_000);
    assert_eq!(after["memory"]["defaultTokens"], 16_000);
    assert_eq!(
        after["memory"]["limit"].as_u64(),
        before["memory"]["limit"].as_u64().map(|limit| limit * 2)
    );
    assert_eq!(after["taskId"], before["taskId"]);
    assert_eq!(after["entries"], before["entries"]);
}

#[test]
fn effort_updates_the_next_request_and_model_default_clears_the_override() {
    let (base, requests) = recording_provider(vec![
        ask_call("Which folder?", &["docs"]),
        say("First reply"),
        say("Second reply"),
    ]);
    let ui = start_with_env(&["--model", "deepseek-flash"], &[("JANI_API_BASE", base)]);
    let before = wait_until_idle(&ui);
    assert_eq!(
        before["effort"],
        json!({"level":"default","levels":["low","high","max"]})
    );
    let set = |model: &str, level: &str| {
        post(
            &ui,
            "/api/session/effort",
            json!({"model": model, "level": level}),
        )
    };
    assert_eq!(set("deepseek-flash", "medium").status, 400);
    assert_eq!(set("gpt-5", "high").status, 409);
    assert_eq!(
        post(&ui, "/api/session/send", json!({"text":"First question"})).status,
        202
    );
    let question = wait_for_question(&ui);
    assert_eq!(set("deepseek-flash", "max").status, 200);
    assert_eq!(
        post(
            &ui,
            "/api/answer",
            json!({"id": question["id"], "text": "docs"})
        )
        .status,
        200
    );
    assert_eq!(wait_until_idle(&ui)["effort"]["level"], "max");
    assert_eq!(set("deepseek-flash", "default").status, 200);
    assert_eq!(
        post(&ui, "/api/session/send", json!({"text":"Second question"})).status,
        202
    );
    let after = wait_until_idle(&ui);
    assert_eq!(after["effort"]["level"], "default");
    assert_eq!(after["taskId"], before["taskId"]);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].get("reasoning_effort").is_none());
    assert_eq!(requests[1]["reasoning_effort"], "max");
    assert!(requests[2].get("reasoning_effort").is_none());
}

#[test]
fn switching_projects_uses_a_separate_read_only_session_and_origin() {
    let root = support::unique_temp_dir("jani-ui-switch");
    let home = root.join("home");
    let second = root.join("another project");
    std::fs::create_dir_all(root.join("repo/src")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(second.join("src")).unwrap();
    std::fs::create_dir_all(second.join(".jani")).unwrap();
    std::fs::create_dir_all(second.join(".ssh")).unwrap();
    std::fs::write(second.join("README.md"), "ordinary folder").unwrap();
    std::fs::write(second.join(".jani/settings.json"), "{invalid settings").unwrap();
    let ui = spawn_in(
        root,
        &["--allow-write", "--write-path", "src", "--exec", "smart"],
        &[
            ("HOME", home.display().to_string()),
            ("USERPROFILE", home.display().to_string()),
        ],
    );
    let before = wait_until_idle(&ui);
    let locations = post(&ui, "/api/worktrees/browse", json!({"path": null})).json();
    assert!(locations["folders"]
        .as_array()
        .unwrap()
        .iter()
        .any(|folder| folder["name"] == "Home"));
    let folders = post(&ui, "/api/worktrees/browse", json!({"path": second})).json();
    assert_eq!(folders["folders"].as_array().unwrap().len(), 1);
    assert_eq!(folders["folders"][0]["name"], "src");
    assert!(folders["parent"].is_string());
    assert_eq!(
        post(
            &ui,
            "/api/worktrees/open",
            json!({"path": second.join("README.md")})
        )
        .status,
        400
    );
    for endpoint in ["/api/worktrees/browse", "/api/worktrees/open"] {
        assert_eq!(
            post(&ui, endpoint, json!({"path": second.join(".ssh")})).status,
            400
        );
    }
    assert_eq!(
        post(&ui, "/api/worktrees/open", json!({"path": "relative"})).status,
        400
    );
    assert_eq!(
        post(&ui, "/api/worktrees/open", json!({"path": home})).status,
        400
    );
    let response = post(&ui, "/api/worktrees/open", json!({"path": second}));
    assert_eq!(response.status, 201, "{}", response.body);
    let link = response.json();
    let url = link["url"].as_str().unwrap();
    let (port, token) = url
        .strip_prefix("http://127.0.0.1:")
        .unwrap()
        .split_once("/#token=")
        .unwrap();
    let port = port.parse().unwrap();
    let child_get = |path| request_port(port, "GET", path, &[("X-Jani-Token", token.into())], "");
    assert_eq!(
        request_port(
            port,
            "GET",
            "/api/overview",
            &[("X-Jani-Token", ui.token.clone())],
            ""
        )
        .status,
        401
    );
    let overview = child_get("/api/overview").json();
    assert_eq!(
        overview["worktree"].as_str().unwrap(),
        second.canonicalize().unwrap().to_str().unwrap()
    );
    assert!(PathBuf::from(overview["stateDir"].as_str().unwrap())
        .starts_with(home.canonicalize().unwrap()));
    assert_eq!(overview["authority"]["allowWrite"], false);
    assert_eq!(overview["authority"]["allowExec"], false);
    let deadline = Instant::now() + Duration::from_secs(5);
    let child_task = loop {
        let session = child_get("/api/session").json();
        assert!(session["fault"].is_null(), "{session}");
        if let Some(id) = session["taskId"].as_str().filter(|id| !id.is_empty()) {
            break id.to_string();
        }
        assert!(
            Instant::now() < deadline,
            "the selected project's session did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_ne!(before["taskId"], child_task);
    assert_eq!(get(&ui, "/api/session").json()["taskId"], before["taskId"]);
    assert_eq!(
        post(&ui, "/api/worktrees/open", json!({"path": second})).json(),
        link
    );
    assert_eq!(
        get(&ui, "/api/worktrees").json()["paths"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn hosted_workspaces_keep_startup_project_and_context_settings() {
    let ui = start_with_env(&[], &[("JANI_UI_PROXIED", "1".into())]);
    assert_eq!(wait_until_idle(&ui)["memory"]["adjustable"], false);
    assert!(get(&ui, "/api/session").json()["effort"].is_null());
    assert_eq!(
        post(
            &ui,
            "/api/session/effort",
            json!({"model": "gpt-5", "level": "high"})
        )
        .status,
        403
    );
    assert_eq!(get(&ui, "/api/worktrees").status, 403);
    assert_eq!(
        post(&ui, "/api/worktrees/browse", json!({"path": null})).status,
        403
    );
    assert_eq!(get(&ui, "/api/canvas").status, 403);
    assert_eq!(get(&ui, "/api/preferences").status, 403);
    assert_eq!(
        post(
            &ui,
            "/api/tasks/rename",
            json!({"taskId":"task-unknown","title":"Test"})
        )
        .status,
        403
    );
    assert_eq!(
        post(&ui, "/api/tasks/delete", json!({"taskId":"task-unknown"})).status,
        403
    );
    assert_eq!(get(&ui, "/api/project/files").status, 403);
    assert_eq!(
        post(&ui, "/api/worktrees/open", json!({"path": ui.root})).status,
        403
    );
    assert_eq!(
        post(&ui, "/api/session/context", json!({"tokens": 32_000})).status,
        403
    );
}

#[test]
fn project_files_lists_one_folder_at_a_time_and_respects_read_boundaries() {
    let root = support::unique_temp_dir("jani-project-tree");
    let repo = root.join("repo");
    for path in ["src/nested", "src/private", "src/ignored", ".jani"] {
        std::fs::create_dir_all(repo.join(path)).unwrap();
    }
    std::fs::write(repo.join(".gitignore"), "src/ignored/\n").unwrap();
    std::fs::write(repo.join(".env"), "SAMPLE=example").unwrap();
    std::fs::write(repo.join("src/nested/deep.md"), "deep").unwrap();
    std::fs::write(repo.join("src/private/hidden.md"), "fixture").unwrap();
    std::fs::write(repo.join("src/ignored/hidden.md"), "fixture").unwrap();
    std::fs::write(
        repo.join(".jani/settings.json"),
        json!({"version":1,"permissions":{"deny":["Read(./src/private/**)"]}}).to_string(),
    )
    .unwrap();
    for i in 0..85 {
        std::fs::write(repo.join(format!("src/page-{i:02}.md")), "fixture").unwrap();
    }
    let state = repo.join("runtime-data");
    let ui = spawn_in(root, &["--state-dir", state.to_str().unwrap()], &[]);
    wait_for_session(&ui);
    let root_entries = get(&ui, "/api/project/files").json();
    assert_eq!(root_entries["entries"], json!(["src/", ".gitignore"]));
    let first = get(&ui, "/api/project/files?path=src").json();
    assert_eq!(first["entries"].as_array().unwrap().len(), 80);
    assert_eq!(first["entries"][0], "src/nested/");
    assert_eq!(first["nextOffset"], 80);
    let second = get(&ui, "/api/project/files?path=src&offset=80").json();
    assert_eq!(second["entries"].as_array().unwrap().len(), 6);
    assert!(second["nextOffset"].is_null());
    assert_eq!(
        get(&ui, "/api/project/files?path=src%2Fnested").json()["entries"],
        json!(["src/nested/deep.md"])
    );
    for path in ["src%2Fprivate", "src%2Fignored", "runtime-data", ".jani"] {
        assert_eq!(
            get(&ui, &format!("/api/project/files?path={path}")).status,
            404,
            "{path}"
        );
    }
    assert_eq!(get(&ui, "/api/project/files?path=..%2Foutside").status, 400);
}

#[test]
fn canvas_revisions_survive_restart_and_stay_with_their_task() {
    let ui = start(&[]);
    let task = wait_until_idle(&ui)["taskId"].as_str().unwrap().to_string();
    let path = format!("/api/canvas?taskId={task}");
    assert_eq!(get(&ui, &path).json()["revision"], 0);
    assert_eq!(get(&ui, "/api/canvas?taskId=unknown").status, 404);
    let doc = "# Findings\n\nRecord the checks here.";
    let saved = post(
        &ui,
        "/api/canvas",
        json!({"taskId":task,"revision":0,"markdown":doc}),
    );
    assert_eq!(saved.json()["revision"], 1);
    assert_eq!(
        post(
            &ui,
            "/api/canvas",
            json!({"taskId":task,"revision":0,"markdown":"stale draft"})
        )
        .status,
        409
    );
    assert_eq!(
        post(
            &ui,
            "/api/canvas",
            json!({"taskId":task,"revision":1,"markdown":"x".repeat(48_001)})
        )
        .status,
        400
    );
    assert_eq!(get(&ui, &path).json()["markdown"], doc);

    assert_eq!(
        post(&ui, "/api/session/send", json!({"text":"/new"})).status,
        202
    );
    let new_task = wait_until_idle(&ui)["taskId"].as_str().unwrap().to_string();
    assert_ne!(task, new_task);
    assert_eq!(
        get(&ui, &format!("/api/canvas?taskId={new_task}")).json()["markdown"],
        ""
    );

    let ui = restart(ui, &[]);
    let restored = get(&ui, &path).json();
    assert_eq!(restored["markdown"], doc);
    assert_eq!(restored["revision"], 1);
    let ui = restart(ui, &[("JANI_PRINCIPAL", "different-operator".into())]);
    assert_eq!(get(&ui, &path).status, 404);
}

#[test]
fn recents_can_be_renamed_and_deleted_without_removing_task_records() {
    let ui = start(&[]);
    let task = wait_until_idle(&ui)["taskId"].as_str().unwrap().to_string();
    let rename =
        |ui: &Ui, name: &str| post(ui, "/api/tasks/rename", json!({"taskId":task,"title":name}));
    assert_eq!(rename(&ui, "two\nlines").status, 400);
    assert_eq!(rename(&ui, "Architecture notes").status, 200);
    let ui = restart(ui, &[]);
    let tasks = get(&ui, "/api/tasks").json();
    assert!(tasks["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["taskId"] == task && t["title"] == "Architecture notes"));
    assert_eq!(
        post(&ui, "/api/session/resume", json!({"taskId":task})).status,
        202
    );
    assert_eq!(wait_until_idle(&ui)["taskId"], task);
    let deleted = post(&ui, "/api/tasks/delete", json!({"taskId":task}));
    assert_eq!(deleted.status, 200, "{}", deleted.body);
    let replacement = wait_until_idle(&ui);
    assert_ne!(replacement["taskId"], task);
    assert_eq!(replacement["taskId"], deleted.json()["currentTaskId"]);
    assert!(replacement["entries"].as_array().unwrap().is_empty());
    assert_eq!(rename(&ui, "Disallowed").status, 404);
    assert_eq!(get(&ui, &format!("/api/canvas?taskId={task}")).status, 404);
    assert_eq!(
        post(&ui, "/api/session/resume", json!({"taskId":task})).status,
        202
    );
    assert_eq!(wait_until_idle(&ui)["openError"]["taskId"], task);
    let store = jani_store::tasks::TaskStore::open(&ui.root.join("state")).unwrap();
    assert!(store
        .list("local", None)
        .unwrap()
        .iter()
        .any(|record| record.task_id == task));
    drop(store);
    let ui = restart(ui, &[]);
    assert!(get(&ui, "/api/tasks").json()["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["taskId"] != task));
}

#[test]
fn operator_preferences_are_scoped_and_applied_to_model_requests() {
    let root = support::unique_temp_dir("jani-operator-preferences");
    let home = root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(root.join("repo")).unwrap();
    let (base, requests) = recording_provider(vec![say("First answer"), say("Next answer")]);
    let env = [
        ("HOME", home.display().to_string()),
        ("USERPROFILE", home.display().to_string()),
        ("JANI_API_BASE", base),
    ];
    let ui = spawn_in(root.clone(), &[], &env);
    wait_for_session(&ui);
    let path = "/api/preferences";
    assert_eq!(get(&ui, path).json()["personal"]["revision"], 0);
    let set = |scope: &str, revision: u32, preferences: Value| {
        post(
            &ui,
            path,
            json!({"scope":scope,"revision":revision,"preferences":preferences}),
        )
    };
    assert_eq!(
        set(
            "personal",
            0,
            json!({"notes":"password=synthetic-test-value"})
        )
        .status,
        400
    );
    assert_eq!(set("personal", 0, json!({"allowExec":true})).status, 400);
    assert_eq!(
        set(
            "personal",
            0,
            json!({"reporting":"summaryFirst","notes":"Use short pull requests."})
        )
        .status,
        200
    );
    assert_eq!(
        set("personal", 0, json!({"notes":"Stale changes"})).status,
        409
    );
    assert_eq!(set("project",0,json!({"reporting":"detailed","verification":"broader","notes":"Cover the protocol fixtures."})).status,200);
    assert_eq!(
        post(
            &ui,
            "/api/session/send",
            json!({"text":"Review the format"})
        )
        .status,
        202
    );
    wait_until_idle(&ui);
    assert_eq!(set("project", 1, json!({})).status, 200);
    assert_eq!(
        post(
            &ui,
            "/api/session/send",
            json!({"text":"Review the next file"})
        )
        .status,
        202
    );
    wait_until_idle(&ui);
    {
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let first = requests[0]["messages"][0]["content"].as_str().unwrap();
        assert!(
            first.contains("Use short pull requests.")
                && first.contains("Cover the protocol fixtures.")
        );
        assert!(
            first.contains("Include the rationale") && !first.contains("Lead with the outcome")
        );
        assert!(first.contains("never grant authority, waive approvals"));
        let next = requests[1]["messages"][0]["content"].as_str().unwrap();
        assert!(
            next.contains("Lead with the outcome")
                && !next.contains("Cover the protocol fixtures.")
        );
    }
    let restart = restart(ui, &env);
    assert_eq!(get(&restart, path).json()["project"]["revision"], 2);
    assert_eq!(
        get(&restart, path).json()["personal"]["preferences"]["notes"],
        "Use short pull requests."
    );
    let other = root.join("other");
    std::fs::create_dir_all(other.join("repo")).unwrap();
    let second = spawn_in(other.clone(), &[], &env);
    let profile = get(&second, path).json();
    assert_eq!(profile["personal"]["revision"], 1);
    assert_eq!(profile["project"]["revision"], 0);
    let different_operator = spawn_in(other, &["--principal", "different-operator"], &env);
    assert_eq!(
        get(&different_operator, path).json()["personal"]["revision"],
        0
    );
}

#[test]
fn opening_a_conversation_restores_messages_trimmed_from_model_context() {
    let (base, sent) = recording_provider(vec![say("First answer"), say("Second answer")]);
    let ui = start_with_env(
        &["--context-tokens", "8000"],
        &[("JANI_API_BASE", base.clone())],
    );
    let task = wait_until_idle(&ui)["taskId"].as_str().unwrap().to_string();
    let first = format!("First request {}", "details ".repeat(3_000).trim_end());
    let second = format!("Second request {}", "more ".repeat(3_000).trim_end());
    for text in [&first, &second] {
        assert_eq!(
            post(&ui, "/api/session/send", json!({"text":text})).status,
            202
        );
        wait_until_idle(&ui);
    }
    assert_eq!(sent.lock().unwrap().len(), 2);
    assert!(!sent.lock().unwrap()[1]["messages"]
        .to_string()
        .contains("First request"));

    let ui = restart(ui, &[("JANI_API_BASE", base)]);
    assert_eq!(
        post(
            &ui,
            "/api/session/resume",
            json!({"taskId":task,"prompt":""})
        )
        .status,
        202
    );
    let session = wait_until_idle(&ui);
    assert_eq!(session["taskId"], task);
    let entries = session["entries"].as_array().unwrap();
    let visible = entries
        .iter()
        .map(|entry| {
            (
                entry["kind"].as_str().unwrap(),
                entry["text"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        visible,
        [
            ("you", first.as_str()),
            ("jani", "First answer"),
            ("you", second.as_str()),
            ("jani", "Second answer")
        ]
    );
    assert_eq!(sent.lock().unwrap().len(), 2);
}

#[test]
fn opening_an_old_conversation_uses_the_retained_checkpoint_and_checks_ownership() {
    let ui = start(&[]);
    let before = wait_until_idle(&ui);
    let root = ui.root.join("repo").canonicalize().unwrap();
    let mut tasks = jani_store::tasks::TaskStore::open(&ui.root.join("state")).unwrap();
    for (id, principal) in [
        ("legacy-task", "local-operator"),
        ("private-task", "another-user"),
    ] {
        tasks
            .checkpoint(
                "local",
                id,
                1,
                "completed",
                None,
                None,
                principal,
                "testing",
                &root.to_string_lossy(),
                &[
                    json!({"role":"system","content":"Internal instructions"}),
                    json!({"role":"user","content":"Earlier question"}),
                    json!({"role":"assistant","content":null,"tool_calls":[{"id":"a"}]}),
                    json!({"role":"tool","tool_call_id":"a","content":"Raw tool output"}),
                    json!({"role":"assistant","content":"Earlier answer"}),
                ],
            )
            .unwrap();
    }
    assert_eq!(
        post(&ui, "/api/session/resume", json!({"taskId":"private-task"})).status,
        202
    );
    let refused = wait_until_idle(&ui);
    assert_eq!(refused["taskId"], before["taskId"]);
    assert_eq!(refused["openError"]["taskId"], "private-task");
    assert_eq!(
        post(&ui, "/api/session/resume", json!({"taskId":"legacy-task"})).status,
        202
    );
    let restored = wait_until_idle(&ui);
    assert_eq!(restored["taskId"], "legacy-task");
    let entries = restored["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["text"], "Earlier question");
    assert_eq!(entries[1]["text"], "Earlier answer");
    assert_eq!(entries[0]["fromCheckpoint"], true);
    let branch = post(
        &ui,
        "/api/conversation/branch",
        json!({"taskId":"legacy-task","position":entries[1]["historyPosition"],"title":"From retained history"}),
    );
    assert_eq!(branch.status, 201, "{}", branch.body);
    let fork = branch.json()["taskId"].clone();
    assert_eq!(
        post(&ui, "/api/session/resume", json!({"taskId":fork})).status,
        202
    );
    let resumed = wait_until_idle(&ui);
    assert_eq!(resumed["taskId"], fork);
    assert_eq!(
        entry(&resumed, "branch").unwrap()["retainedCheckpoint"],
        true
    );
    assert_eq!(entry(&resumed, "branch").unwrap()["messageCount"], 2);
}

#[test]
fn branching_at_a_reply_keeps_later_operator_work_and_verifies_the_copy() {
    let (base, sent) = recording_provider(vec![
        say("First answer"),
        say("Later answer"),
        say("Branch answer"),
    ]);
    let ui = start_with_env(&[], &[("JANI_API_BASE", base.clone())]);
    let original = wait_until_idle(&ui)["taskId"].as_str().unwrap().to_owned();
    let send = |text: &str| {
        assert_eq!(
            post(&ui, "/api/session/send", json!({"text":text})).status,
            202
        );
        wait_until_idle(&ui)
    };
    let first = send("First question");
    let anchor = entry(&first, "jani").unwrap()["historyPosition"].clone();
    assert!(anchor.is_string());
    let operator_file = ui.root.join("repo/README.md");
    std::fs::write(
        &operator_file,
        "An operator edit after the selected reply.\n",
    )
    .unwrap();
    let new_file = ui.root.join("repo/notes.txt");
    std::fs::write(&new_file, "New operator file").unwrap();
    assert_eq!(
        post(
            &ui,
            "/api/canvas",
            json!({"taskId":original,"revision":0,"markdown":"Operator canvas"})
        )
        .status,
        200
    );
    let latest = send("Later request that belongs only to the original");
    let store = jani_store::tasks::TaskStore::open(&ui.root.join("state")).unwrap();
    let source_before = store.load("local", &original).unwrap().unwrap();
    let branch = |task: &str, position: &Value| {
        post(
            &ui,
            "/api/conversation/branch",
            json!({"taskId":task,"position":position,"title":"Earlier direction"}),
        )
    };
    assert_eq!(
        branch(&original, &entry(&first, "you").unwrap()["historyPosition"]).status,
        404
    );
    assert_eq!(branch("unrelated-task", &anchor).status, 404);
    let created = branch(&original, &anchor);
    assert_eq!(created.status, 201, "{}", created.body);
    let receipt = created.json();
    let fork = receipt["taskId"].as_str().unwrap();
    assert_ne!(fork, original);
    let source_after = store.load("local", &original).unwrap().unwrap();
    assert_eq!(source_after.messages, source_before.messages);
    assert_eq!(source_after.epoch, source_before.epoch);
    assert_eq!(source_after.run_id, source_before.run_id);
    assert_eq!(
        get(&ui, "/api/session").json()["entries"],
        latest["entries"]
    );
    let verify = format!("/api/conversation/branch/verify?taskId={fork}");
    let checked = get(&ui, &verify).json();
    assert_eq!(checked["copyMatches"], true);
    assert_eq!(checked["sourceMatches"], true);
    assert_eq!(checked["digest"], receipt["digest"]);
    assert_eq!(
        get(&ui, &format!("/api/canvas?taskId={original}")).json()["markdown"],
        "Operator canvas"
    );
    assert_eq!(
        get(&ui, &format!("/api/canvas?taskId={fork}")).json()["markdown"],
        ""
    );
    assert_eq!(
        post(&ui, "/api/session/resume", json!({"taskId":fork})).status,
        202
    );
    let opened = wait_until_idle(&ui);
    assert_eq!(opened["taskId"], fork);
    assert_eq!(opened["entries"].as_array().unwrap().len(), 3);
    assert_eq!(entry(&opened, "jani").unwrap()["text"], "First answer");
    assert_eq!(sent.lock().unwrap().len(), 2);
    assert_eq!(
        entry(&send("Continue this direction"), "jani").unwrap()["text"],
        "Branch answer"
    );
    {
        let requests = sent.lock().unwrap();
        let messages = requests[2]["messages"].as_array().unwrap();
        assert!(messages[0]["content"]
            .as_str()
            .unwrap()
            .contains("verify file contents"));
        assert_eq!(
            &messages[1..],
            &[
                json!({"role":"user","content":"First question"}),
                json!({"role":"assistant","content":"First answer"}),
                json!({"role":"user","content":"Continue this direction"})
            ]
        );
    }
    assert_eq!(
        std::fs::read_to_string(operator_file).unwrap(),
        "An operator edit after the selected reply.\n"
    );
    assert_eq!(
        std::fs::read_to_string(new_file).unwrap(),
        "New operator file"
    );
    drop(store);
    let ui = restart(ui, &[("JANI_API_BASE", base)]);
    assert_eq!(get(&ui, &verify).json(), checked);
    assert_eq!(
        post(&ui, "/api/session/resume", json!({"taskId":original})).status,
        202
    );
    assert_eq!(
        entry(&wait_until_idle(&ui), "jani").unwrap()["text"],
        "Later answer"
    );
}

#[test]
fn approval_decisions_are_refused_without_a_verified_identity() {
    let ui = start(&[]);
    let reply = post(
        &ui,
        "/api/approvals/decide",
        json!({"id": "approval-x", "approve": true, "role": "approver"}),
    );
    assert_eq!(reply.status, 403);
    assert!(reply.json()["error"]
        .as_str()
        .unwrap()
        .contains("verified identity"));
}

#[test]
fn a_tampered_journal_is_refused_not_displayed() {
    let ui = start(&[]);
    let journal = ui.root.join("state/journal.jsonl");
    // Forge one event whose digest chain cannot verify.
    std::fs::create_dir_all(ui.root.join("state")).unwrap();
    std::fs::write(
        &journal,
        "{\"event_version\":\"1.0\",\"event_id\":\"evt-1\",\"tenant_id\":\"local\",\"task_id\":\"t\",\"run_id\":\"r\",\"invocation_id\":\"run\",\"actor_id\":\"a\",\"worker_id\":\"a\",\"action\":\"agent.run\",\"resource_digest\":\"d\",\"decision\":\"started\",\"reason_code\":\"run_started\",\"policy_revision\":\"runtime\",\"data_classification\":\"INTERNAL\",\"timestamp\":1,\"previous_event_digest\":\"\",\"event_digest\":\"forged\"}\n",
    )
    .unwrap();
    let overview = get(&ui, "/api/overview").json();
    assert_eq!(overview["journal"]["ok"], false);
    let run = get(&ui, "/api/run?id=r");
    assert_eq!(run.status, 409, "{}", run.body);
    assert!(run.body.contains("refusing to show unverified events"));
    let evidence = get(&ui, "/api/evidence/list");
    assert_eq!(evidence.status, 409, "{}", evidence.body);
    assert!(evidence.body.contains("refusing to show unverified events"));
    assert!(!run.body.contains("forged"));
    assert!(!evidence.body.contains("forged"));
}

#[test]
fn evidence_listing_uses_verified_receipts_and_is_bounded() {
    let root = support::unique_temp_dir("jani-ui-evidence");
    std::fs::create_dir_all(root.join("repo")).unwrap();
    std::fs::create_dir_all(root.join("state")).unwrap();
    let mut journal = jani_core::journal::Journal::open(&root.join("state")).unwrap();
    for index in 0..35 {
        let run_id = format!("run-{index:02}");
        for decision in ["started", "completed"] {
            journal
                .record(jani_core::journal::EventInput {
                    tenant_id: "local",
                    task_id: "task",
                    run_id: &run_id,
                    invocation_id: "run",
                    actor_id: "operator",
                    worker_id: "operator",
                    action: "agent.run",
                    resource_digest: "digest",
                    decision,
                    reason_code: "test",
                    policy_revision: "runtime",
                    approval_id: None,
                    sandbox_receipt_id: None,
                    data_classification: jani_core::types::Classification::Internal,
                })
                .unwrap();
        }
    }
    drop(journal);

    let ui = start_with_state(&root);
    let reply = get(&ui, "/api/evidence/list");
    assert_eq!(reply.status, 200, "{}", reply.body);
    let rows = reply.json();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 30);
    assert!(rows.iter().all(|row| row["error"].is_null()));
    assert!(rows
        .iter()
        .all(|row| row["receipt"]["journalChainVerified"] == true));
    assert!(rows
        .iter()
        .all(|row| row["receipt"]["outcomeVerified"] == false));
}

#[test]
fn the_plugin_page_reports_an_unconfigured_registry_and_refuses_unknown_plugins() {
    let ui = start(&[]);
    let list = get(&ui, "/api/plugins");
    assert_eq!(list.status, 200, "{}", list.body);
    let body = list.json();
    assert_eq!(body["configured"], false);
    assert_eq!(body["trustRoots"], 0);
    assert_eq!(body["plugins"].as_array().map(Vec::len), Some(0));
    assert!(
        body.get("error").is_none(),
        "an unset registry is not an error"
    );
    assert_eq!(get(&ui, "/api/plugin").status, 400, "an id is required");
    let unknown = get(&ui, "/api/plugin?id=com.example.nothing");
    assert_eq!(unknown.status, 422, "{}", unknown.body);
}

#[test]
fn read_only_screens_answer_on_a_fresh_state_directory() {
    let ui = start(&[]);
    for path in [
        "/api/policy",
        "/api/system",
        "/api/plugins",
        "/api/native",
        "/api/updates",
        "/api/recovery",
        "/api/attention",
        "/api/mirror?sub=workflows",
        "/api/mirror?sub=recommendations",
        "/api/mirror?sub=history",
        "/api/lab",
        "/api/audit",
        "/api/evidence/list",
        "/api/approvals",
        "/api/budgets",
    ] {
        let reply = get(&ui, path);
        assert_eq!(reply.status, 200, "{path}: {}", reply.body);
    }
    let policy = get(&ui, "/api/policy").json();
    assert_eq!(policy["revision"], "local-baseline");
    assert_eq!(policy["settings"]["profiles"], json!([]));
    let native = get(&ui, "/api/native").json();
    assert_eq!(native.as_array().unwrap().len(), 12);
    let workspace = native
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["tool"] == "workspace")
        .unwrap();
    assert!(workspace["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op["name"] == "fingerprint" && op["authorizationRequired"] == true));
    let index = native
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["tool"] == "index")
        .unwrap();
    assert!(index["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|op| op["name"] == "cargo-graph"));
    let malformed = post(
        &ui,
        "/api/native/run",
        json!({"tool":"workspace","op":"capabilities","args":[1]}),
    );
    assert_eq!(malformed.status, 422);

    let system = get(&ui, "/api/system").json();
    assert!(system["sandbox"]["doctor"]["backends"].is_array());
}

#[test]
fn views_refuse_what_the_command_line_keeps_to_itself() {
    let ui = start(&[]);
    // `mirror record` persists a recommendation; it is not offered.
    let record = get(&ui, "/api/mirror?sub=record&run=run-1");
    assert_eq!(record.status, 422, "{}", record.body);
    // State-changing and operator-only native operations stay on the CLI.
    for (tool, op) in [
        ("index", "build"),
        ("planner", "verify"),
        ("workspace", "rollback"),
    ] {
        let reply = post(
            &ui,
            "/api/native/run",
            json!({"tool": tool, "op": op, "args": []}),
        );
        assert_eq!(reply.status, 422, "{tool} {op}: {}", reply.body);
        assert!(reply.body.contains(&format!("jani native {tool} {op}")));
    }
    let unknown = post(&ui, "/api/native/run", json!({"tool": "nope", "op": "x"}));
    assert_eq!(unknown.status, 422);
    // Bad identifiers never reach the subsystem.
    assert_eq!(get(&ui, "/api/evidence?id=..%2F..%2Fetc").status, 422);
    assert_eq!(get(&ui, "/api/mirror?sub=critique&run=a%20b").status, 422);
    assert_eq!(get(&ui, "/api/approval?id=approval-missing").status, 404);
    // Updates make no request unless a source is configured.
    let update = post(&ui, "/api/updates/check", json!({}));
    assert_eq!(update.status, 422);
    assert!(update.body.contains("no update source configured"));
}

#[test]
fn policy_check_evaluates_without_running_anything() {
    let ui = start(&[]);
    let allowed = post(
        &ui,
        "/api/policy/check",
        json!({"action": "repo.read", "resource": "repo:README.md"}),
    );
    assert_eq!(allowed.status, 200, "{}", allowed.body);
    assert_eq!(allowed.json()["decision"], "permit");
    let write = post(
        &ui,
        "/api/policy/check",
        json!({"action": "repo.write", "resource": "repo:out/x.txt"}),
    );
    assert_eq!(write.status, 200);
    assert_ne!(
        write.json()["decision"],
        "permit",
        "no write grant at startup"
    );
    assert_eq!(
        post(&ui, "/api/policy/check", json!({"action": ""})).status,
        422
    );
}

#[test]
fn journal_paging_filtering_and_run_grouping_use_real_events() {
    let ui = start(&[]);
    // A read-only native operation is governed and writes started/completed.
    let ran = post(
        &ui,
        "/api/native/run",
        json!({"tool": "evidence", "op": "list", "args": []}),
    );
    assert_eq!(ran.status, 200, "{}", ran.body);
    let all = get(&ui, "/api/journal").json();
    assert!(all["total"].as_u64().unwrap() >= 2, "{all}");
    let one = get(&ui, "/api/journal?limit=1").json();
    assert_eq!(one["events"].as_array().unwrap().len(), 1);
    assert_eq!(one["hasMore"], true);
    assert_eq!(one["events"][0]["seq"], one["total"], "newest event last");
    let completed = get(&ui, "/api/journal?decision=completed").json();
    assert!(completed["matched"].as_u64().unwrap() >= 1);
    assert!(completed["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["decision"] == "completed"));
    let none = get(&ui, "/api/journal?q=zzzz-no-such-thing").json();
    assert_eq!(none["matched"], 0);
    let older = get(
        &ui,
        &format!("/api/journal?before={}", one["events"][0]["seq"]),
    )
    .json();
    assert!(older["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["seq"].as_u64().unwrap() < one["events"][0]["seq"].as_u64().unwrap()));
    // Operations that share the journal are not runs: there is no agent.run.
    let runs = get(&ui, "/api/runs").json();
    assert!(runs
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["runId"] != "native-tool"));
    // Their events are still in the verified journal and in an evidence export.
    assert_eq!(get(&ui, "/api/audit").json()["ok"], true);
}

#[test]
fn registered_agents_and_alerts_are_listed_read_only() {
    let state = support::unique_temp_dir("jani-ui-agents");
    let repo = state.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    for args in [
        vec!["agent", "register", "worker-1"],
        vec![
            "alerts",
            "send",
            "worker-1",
            "payment.failed",
            "banking",
            "case-1",
            "high",
            "key-1",
        ],
    ] {
        let status = support::jani()
            .args(&args)
            .arg("--repo")
            .arg(&repo)
            .arg("--state-dir")
            .arg(state.join("state"))
            .env("JANI_API_KEY", "test-key")
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
    }
    let mut ui = start_with_state(&state);
    let view = get(&ui, "/api/attention").json();
    assert_eq!(view["agents"][0]["agentId"], "worker-1");
    assert_eq!(view["agents"][0]["phase"], "ready");
    assert_eq!(view["alerts"][0]["severity"], "high");
    assert_eq!(view["alerts"][0]["phase"], "pending");
    // Nothing on this screen can change that state.
    assert_eq!(post(&ui, "/api/attention", json!({})).status, 404);
    ui.root = state;
}

#[cfg(unix)]
#[test]
fn unix_socket_mode_has_no_tcp_port_and_keeps_every_check() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    let root = support::unique_temp_dir("jani-ui-sock");
    std::fs::create_dir_all(root.join("repo")).unwrap();
    let socket = root.join("ui.sock");
    let mut child = support::jani()
        .args(["ui", "--unix-socket"])
        .arg(&socket)
        .arg("--repo")
        .arg(root.join("repo"))
        .arg("--state-dir")
        .arg(root.join("state"))
        .env("JANI_API_KEY", "test-key")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let rest = line.split("unix:").nth(1).expect(&line);
    let (path, token) = rest.trim().split_once("/#token=").expect(&line);
    assert_eq!(std::path::Path::new(path), socket);
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600,
        "owner-only socket"
    );
    let call = |host: &str, with_token: bool| -> (u16, String) {
        let mut s = UnixStream::connect(&socket).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut head =
            format!("GET /api/overview HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        if with_token {
            head.push_str(&format!("X-Jani-Token: {token}\r\n"));
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes()).unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let status = raw.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, raw)
    };
    assert_eq!(call("localhost", true).0, 200);
    assert_eq!(
        call("localhost", false).0,
        401,
        "the token is still required"
    );
    assert_eq!(
        call("attacker.example", true).0,
        403,
        "Host is still checked"
    );
    let (_, body) = call("localhost", true);
    assert!(body.contains("\"proxied\""), "{body}");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);
}

/// A model that replies from a script, one reply per request.
fn scripted_provider(replies: Vec<Value>) -> String {
    recording_provider(replies).0
}

type Requests = std::sync::Arc<std::sync::Mutex<Vec<Value>>>;

/// As `scripted_provider`, keeping what was sent. `{"failWith": N}` answers with
/// that HTTP status, and `{"hang": true}` never answers.
fn recording_provider(replies: Vec<Value>) -> (String, Requests) {
    let requests = Requests::default();
    let seen = requests.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim_end().is_empty() {
                    break;
                }
                if let Some((name, value)) = line.trim_end().split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            seen.lock()
                .unwrap()
                .push(serde_json::from_slice(&body).unwrap_or(Value::Null));
            if reply["hang"] == true {
                std::thread::sleep(Duration::from_secs(60));
                return;
            }
            if let Some(status) = reply["failWith"].as_u64() {
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} Failed\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
                );
                continue;
            }
            // The workspace streams, so answer as server-sent events.
            let message = &reply["choices"][0]["message"];
            let mut events = Vec::new();
            if let Some(calls) = message["tool_calls"].as_array() {
                let calls: Vec<Value> = calls
                    .iter()
                    .enumerate()
                    .map(|(index, c)| json!({"index": index, "id": c["id"], "type": c["type"], "function": c["function"]}))
                    .collect();
                events.push(json!({"choices": [{"index": 0, "delta": {"role": "assistant", "tool_calls": calls}}]}));
                events.push(
                    json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
                );
            } else {
                events.push(json!({"choices": [{"index": 0, "delta": {"role": "assistant", "content": message["content"]}}]}));
                events
                    .push(json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}));
            }
            events.push(json!({"choices": [], "usage": reply["usage"]}));
            let mut text = String::new();
            for event in events {
                text.push_str(&format!("data: {event}\n\n"));
            }
            text.push_str("data: [DONE]\n\n");
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n{text}"
            );
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });
    (format!("http://{address}/v1"), requests)
}

fn tool_call(argv: &[&str]) -> Value {
    json!({
        "choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [{
            "id": "call-1", "type": "function",
            "function": {"name": "command", "arguments": json!({"argv": argv, "timeout_secs": 20}).to_string()}
        }]}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2}
    })
}

fn say(text: &str) -> Value {
    json!({"choices": [{"message": {"role": "assistant", "content": text}}], "usage": {"prompt_tokens": 5, "completion_tokens": 2}})
}

fn wait_for_consent(ui: &Ui) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let session = get(ui, "/api/session?after=-1").json();
        if !session["consent"].is_null() {
            return session["consent"].clone();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "the agent never asked: {}",
        get(ui, "/api/session?after=-1").body
    );
}

#[test]
fn smart_exec_asks_the_operator_in_the_workspace_and_the_answer_decides() {
    #[cfg(unix)]
    let (cmd_made, cmd_other, label_made, label_other): (&[&str], &[&str], &str, &str) = (
        &["touch", "made.txt"],
        &["touch", "other.txt"],
        "touch made.txt",
        "touch other.txt",
    );
    #[cfg(windows)]
    let (cmd_made, cmd_other, label_made, label_other): (&[&str], &[&str], &str, &str) = (
        &["cmd", "/C", "type nul > made.txt"],
        &["cmd", "/C", "type nul > other.txt"],
        "cmd /C type nul > made.txt",
        "cmd /C type nul > other.txt",
    );
    let base = scripted_provider(vec![
        tool_call(cmd_made),
        say("made it"),
        tool_call(cmd_other),
        say("understood, not made"),
    ]);
    let ui = start_with_env(
        &["--exec", "smart"],
        &[("JANI_API_BASE", base), ("JANI_MODEL", "scripted".into())],
    );
    // Authority shows the mode the operator started with.
    assert_eq!(
        get(&ui, "/api/overview").json()["authority"]["execMode"],
        "smart"
    );

    post(&ui, "/api/session/send", json!({"text": "make a file"}));
    let question = wait_for_consent(&ui);
    assert_eq!(question["command"], label_made);
    assert!(question["reason"].as_str().unwrap().contains(cmd_made[0]));
    assert_eq!(question["suggest"], label_made);
    // The file is not made while the question is open.
    assert!(!ui.root.join("repo/made.txt").exists());
    // A stale or wrong question id is refused; a malformed answer is refused.
    let id = question["id"].as_u64().unwrap();
    assert_eq!(
        post(
            &ui,
            "/api/consent",
            json!({"id": id + 7, "answer": "always"})
        )
        .status,
        409
    );
    assert_eq!(
        post(&ui, "/api/consent", json!({"id": id, "answer": "sure"})).status,
        400
    );
    assert_eq!(
        post(&ui, "/api/consent", json!({"id": id, "answer": "once"})).status,
        200
    );
    wait_for_entry(&ui, "made it");
    assert!(ui.root.join("repo/made.txt").exists());
    assert!(get(&ui, "/api/session?after=-1").json()["consent"].is_null());
    // Answering twice does nothing.
    assert_eq!(
        post(&ui, "/api/consent", json!({"id": id, "answer": "once"})).status,
        409
    );

    // Declining stops the command and the model is told so.
    post(&ui, "/api/session/send", json!({"text": "make another"}));
    let second = wait_for_consent(&ui);
    assert_eq!(second["command"], label_other);
    assert_eq!(
        post(
            &ui,
            "/api/consent",
            json!({"id": second["id"], "answer": "deny"})
        )
        .status,
        200
    );
    wait_for_entry(&ui, "understood, not made");
    assert!(!ui.root.join("repo/other.txt").exists());

    // And the journal says who allowed what, and what was declined.
    let journal = get(&ui, "/api/journal?limit=200").json();
    let text = journal.to_string();
    assert!(text.contains("exec_operator_once"), "{text}");
    assert!(text.contains("exec_operator_declined"), "{text}");
}

#[test]
fn cancelling_a_turn_answers_a_waiting_question_no() {
    #[cfg(unix)]
    let cmd_never: &[&str] = &["touch", "never.txt"];
    #[cfg(windows)]
    let cmd_never: &[&str] = &["cmd", "/C", "type nul > never.txt"];
    let base = scripted_provider(vec![tool_call(cmd_never), say("stopped")]);
    let ui = start_with_env(
        &["--exec", "smart"],
        &[("JANI_API_BASE", base), ("JANI_MODEL", "scripted".into())],
    );
    post(&ui, "/api/session/send", json!({"text": "do it"}));
    wait_for_consent(&ui);
    assert_eq!(post(&ui, "/api/session/cancel", json!({})).status, 202);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let session = get(&ui, "/api/session?after=-1").json();
        if session["consent"].is_null() && session["busy"] == false {
            break;
        }
        assert!(Instant::now() < deadline, "the question never closed");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!ui.root.join("repo/never.txt").exists());
}

fn ask_call(question: &str, options: &[&str]) -> Value {
    json!({
        "choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [{
            "id": "call-1", "type": "function",
            "function": {"name": "ask", "arguments": json!({"question": question, "options": options}).to_string()}
        }]}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2}
    })
}

fn wait_for_question(ui: &Ui) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let session = get(ui, "/api/session?after=-1").json();
        if !session["question"].is_null() {
            return session["question"].clone();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "the agent never asked: {}",
        get(ui, "/api/session?after=-1").body
    );
}

#[cfg(unix)]
#[test]
fn the_agent_asks_in_the_workspace_and_carries_on_with_the_answer() {
    let base = scripted_provider(vec![
        ask_call(
            "Which database should the cache use?",
            &["sqlite", "postgres"],
        ),
        say("Using sqlite, as you chose."),
        ask_call("And the table name?", &[]),
        say("Left it for later."),
    ]);
    let ui = start_with_env(
        &[],
        &[("JANI_API_BASE", base), ("JANI_MODEL", "scripted".into())],
    );
    post(&ui, "/api/session/send", json!({"text": "add a cache"}));
    let question = wait_for_question(&ui);
    assert_eq!(question["text"], "Which database should the cache use?");
    assert_eq!(question["options"], json!(["sqlite", "postgres"]));
    let id = question["id"].as_u64().unwrap();
    // Wrong id, bad payload: refused, and the question stays open.
    assert_eq!(
        post(&ui, "/api/answer", json!({"id": id + 9, "text": "x"})).status,
        409
    );
    assert_eq!(
        post(&ui, "/api/answer", json!({"id": id, "text": 5})).status,
        400
    );
    assert!(!get(&ui, "/api/session?after=-1").json()["question"].is_null());
    assert_eq!(
        post(&ui, "/api/answer", json!({"id": id, "text": "sqlite"})).status,
        200
    );
    wait_for_entry(&ui, "Using sqlite, as you chose.");
    assert!(get(&ui, "/api/session?after=-1").json()["question"].is_null());
    assert_eq!(
        post(&ui, "/api/answer", json!({"id": id, "text": "again"})).status,
        409,
        "answered once"
    );

    // Declining ends the turn on the question instead of hanging.
    post(&ui, "/api/session/send", json!({"text": "and a table"}));
    let second = wait_for_question(&ui);
    assert_eq!(
        post(
            &ui,
            "/api/answer",
            json!({"id": second["id"], "text": null})
        )
        .status,
        200
    );
    let note = wait_for_entry(&ui, "I need your input before I continue");
    assert!(note["text"].as_str().unwrap().contains("table name"));
}

#[test]
fn slow_clients_do_not_block_admitted_requests_and_overload_is_bounded() {
    let ui = start_with_env(&[], &[("JANI_UI_MAX_CONNECTIONS", "2".into())]);
    let mut slow = TcpStream::connect(("127.0.0.1", ui.port)).unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    // The workspace must serve a normal request while a different client
    // leaves its headers incomplete.
    assert_eq!(get(&ui, "/api/overview").status, 200);

    // The preceding response may still be draining before releasing its slot.
    // Wait for a second incomplete request to remain open rather than assuming
    // TCP connect means the application admitted it.
    let deadline = Instant::now() + Duration::from_secs(3);
    let second = loop {
        let mut candidate = TcpStream::connect(("127.0.0.1", ui.port)).unwrap();
        candidate
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let _ = candidate.write_all(b"GET / HTTP/1.1\r\n");
        let mut byte = [0u8; 1];
        match candidate.read(&mut byte) {
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break candidate
            }
            _ => {}
        }
        assert!(
            Instant::now() < deadline,
            "second slow client was not admitted"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut overloaded = false;
    while Instant::now() < deadline {
        let mut excess = TcpStream::connect(("127.0.0.1", ui.port)).unwrap();
        excess
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        let mut reply = String::new();
        if excess.read_to_string(&mut reply).is_ok() && reply.starts_with("HTTP/1.1 503") {
            overloaded = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(overloaded, "admission did not refuse a saturated workspace");
    drop(slow);
    drop(second);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        // Slots are returned after a disconnected request has been reaped.
        let mut socket = TcpStream::connect(("127.0.0.1", ui.port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        write!(
            socket,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            ui.port
        )
        .unwrap_or_default();
        let mut reply = String::new();
        if socket.read_to_string(&mut reply).is_ok() && reply.starts_with("HTTP/1.1 200") {
            break;
        }
        assert!(Instant::now() < deadline, "admission slots did not recover");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn async_workspace_shuts_down_cleanly_on_interrupt() {
    let mut ui = start(&[]);
    assert_eq!(get(&ui, "/api/overview").status, 200);
    // SAFETY: send SIGINT only to the child process owned by this test.
    assert_eq!(
        unsafe { libc::kill(ui.child.id() as libc::pid_t, libc::SIGINT) },
        0
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = ui.child.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            break;
        }
        assert!(Instant::now() < deadline, "workspace did not shut down");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn async_session_cancels_stalled_provider_and_accepts_next_turn() {
    use std::sync::mpsc;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let (seen_tx, seen_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let accept_request = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "provider never received request");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line.trim().is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap();
                    }
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            (stream, request)
        };
        let (first, _) = accept_request();
        seen_tx.send(()).unwrap();
        // Hold the first request without sending headers; a cancelled turn
        // must return while the provider is still waiting here.
        release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        drop(first);
        let (mut second, request) = accept_request();
        // The stopped request is still there, with the reason, before the new one.
        let sent = request["messages"].to_string();
        assert!(sent.contains("cancel-me"), "{sent}");
        assert!(sent.contains("stopped before it finished because it was stopped"));
        assert!(!sent.contains("not-admitted"));
        assert!(sent.contains("next-turn"));
        let body = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"fresh-answer\"}}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\n",
            "data: [DONE]\n\n"
        );
        write!(second, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    });

    let ui = start_with_env(&[], &[("JANI_API_BASE", base)]);
    assert_eq!(
        post(&ui, "/api/session/send", json!({"text": "cancel-me"})).status,
        202
    );
    seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(get(&ui, "/api/session?after=-1").json()["busy"], true);
    assert_eq!(
        post(&ui, "/api/session/context", json!({"tokens": 128_000})).status,
        200
    );
    assert_eq!(
        get(&ui, "/api/session").json()["memory"]["contextTokens"],
        128_000
    );
    assert_eq!(
        post(&ui, "/api/session/send", json!({"text": "not-admitted"})).status,
        409
    );
    assert_eq!(get(&ui, "/api/overview").status, 200);
    assert_eq!(post(&ui, "/api/session/cancel", json!({})).status, 202);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if get(&ui, "/api/session?after=-1").json()["busy"] == false {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "actor failed to cancel stalled provider"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let session = get(&ui, "/api/session?after=-1").json();
    assert!(session["entries"].to_string().contains("cancelled"));
    release_tx.send(()).unwrap();
    assert_eq!(
        post(&ui, "/api/session/send", json!({"text": "next-turn"})).status,
        202
    );
    wait_for_entry(&ui, "fresh-answer");
    server.join().unwrap();
}

// ---------------------------------------------------------------- permission modes

fn write_call(path: &str, content: &str) -> Value {
    json!({
        "choices": [{"message": {"role": "assistant", "content": null, "tool_calls": [{
            "id": "call-w", "type": "function",
            "function": {"name": "write", "arguments": json!({"path": path, "content": content}).to_string()}
        }]}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2}
    })
}

/// The agent starts on a worker a moment after the server listens; a mode
/// change needs its session, so wait until the session reports a task.
fn wait_for_session(ui: &Ui) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let session = get(ui, "/api/session?after=-1").json();
        if session["taskId"].as_str().is_some_and(|id| !id.is_empty()) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the session never started");
}

fn mode_ids(reply: &Value) -> Vec<String> {
    reply["modes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn modes_are_listed_and_switched_by_the_operator_and_bypass_is_refused_without_the_flag() {
    let ui = start(&[]);
    wait_for_session(&ui);
    let mode = get(&ui, "/api/mode").json();
    assert_eq!(mode["id"], "default", "the workspace starts in Manual");
    assert_eq!(mode["bypassAvailable"], false);
    assert_eq!(
        mode_ids(&mode),
        ["default", "acceptEdits", "plan", "auto"],
        "Bypass is not even offered"
    );

    let switched = post(&ui, "/api/mode", json!({"mode": "plan"}));
    assert_eq!(switched.status, 200, "{}", switched.body);
    assert_eq!(switched.json()["id"], "plan");
    assert_eq!(
        get(&ui, "/api/session?after=-1").json()["mode"]["id"],
        "plan"
    );
    assert_eq!(
        get(&ui, "/api/overview").json()["authority"]["mode"]["label"],
        "Plan"
    );
    // The friendly names work too.
    assert_eq!(
        post(&ui, "/api/mode", json!({"mode": "Edit automatically"})).json()["id"],
        "acceptEdits"
    );

    for refused in ["bypassPermissions", "bypass", "Bypass permissions"] {
        let reply = post(&ui, "/api/mode", json!({"mode": refused}));
        assert_eq!(reply.status, 403, "{refused}: {}", reply.body);
        assert!(reply.body.contains("--dangerously-bypass-permissions"));
    }
    assert_eq!(post(&ui, "/api/mode", json!({"mode": "yolo"})).status, 400);
    assert_eq!(post(&ui, "/api/mode", json!({})).status, 400);
    assert_eq!(
        get(&ui, "/api/mode").json()["id"],
        "acceptEdits",
        "a refused request changes nothing"
    );

    // No token, no switch.
    let anonymous = request(
        &ui,
        "POST",
        "/api/mode",
        &[("Content-Type", "application/json".into())],
        &json!({"mode": "auto"}).to_string(),
    );
    assert_ne!(anonymous.status, 200);
    assert_eq!(get(&ui, "/api/mode").json()["id"], "acceptEdits");

    // Every accepted switch is in the audit chain; refused ones are not.
    let journal = get(&ui, "/api/journal?limit=200").json().to_string();
    assert!(journal.contains("agent.mode"), "{journal}");
    assert!(journal.contains("permission_mode_switched"), "{journal}");
    assert!(!journal.contains("permission_bypass_started"), "{journal}");
}

#[test]
fn the_bypass_flag_makes_bypass_selectable_and_it_is_journaled_from_the_start() {
    let ui = start(&["--dangerously-bypass-permissions"]);
    wait_for_session(&ui);
    let mode = get(&ui, "/api/mode").json();
    assert_eq!(mode["id"], "bypassPermissions");
    assert_eq!(mode["bypassAvailable"], true);
    assert!(mode_ids(&mode).contains(&"bypassPermissions".to_string()));
    // Bypass lifts the startup limits the status line reports.
    let authority = get(&ui, "/api/overview").json()["authority"].clone();
    assert_eq!(authority["writesEnabled"], true);
    assert_eq!(authority["execEnabled"], true);
    assert_eq!(
        authority["allowWrite"], false,
        "the startup grant is untouched"
    );

    // Leaving Bypass puts the limits back; it can be re-entered because the flag was typed.
    assert_eq!(
        post(&ui, "/api/mode", json!({"mode": "default"})).json()["id"],
        "default"
    );
    let authority = get(&ui, "/api/overview").json()["authority"].clone();
    assert_eq!(authority["writesEnabled"], false);
    assert_eq!(authority["execEnabled"], false);
    assert_eq!(
        post(&ui, "/api/mode", json!({"mode": "bypassPermissions"})).status,
        200
    );

    let journal = get(&ui, "/api/journal?limit=200").json().to_string();
    assert!(journal.contains("permission_bypass_started"), "{journal}");
    assert!(journal.contains("permission_mode_switched"), "{journal}");
}

#[test]
fn bypass_cannot_be_combined_with_a_signed_policy_or_enterprise_mode() {
    let output = support::jani()
        .args([
            "ui",
            "--port",
            "0",
            "--dangerously-bypass-permissions",
            "--policy",
            "p.json",
        ])
        .env("JANI_API_KEY", "test-key")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("never bypass authority"), "{stderr}");
    // And the environment is not a way in.
    let output = support::jani()
        .args(["ui", "--port", "0"])
        .env("JANI_API_KEY", "test-key")
        .env("JANI_PERMISSION_MODE", "bypassPermissions")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--dangerously-bypass-permissions"),
        "{stderr}"
    );
}

#[test]
fn manual_mode_asks_before_an_edit_in_the_workspace_and_the_answer_decides() {
    let base = scripted_provider(vec![
        write_call("made.txt", "one"),
        say("first done"),
        write_call("made.txt", "two"),
        say("second done"),
    ]);
    let ui = start_with_env(
        &["--allow-write", "--write-path", "made.txt"],
        &[("JANI_API_BASE", base), ("JANI_MODEL", "scripted".into())],
    );
    post(&ui, "/api/session/send", json!({"text": "write a file"}));
    let question = wait_for_consent(&ui);
    assert_eq!(question["kind"], "edit");
    assert_eq!(question["command"], "made.txt");
    assert!(question["reason"]
        .as_str()
        .unwrap()
        .contains("create made.txt"));
    assert!(
        !ui.root.join("repo/made.txt").exists(),
        "nothing is written while it asks"
    );
    // "always" has no meaning for an edit, but the workspace treats it as "session".
    assert_eq!(
        post(
            &ui,
            "/api/consent",
            json!({"id": question["id"], "answer": "session"})
        )
        .status,
        200
    );
    wait_for_entry(&ui, "first done");
    assert_eq!(
        std::fs::read_to_string(ui.root.join("repo/made.txt")).unwrap(),
        "one"
    );
    assert_eq!(
        get(&ui, "/api/mode").json()["id"],
        "acceptEdits",
        "answering for the session switched to Edit automatically"
    );

    // The next edit does not ask.
    wait_until_idle(&ui);
    assert_eq!(
        post(&ui, "/api/session/send", json!({"text": "again"})).status,
        202
    );
    wait_for_entry(&ui, "second done");
    assert!(get(&ui, "/api/session?after=-1").json()["consent"].is_null());
    assert_eq!(
        std::fs::read_to_string(ui.root.join("repo/made.txt")).unwrap(),
        "two"
    );
    let journal = get(&ui, "/api/journal?limit=200").json().to_string();
    assert!(journal.contains("edit_operator_session"), "{journal}");
}

#[test]
fn declining_an_edit_leaves_the_file_alone() {
    let base = scripted_provider(vec![write_call("made.txt", "one"), say("not written")]);
    let ui = start_with_env(
        &["--allow-write", "--write-path", "made.txt"],
        &[("JANI_API_BASE", base), ("JANI_MODEL", "scripted".into())],
    );
    post(&ui, "/api/session/send", json!({"text": "write a file"}));
    let question = wait_for_consent(&ui);
    assert_eq!(
        post(
            &ui,
            "/api/consent",
            json!({"id": question["id"], "answer": "deny"})
        )
        .status,
        200
    );
    wait_for_entry(&ui, "not written");
    assert!(!ui.root.join("repo/made.txt").exists());
    assert_eq!(
        get(&ui, "/api/mode").json()["id"],
        "default",
        "a refusal keeps Manual"
    );
    let journal = get(&ui, "/api/journal?limit=200").json().to_string();
    assert!(journal.contains("edit_operator_declined"), "{journal}");
}

// ---- plugin catalog, access and workspace contributions ----

/// A published catalog folder that lives for one test, and a workspace started on it.
struct CatalogUi {
    ui: Ui,
    dir: PathBuf,
}

impl Drop for CatalogUi {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_catalog(published: &[plugins::Plugin], env: &[(&str, String)]) -> CatalogUi {
    let dir = support::unique_temp_dir("jani-uicat");
    plugins::publish(&dir, published, plugins::SECRET);
    let catalog = dir.join("catalog.json").display().to_string();
    let key = plugins::trusted_key();
    let ui = start_with_env(&["--plugin-catalog", &catalog, "--plugin-key", &key], env);
    CatalogUi { ui, dir }
}

fn notes_listing(ui: &Ui) -> Value {
    let reply = get(ui, "/api/plugins/catalog");
    assert_eq!(reply.status, 200, "{}", reply.body);
    reply.json()
}

fn install_notes(ui: &Ui, plugin: &plugins::Plugin) -> Reply {
    post(
        ui,
        "/api/plugins/install",
        json!({"id": plugin.id, "digest": plugins::digest_of(plugin)}),
    )
}

fn journal_text(ui: &Ui) -> String {
    get(ui, "/api/journal?limit=500").json().to_string()
}

#[test]
fn without_a_catalog_the_page_says_so_and_installing_is_refused() {
    let ui = start(&[]);
    assert_eq!(get(&ui, "/api/plugins/catalog").json()["configured"], false);
    let page = get(&ui, "/api/plugins").json();
    assert_eq!(page["catalog"]["configured"], false);
    assert_eq!(page["catalog"]["canInstall"], false);
    let reply = post(
        &ui,
        "/api/plugins/install",
        json!({"id": "com.acme.notes", "digest": "abc"}),
    );
    assert_eq!(reply.status, 422, "{}", reply.body);
    assert!(reply.body.contains("No plugin catalog"), "{}", reply.body);
}

#[test]
fn the_catalog_is_listed_and_install_needs_the_digest_that_was_reviewed() {
    let notes = plugins::Plugin::notes("1.0.0");
    let c = start_catalog(std::slice::from_ref(&notes), &[]);
    let ui = &c.ui;

    let listing = notes_listing(ui);
    assert_eq!(listing["configured"], true);
    assert_eq!(listing["canInstall"], true);
    let item = &listing["entries"][0];
    assert_eq!(item["id"], "com.acme.notes");
    assert_eq!(item["state"], "available");
    assert_eq!(item["digest"], plugins::digest_of(&notes));

    // Every plugin route needs the token like the rest of the page.
    let no_token = request(ui, "POST", "/api/plugins/install", &[], "{}");
    assert_eq!(no_token.status, 401);

    let stale = post(
        ui,
        "/api/plugins/install",
        json!({"id": "com.acme.notes", "digest": "0".repeat(64)}),
    );
    assert_eq!(stale.status, 422, "{}", stale.body);
    assert!(stale.body.contains("changed since you reviewed"));
    assert_eq!(
        get(ui, "/api/plugins").json()["plugins"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );

    let done = install_notes(ui, &notes);
    assert_eq!(done.status, 200, "{}", done.body);
    wait_for_entry(ui, "Installed plugin com.acme.notes");
    assert!(journal_text(ui).contains("plugin_installed"));

    // It arrives switched off.
    let page = get(ui, "/api/plugins").json();
    let row = &page["plugins"][0];
    assert_eq!(row["id"], "com.acme.notes");
    assert_eq!(row["enabled"], false, "{row}");
    assert_eq!(notes_listing(ui)["entries"][0]["state"], "installed");
    let contributions = get(ui, "/api/plugins/contributions").json().to_string();
    assert!(!contributions.contains("find-notes"), "{contributions}");
}

#[test]
fn switching_a_plugin_on_adds_its_commands_and_panels_and_off_removes_them() {
    let notes = plugins::Plugin::notes("1.0.0");
    let c = start_catalog(std::slice::from_ref(&notes), &[]);
    let ui = &c.ui;
    assert_eq!(install_notes(ui, &notes).status, 200);

    let on = post(
        ui,
        "/api/plugins/access",
        json!({"id": "com.acme.notes", "action": "enable"}),
    );
    assert_eq!(on.status, 200, "{}", on.body);
    assert_eq!(on.json()["summary"], "On for everyone");

    let contributions = get(ui, "/api/plugins/contributions").json();
    let text = contributions.to_string();
    assert!(
        text.contains("find-notes") && text.contains("recent"),
        "{text}"
    );
    // What the page needs to review a command before running it, not plugin code.
    assert!(text.contains("riskTier"), "{text}");
    assert!(!text.contains("<script"), "{text}");

    let detail = get(ui, "/api/plugin?id=com.acme.notes").json();
    assert_eq!(detail["managed"], true);
    assert_eq!(detail["access"]["summary"], "On for everyone");
    assert_eq!(detail["ui"]["commands"][0]["name"], "find-notes");
    assert_eq!(detail["ui"]["panels"][0]["id"], "recent");

    let off = post(
        ui,
        "/api/plugins/access",
        json!({"id": "com.acme.notes", "action": "disable"}),
    );
    assert_eq!(off.status, 200);
    assert_eq!(off.json()["summary"], "Off");
    let after = get(ui, "/api/plugins/contributions").json().to_string();
    assert!(!after.contains("find-notes"), "{after}");
    let journal = journal_text(ui);
    assert!(journal.contains("plugin_access_changed"), "{journal}");
}

#[test]
fn access_by_person_and_team_is_validated_and_recorded() {
    let notes = plugins::Plugin::notes("1.0.0");
    let c = start_catalog(std::slice::from_ref(&notes), &[]);
    let ui = &c.ui;
    assert_eq!(install_notes(ui, &notes).status, 200);
    let change = |body: Value| post(ui, "/api/plugins/access", body);

    assert_eq!(
        change(json!({"id": "com.acme.notes", "action": "enable"})).status,
        200
    );
    let allow = change(
        json!({"id": "com.acme.notes", "action": "allow", "kind": "team", "name": "support"}),
    );
    assert_eq!(allow.status, 200, "{}", allow.body);
    assert_eq!(allow.json()["rule"]["only"]["groups"][0], "support");
    let block = change(
        json!({"id": "com.acme.notes", "action": "block", "kind": "person", "name": "mallory"}),
    );
    assert_eq!(block.json()["rule"]["blocked"]["principals"][0], "mallory");
    assert_eq!(block.json()["summary"], "On for 1 person or team, except 1");

    assert_eq!(
        change(json!({"id": "com.acme.notes", "action": "block"})).status,
        400
    );
    assert_eq!(
        change(json!({"id": "com.acme.notes", "action": "block", "kind": "robot", "name": "x"}))
            .status,
        400
    );
    assert_eq!(
        change(json!({"id": "com.acme.notes", "action": "fly"})).status,
        400
    );
    assert_eq!(
        change(json!({"id": "com.acme.ghost", "action": "enable"})).status,
        404
    );

    let page = get(ui, "/api/plugins").json();
    assert_eq!(
        page["plugins"][0]["access"],
        "On for 1 person or team, except 1"
    );
    assert_eq!(page["plugins"][0]["enabled"], true);
}

#[test]
fn a_disabled_plugin_cannot_be_reached_from_a_panel_and_the_refusal_is_journaled() {
    let notes = plugins::Plugin::notes("1.0.0");
    let c = start_catalog(std::slice::from_ref(&notes), &[]);
    let ui = &c.ui;
    assert_eq!(install_notes(ui, &notes).status, 200);

    let reply = post(
        ui,
        "/api/plugins/panel",
        json!({"plugin": "com.acme.notes", "id": "recent"}),
    );
    let body = reply.json_or_text();
    assert!(
        reply.status != 200 || reply.json()["status"] != "ok",
        "a switched-off plugin must not load: {body}"
    );
    assert!(
        journal_text(ui).contains("plugin_not_available"),
        "{}",
        journal_text(ui)
    );
}

#[test]
fn a_panel_and_a_command_are_real_broker_calls_that_fail_closed_without_a_sandbox() {
    // This host has no sandbox for a sidecar, so the call cannot run. What is
    // checked is that it was attempted as a governed call and failed without
    // inventing a result, and that the page only ever receives plain text.
    let notes = plugins::Plugin::notes("1.0.0");
    let c = start_catalog(std::slice::from_ref(&notes), &[]);
    let ui = &c.ui;
    assert_eq!(install_notes(ui, &notes).status, 200);
    post(
        ui,
        "/api/plugins/access",
        json!({"id": "com.acme.notes", "action": "enable"}),
    );

    let panel = post(
        ui,
        "/api/plugins/panel",
        json!({"plugin": "com.acme.notes", "id": "recent"}),
    );
    assert!(panel.status == 200 || panel.status == 422, "{}", panel.body);
    if panel.status == 200 {
        assert_ne!(panel.json()["status"], "ok", "{}", panel.body);
    }
    assert!(panel.body.contains("--sandbox auto"), "{}", panel.body);
    assert!(!panel.body.contains("task epoch"), "{}", panel.body);
    let command = post(
        ui,
        "/api/plugins/command",
        json!({"plugin": "com.acme.notes", "command": "find-notes", "args": {"query": "tea"}}),
    );
    assert!(
        command.status == 200 || command.status == 422,
        "{}",
        command.body
    );
    assert!(command.body.contains("--sandbox auto"), "{}", command.body);
    assert!(journal_text(ui).contains("connector.com.acme.notes.notes.list"));

    assert_eq!(
        post(
            ui,
            "/api/plugins/panel",
            json!({"plugin": "com.acme.notes", "id": "nope"})
        )
        .status,
        422
    );
    assert_eq!(
        post(
            ui,
            "/api/plugins/command",
            json!({"plugin": "com.acme.notes", "command": "nope"})
        )
        .status,
        422
    );
    assert_eq!(
        post(
            ui,
            "/api/plugins/panel",
            json!({"plugin": "com.acme.notes"})
        )
        .status,
        400
    );
}

#[test]
fn a_hosted_workspace_cannot_install_remove_or_change_access_from_the_page() {
    let notes = plugins::Plugin::notes("1.0.0");
    let c = start_catalog(
        std::slice::from_ref(&notes),
        &[("JANI_UI_PROXIED", "1".into())],
    );
    let ui = &c.ui;
    // Looking is fine.
    assert_eq!(get(ui, "/api/plugins/catalog").status, 200);
    for (path, body) in [
        (
            "/api/plugins/install",
            json!({"id": "com.acme.notes", "digest": plugins::digest_of(&notes)}),
        ),
        ("/api/plugins/uninstall", json!({"id": "com.acme.notes"})),
        (
            "/api/plugins/access",
            json!({"id": "com.acme.notes", "action": "enable"}),
        ),
    ] {
        let reply = post(ui, path, body);
        assert_eq!(reply.status, 403, "{path}: {}", reply.body);
        assert!(reply.body.contains("administrator"), "{}", reply.body);
    }
    assert!(!ui.root.join("state/plugins").exists());
}

#[test]
fn a_catalog_that_does_not_verify_is_shown_as_an_error_and_offers_nothing() {
    let dir = support::unique_temp_dir("jani-uicat");
    plugins::publish(&dir, &[plugins::Plugin::notes("1.0.0")], plugins::STRANGER);
    let catalog = dir.join("catalog.json").display().to_string();
    let key = plugins::trusted_key();
    let c = CatalogUi {
        ui: start_with_env(&["--plugin-catalog", &catalog, "--plugin-key", &key], &[]),
        dir,
    };
    let listing = notes_listing(&c.ui);
    assert_eq!(listing["configured"], true);
    assert!(
        listing["error"].as_str().unwrap().contains("rejected"),
        "{listing}"
    );
    assert_eq!(listing["entries"].as_array().map(Vec::len), Some(0));
}

#[test]
fn uninstalling_removes_the_plugin_from_the_page_and_the_disk() {
    let notes = plugins::Plugin::notes("1.0.0");
    let c = start_catalog(std::slice::from_ref(&notes), &[]);
    let ui = &c.ui;
    assert_eq!(install_notes(ui, &notes).status, 200);
    assert!(ui.root.join("state/plugins/com.acme.notes.json").exists());
    let gone = post(
        ui,
        "/api/plugins/uninstall",
        json!({"id": "com.acme.notes"}),
    );
    assert_eq!(gone.status, 200, "{}", gone.body);
    assert!(!ui.root.join("state/plugins/com.acme.notes.json").exists());
    assert_eq!(
        get(ui, "/api/plugins").json()["plugins"]
            .as_array()
            .map(Vec::len),
        Some(0)
    );
    assert!(journal_text(ui).contains("plugin_removed"));
    assert_eq!(
        post(
            ui,
            "/api/plugins/uninstall",
            json!({"id": "com.acme.notes"})
        )
        .status,
        422
    );
}

// ---------------------------------------------------------------- interrupted work

fn reads(paths: &[String]) -> Value {
    let calls: Vec<Value> = paths
        .iter()
        .enumerate()
        .map(|(i, path)| {
            json!({"id": format!("read-{i}"), "type": "function",
                "function": {"name": "read", "arguments": json!({"path": path}).to_string()}})
        })
        .collect();
    json!({"choices": [{"message": {"role": "assistant", "content": null, "tool_calls": calls}}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2}})
}

fn failure() -> Value {
    // 402 is not retried, so the script stays in step.
    json!({"failWith": 402})
}

fn last_ask(request: &Value) -> String {
    request["messages"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|m| m["role"] == "user")
        .unwrap()["content"]
        .to_string()
}

fn wait_until_idle(ui: &Ui) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let session = get(ui, "/api/session?after=-1").json();
        if session["busy"] == false && session["taskId"].as_str().is_some_and(|t| !t.is_empty()) {
            return session;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the session stayed busy");
}

fn entry<'a>(session: &'a Value, kind: &str) -> Option<&'a Value> {
    session["entries"]
        .as_array()
        .unwrap()
        .iter()
        .rfind(|e| e["kind"] == kind)
}

fn waiting(ui: &Ui) -> Vec<Value> {
    get(ui, "/api/interrupted").json()["items"]
        .as_array()
        .unwrap()
        .clone()
}

/// A repository of fourteen source files: two parts of a goal.
fn goal_files(ui: &Ui) -> Vec<String> {
    let repo = ui.root.join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    let mut files = vec!["README.md".to_string()];
    for i in 0..13 {
        let path = format!("src/m{i:02}.py");
        std::fs::write(repo.join(&path), format!("# module {i}\n")).unwrap();
        files.push(path);
    }
    assert!(std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo)
        .status()
        .unwrap()
        .success());
    files
}

/// A turn overflowed the 2 MiB a spawned thread gets by default, which took the
/// server down on Windows. The session must not depend on that default.
#[test]
fn a_turn_survives_a_small_default_thread_stack() {
    let base = scripted_provider(vec![reads(&["README.md".into()]), say("STILL-HERE")]);
    let ui = start_with_env(
        &[],
        &[
            ("JANI_API_BASE", base),
            ("RUST_MIN_STACK", "1000000".to_string()),
        ],
    );
    wait_for_session(&ui);
    post(
        &ui,
        "/api/session/send",
        json!({"text": "review the readme"}),
    );
    wait_for_entry(&ui, "STILL-HERE");
    wait_until_idle(&ui);
}

#[test]
fn a_stopped_goal_is_offered_after_a_restart_and_reads_only_what_is_left() {
    let files: Vec<String> = std::iter::once("README.md".to_string())
        .chain((0..13).map(|i| format!("src/m{i:02}.py")))
        .collect();
    let (base, first_run) = recording_provider(vec![
        reads(&files[..12]),
        say("NOTE-FROM-PART-ONE"),
        failure(),
        failure(),
    ]);
    let ui = start_with_env(&[], &[("JANI_API_BASE", base)]);
    assert_eq!(goal_files(&ui), files);
    wait_for_session(&ui);
    post(
        &ui,
        "/api/session/send",
        json!({"text": "/goal review everything"}),
    );
    wait_for_entry(&ui, "The goal stopped because");
    let session = wait_until_idle(&ui);
    let task = session["taskId"].as_str().unwrap().to_string();
    assert_eq!(session["goal"]["state"], "stopped");
    assert_eq!(session["goal"]["read"], 12);
    assert_eq!(session["goal"]["resumable"], true);
    let second_section = first_run.lock().unwrap()[2]["messages"].to_string();
    assert!(second_section.contains("NOTE-FROM-PART-ONE"));
    assert!(
        !second_section.contains("# module 5"),
        "previous section file bodies remained in context"
    );
    let compact_note = session["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["kind"] == "section-end" && entry["text"] == "NOTE-FROM-PART-ONE")
        .unwrap();
    assert_eq!(compact_note["read"], 12);
    assert_eq!(compact_note["text"], "NOTE-FROM-PART-ONE");
    assert_eq!(entry(&session, "stopped").unwrap()["resume"], "goal");
    // It is on screen already, so it is not listed as well.
    assert!(waiting(&ui).is_empty());

    // One covered file changes while Jani is away.
    std::fs::write(ui.root.join("repo/src/m00.py"), "# edited\n").unwrap();
    let left = ["src/m00.py", "src/m11.py", "src/m12.py"].map(String::from);
    let (base, sent) = recording_provider(vec![
        reads(&left),
        say("NOTE-FROM-THE-REST"),
        say("THE-FINAL-REPORT"),
    ]);
    let ui = restart(ui, &[("JANI_API_BASE", base)]);
    wait_for_session(&ui);
    let items = waiting(&ui);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["kind"], "goal");
    assert_eq!(items[0]["taskId"], task.as_str());
    assert_eq!(items[0]["read"], 12);
    assert_eq!(items[0]["total"], 14);
    assert!(items[0]["why"].as_str().unwrap().contains("model provider"));
    let resume = post(&ui, "/api/goal/resume", json!({"taskId": task}));
    assert_eq!(resume.status, 202, "{}", resume.body);
    wait_for_entry(&ui, "THE-FINAL-REPORT");
    let session = wait_until_idle(&ui);
    assert_eq!(session["goal"]["state"], "done");
    assert_eq!(session["goal"]["read"], 14);
    assert_eq!(session["goal"]["resumable"], false);
    let sent = sent.lock().unwrap();
    let part = last_ask(&sent[0]);
    assert!(
        left.iter().all(|path| part.contains(path.as_str())),
        "{part}"
    );
    assert!(!part.contains("src/m05.py"), "{part}");
    let closing = last_ask(&sent[2]);
    assert!(closing.contains("NOTE-FROM-PART-ONE") && closing.contains("NOTE-FROM-THE-REST"));
    assert!(closing.contains("changed after earlier notes"));
    assert!(waiting(&ui).is_empty());
    // A finished goal has nothing to resume.
    assert_eq!(
        post(&ui, "/api/goal/resume", json!({"taskId": task})).status,
        404
    );
}

#[test]
fn comparative_goal_uses_one_focused_turn_and_calls_out_missing_external_evidence() {
    let (base, sent) = recording_provider(vec![say(
        "Source-based comparison. Performance is unverified.",
    )]);
    let ui = start_with_env(
        &[],
        &[
            ("JANI_API_BASE", base),
            ("BRAVE_SEARCH_API_KEY", "fixture-key".into()),
        ],
    );
    wait_for_session(&ui);
    assert_eq!(
        post(
            &ui,
            "/api/session/send",
            json!({"text":"/goal Find out how well IfinSync compares with Celery"})
        )
        .status,
        202
    );
    let session = wait_until_idle(&ui);
    assert!(entry(&session, "coverage").is_none());
    assert!(entry(&session, "jani").unwrap()["text"]
        .as_str()
        .unwrap()
        .contains("Performance is unverified"));
    let seen = sent.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let prompt = last_ask(&seen[0]);
    assert!(prompt.contains("Celery") && prompt.contains("representative entry points"));
    assert!(prompt.contains("Web fetching is unavailable"));
    assert!(prompt.contains("matched workload"));
    assert!(!seen[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["function"]["name"] == "web_search"));
}

#[test]
fn comparative_goal_offers_granted_web_search_and_blocks_sensitive_queries() {
    let search = json!({"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{
        "id":"call-web","type":"function","function":{"name":"web_search","arguments":json!({"query":"private-person@example.com"}).to_string()}
    }]}}],"usage":{"prompt_tokens":5,"completion_tokens":2}});
    let (base, sent) = recording_provider(vec![search, say("Search was refused.")]);
    let ui = start_with_env(
        &["--web-search"],
        &[
            ("JANI_API_BASE", base),
            ("BRAVE_SEARCH_API_KEY", "fixture-key".into()),
        ],
    );
    wait_for_session(&ui);
    let overview = get(&ui, "/api/overview").json();
    assert_eq!(overview["authority"]["webSearch"], true);
    assert_eq!(overview["authority"]["webFetch"], false);
    assert_eq!(
        post(
            &ui,
            "/api/session/send",
            json!({"text":"/goal Compare our task queue with Celery"})
        )
        .status,
        202
    );
    let session = wait_until_idle(&ui);
    assert_eq!(
        entry(&session, "jani").unwrap()["text"],
        "Search was refused."
    );
    let seen = sent.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(last_ask(&seen[0]).contains("web_search"));
    assert!(seen[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["function"]["name"] == "web_search"));
    assert!(seen[1]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|message| message["role"] == "tool"
            && message["content"].to_string().contains("sensitive data")));
}

#[test]
fn a_turn_cut_off_by_a_killed_process_is_offered_and_can_be_continued() {
    let (base, first) =
        recording_provider(vec![reads(&["README.md".into()]), json!({"hang": true})]);
    let ui = start_with_env(&[], &[("JANI_API_BASE", base)]);
    wait_for_session(&ui);
    post(
        &ui,
        "/api/session/send",
        json!({"text": "review the readme"}),
    );
    // The request that carries the file is sent only once the read is saved.
    // Seeing the read on screen is not enough: it shows before it is stored.
    let deadline = Instant::now() + Duration::from_secs(20);
    while first.lock().unwrap().len() < 2 {
        assert!(Instant::now() < deadline, "the file was never sent back");
        std::thread::sleep(Duration::from_millis(50));
    }
    let (base, sent) = recording_provider(vec![say("CARRIED-ON")]);
    let ui = restart(ui, &[("JANI_API_BASE", base)]);
    wait_for_session(&ui);
    let items = waiting(&ui);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["kind"], "turn");
    assert_eq!(items[0]["why"], "Jani's process ended");
    assert!(items[0]["title"].is_string(), "{items:?}");
    let task = items[0]["taskId"].as_str().unwrap();
    post(
        &ui,
        "/api/session/resume",
        json!({"taskId": task, "prompt": "Continue from where you stopped."}),
    );
    wait_for_entry(&ui, "CARRIED-ON");
    wait_until_idle(&ui);
    let sent = sent.lock().unwrap()[0]["messages"].to_string();
    assert!(
        sent.contains("review the readme") && sent.contains("hello"),
        "{sent}"
    );
    wait_for_entry(&ui, "had stopped because Jani's process ended");
    assert!(waiting(&ui).is_empty());
}

#[test]
fn a_failed_turn_can_be_continued_or_set_aside_and_a_removed_one_is_not_offered() {
    let base = scripted_provider(vec![
        json!({"failWith": 400}),
        reads(&["README.md".into()]),
        failure(),
    ]);
    let ui = start_with_env(&[], &[("JANI_API_BASE", base)]);
    wait_for_session(&ui);
    // Refused outright: nothing is kept, and nothing is offered.
    post(&ui, "/api/session/send", json!({"text": "refused request"}));
    wait_for_entry(&ui, "This turn was removed");
    assert!(entry(&wait_until_idle(&ui), "stopped").is_none());
    post(
        &ui,
        "/api/session/send",
        json!({"text": "review the readme"}),
    );
    wait_for_entry(&ui, "The steps that completed are kept");
    let session = wait_until_idle(&ui);
    let task = session["taskId"].as_str().unwrap().to_string();
    assert_eq!(entry(&session, "stopped").unwrap()["resume"], "turn");
    let ui = restart(ui, &[]);
    wait_for_session(&ui);
    assert_eq!(waiting(&ui)[0]["taskId"], task.as_str());
    assert_eq!(
        request(
            &ui,
            "POST",
            "/api/interrupted/dismiss",
            &[("Content-Type", "application/json".into())],
            "{}"
        )
        .status,
        401
    );
    assert_eq!(
        post(
            &ui,
            "/api/interrupted/dismiss",
            json!({"taskId": "task_unknown"})
        )
        .status,
        404
    );
    assert_eq!(
        post(&ui, "/api/interrupted/dismiss", json!({"taskId": task})).status,
        200
    );
    assert!(waiting(&ui).is_empty());
    assert_eq!(
        post(&ui, "/api/goal/resume", json!({"taskId": task})).status,
        404
    );
}
