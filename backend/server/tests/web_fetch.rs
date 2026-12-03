//! The `fetch` tool through the real binary, against servers on this machine.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

mod support;
use support::provider::{say, start, tool, Scripted};

/// Serves the paths a test asks for and remembers every request line.
struct Site {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Site {
    /// `elsewhere` is where `/away` points.
    fn start(elsewhere: Option<u16>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() {
                    continue;
                }
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line.trim() != "" {
                    log.lock().unwrap().push(line.trim().to_ascii_lowercase());
                    line.clear();
                }
                let path = first.split(' ').nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(first.trim().to_string());
                let (status, headers, body) = match path.as_str() {
                    "/page" => (
                        "200 OK",
                        "content-type: text/html".to_string(),
                        "<html><head><script>steal()</script></head><body><h1>Guide</h1>\
                         <p>Use the <a href=\"/api\">new API</a>.</p></body></html>"
                            .to_string(),
                    ),
                    "/moved" => ("302 Found", "location: /page".to_string(), String::new()),
                    "/away" => (
                        "302 Found",
                        format!("location: http://127.0.0.1:{}/page", elsewhere.unwrap()),
                        String::new(),
                    ),
                    "/loop" => ("302 Found", "location: /loop".to_string(), String::new()),
                    "/picture" => (
                        "200 OK",
                        "content-type: image/png".to_string(),
                        "not really".to_string(),
                    ),
                    "/long" => (
                        "200 OK",
                        "content-type: text/plain".to_string(),
                        format!("{}END", "word ".repeat(12_000)),
                    ),
                    _ => ("404 Not Found", String::new(), String::new()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\n{headers}{}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    if headers.is_empty() { "" } else { "\r\n" },
                    body.len()
                );
            }
        });
        Self { port, seen }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn entry(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

struct Repo(PathBuf);

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Repo {
    fn new() -> Self {
        let repo = support::unique_temp_dir("jani-fetch-repo");
        std::fs::write(repo.join("notes.txt"), "notes\n").unwrap();
        Self(repo)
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
            // A proxy that leads nowhere. The model is reached by name and is
            // exempt; the pages are reached by address and are not, so a fetch
            // that went through the proxy would fail here.
            .env(
                "JANI_API_BASE",
                model.base.replace("127.0.0.1", "localhost"),
            )
            .env("HTTP_PROXY", "http://127.0.0.1:9")
            .env("http_proxy", "http://127.0.0.1:9")
            .env("NO_PROXY", "localhost")
            .env("no_proxy", "localhost")
            .env_remove("OPENAI_API_KEY")
            .env_remove("JANI_POLICY")
            .env_remove("JANI_IDENTITY")
            .env_remove("JANI_PROTOCOL")
            .env_remove("JANI_ALLOW_FETCH")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, model: &Scripted, args: &[&str]) -> Output {
        let out = self.command(model, args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(self.0.join(".jani/journal.jsonl")).unwrap_or_default()
    }
}

fn results(model: &Scripted) -> Vec<Value> {
    let requests = model.requests.lock().unwrap();
    requests.last().unwrap()["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| serde_json::from_str(m["content"].as_str().unwrap()).unwrap())
        .collect()
}

fn offered(model: &Scripted) -> String {
    model.requests.lock().unwrap()[0]["tools"].to_string()
}

fn fetch(id: usize, url: String) -> Value {
    tool(id, "fetch", json!({ "url": url }))
}

#[test]
fn a_listed_host_is_read_as_text_even_in_plan_mode() {
    let site = Site::start(None);
    let repo = Repo::new();
    let model = start(vec![fetch(1, site.url("/moved")), say("done")]);
    repo.run(
        &model,
        &[
            "--print",
            "read the guide",
            "--allow-fetch",
            &site.entry(),
            "--permission-mode",
            "plan",
        ],
    );
    assert!(offered(&model).contains(&format!("Allowed hosts: {}", site.entry())));
    let result = &results(&model)[0];
    assert_eq!(result["status"], "ok", "{result}");
    let text = result["data"]["contents"].as_str().unwrap();
    assert!(text.contains("# Guide"), "{text}");
    assert!(
        text.contains(&format!("new API [{}]", site.url("/api"))),
        "{text}"
    );
    assert!(!text.contains("steal"), "{text}");
    assert_eq!(result["data"]["url"], site.url("/page"));
    assert!(result["data"]["untrusted"].is_string());
    let requests = site.requests().join("\n");
    assert!(
        !requests.contains("authorization") && !requests.contains("cookie"),
        "{requests}"
    );
    assert!(repo.journal().contains("web.fetch"));
}

#[test]
fn without_a_listed_host_there_is_no_fetch() {
    let site = Site::start(None);
    let repo = Repo::new();
    let model = start(vec![fetch(1, site.url("/page")), say("done")]);
    repo.run(&model, &["--print", "try it"]);
    assert!(!offered(&model).contains("\"name\":\"fetch\""));
    let result = &results(&model)[0];
    assert_eq!(result["status"], "denied", "{result}");
    assert!(result["error"].as_str().unwrap().contains("--allow-fetch"));
    assert!(site.requests().is_empty());
    assert!(repo.journal().contains("fetch_refused"));
}

#[test]
fn other_hosts_redirects_and_secrets_never_leave() {
    let other = Site::start(None);
    let site = Site::start(Some(other.port));
    let repo = Repo::new();
    let model = start(vec![
        fetch(1, other.url("/page")),
        fetch(2, site.url("/away")),
        fetch(3, site.url("/page?k=AKIA%49OSFODNN7EXAMPLE")),
        fetch(4, site.url("/loop")),
        fetch(5, site.url("/picture")),
        fetch(6, site.url("/missing")),
        say("done"),
    ]);
    repo.run(&model, &["--print", "try", "--allow-fetch", &site.entry()]);
    let seen = results(&model);
    for (index, expected) in [
        "not a host the operator allowed",
        "redirected and refused",
        "secret",
        "redirects",
        "only text",
        "HTTP 404",
    ]
    .iter()
    .enumerate()
    {
        assert_ne!(seen[index]["status"], "ok", "{}", seen[index]);
        assert!(
            seen[index].to_string().contains(expected),
            "{}",
            seen[index]
        );
    }
    assert!(other.requests().is_empty(), "{:?}", other.requests());
    assert!(
        !site.requests().join("\n").contains("AKIA"),
        "{:?}",
        site.requests()
    );
    assert!(repo.journal().contains("fetch_url_contains_secret"));
}

#[test]
fn a_long_page_is_read_in_pieces() {
    let site = Site::start(None);
    let repo = Repo::new();
    let url = site.url("/long");
    let model = start(vec![
        fetch(1, url.clone()),
        tool(2, "fetch", json!({"url": url, "offset": 40_000})),
        say("done"),
    ]);
    repo.run(&model, &["--print", "read", "--allow-fetch", &site.entry()]);
    let seen = results(&model);
    assert_eq!(
        seen[0]["data"]["nextOffset"], 40_000,
        "{}",
        seen[0]["data"]["note"]
    );
    assert_eq!(seen[0]["data"]["truncated"], true);
    let rest = seen[1]["data"]["contents"].as_str().unwrap();
    assert!(rest.ends_with("END"), "the second piece reaches the end");
    assert_eq!(seen[1]["data"]["truncated"], false);
}

#[test]
fn restricted_runs_refuse_the_option() {
    let repo = Repo::new();
    let model = start(vec![say("unused")]);
    let out = repo
        .command(
            &model,
            &["run", "x", "--mcp-agent-only", "--allow-fetch", "docs.rs"],
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("MCP_AGENT_ONLY"));
}
