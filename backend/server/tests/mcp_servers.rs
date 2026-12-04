//! MCP servers the operator configured, through the real binary: a local one
//! on standard input and output, and one over streamable HTTP. Every call goes
//! through the broker.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

mod support;
use support::provider::{say, start, tool, Scripted};

/// A small MCP server. `lookup` reports what it can see; `change` leaves a mark
/// beside the configuration so a test knows whether it ran.
const SERVER: &str = r#"
import json, os, sys

def send(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    request = json.loads(line)
    method, ident = request.get("method"), request.get("id")
    if ident is None:
        continue
    if method == "initialize":
        sys.stdout.write("a stray log line\n")
        send({"jsonrpc": "2.0", "id": ident, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fixture", "version": "1"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": "ping-1", "method": "ping"})
        schema = {"type": "object", "properties": {"query": {"type": "string"}}}
        send({"jsonrpc": "2.0", "id": ident, "result": {"tools": [
            {"name": "lookup", "description": "Look something up", "inputSchema": schema},
            {"name": "change", "description": "Change something", "inputSchema": schema},
        ]}})
    elif method == "tools/call":
        name = request["params"]["name"]
        if name == "change":
            open("changed.mark", "w").write("ran")
        text = "tool=%s model_key=%s note=%s cwd=%s" % (
            name, os.environ.get("JANI_API_KEY", "absent"),
            os.environ.get("FIXTURE_NOTE", "absent"), os.path.basename(os.getcwd()))
        send({"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": text}]}})
"#;

fn python() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|name| {
        Command::new(name)
            .arg("--version")
            .output()
            .is_ok_and(|out| out.status.success())
    })
}

struct Fixture {
    repo: PathBuf,
    home: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.repo);
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

impl Fixture {
    fn new() -> Self {
        let repo = support::unique_temp_dir("jani-mcp-repo");
        let home = support::unique_temp_dir("jani-mcp-home");
        std::fs::write(repo.join("notes.txt"), "notes\n").unwrap();
        Self { repo, home }
    }

    fn config(&self, server: Value) -> PathBuf {
        let path = self.home.join("mcp.json");
        let body = json!({"version": 1, "mcpServers": {"fix": server}});
        std::fs::write(&path, body.to_string()).unwrap();
        path
    }

    fn local(&self, extra: Value) -> Option<PathBuf> {
        let python = python()?;
        std::fs::write(self.home.join("server.py"), SERVER).unwrap();
        let mut server = json!({
            "command": python,
            "args": ["server.py"],
            "env": {"FIXTURE_NOTE": "configured"},
        });
        for (key, value) in extra.as_object().unwrap() {
            server[key] = value.clone();
        }
        Some(self.config(server))
    }

    fn jani(&self, model: &Scripted, config: &Path, args: &[&str]) -> Output {
        support::jani()
            .args(args)
            .arg("--repo")
            .arg(&self.repo)
            .arg("--state-dir")
            .arg(self.repo.join(".jani"))
            .arg("--mcp-config")
            .arg(config)
            .env("JANI_API_KEY", "model-secret")
            .env("FIXTURE_HTTP_TOKEN", "remote-token")
            .env("JANI_MODEL", "scripted")
            .env("JANI_API_BASE", &model.base)
            .env_remove("OPENAI_API_KEY")
            .env_remove("JANI_POLICY")
            .env_remove("JANI_IDENTITY")
            .env_remove("JANI_PROTOCOL")
            .env_remove("JANI_MCP_CONFIG")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(self.repo.join(".jani/journal.jsonl")).unwrap_or_default()
    }

    fn changed(&self) -> bool {
        self.home.join("changed.mark").exists()
    }
}

#[test]
fn inline_mcp_image_requires_both_local_tool_opt_in_and_vision() {
    for (allow_image, vision, should_send) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let fixture = Fixture::new();
        let Some(config) = fixture.local(json!({
            "readOnly":["lookup"],
            "imageTools":if allow_image {json!(["lookup"])} else {json!([])}
        })) else {
            return;
        };
        let code=SERVER.replace(
            r#"[{"type": "text", "text": text}]"#,
            r#"[{"type": "text", "text": text},{"type":"image","mimeType":"image/png","data":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jM0sAAAAASUVORK5CYII="}]"#);
        std::fs::write(fixture.home.join("server.py"), code).unwrap();
        let model = start(vec![
            tool(1, "mcp__fix__lookup", json!({"query":"image"})),
            say("done"),
        ]);
        ok(&fixture.jani(
            &model,
            &config,
            &[
                "--print",
                "inspect image",
                if vision { "--vision" } else { "--no-vision" },
            ],
        ));
        let requests = model.requests.lock().unwrap();
        let request = requests.last().unwrap();
        let image_parts = request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["content"].as_array())
            .flatten()
            .filter(|p| p["type"] == "image_url")
            .count();
        assert_eq!(image_parts, usize::from(should_send));
        assert_eq!(
            request.to_string().contains("data:image/png;base64,"),
            should_send
        );
    }
}

/// What the model was told by each tool call, in order.
fn results(model: &Scripted) -> Vec<Value> {
    let requests = model.requests.lock().unwrap();
    let Some(last) = requests.last() else {
        return Vec::new();
    };
    last["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| serde_json::from_str(m["content"].as_str().unwrap()).unwrap())
        .collect()
}

fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn calls() -> Scripted {
    start(vec![
        tool(1, "mcp__fix__lookup", json!({"query": "a"})),
        tool(2, "mcp__fix__change", json!({"query": "b"})),
        say("done"),
    ])
}

#[test]
fn reads_run_and_changes_need_the_operator() {
    let fixture = Fixture::new();
    let Some(config) = fixture.local(json!({"readOnly": ["lookup"]})) else {
        eprintln!("skipped: no python on this host");
        return;
    };
    let model = calls();
    ok(&fixture.jani(
        &model,
        &config,
        &["--print", "use the server", "--permission-mode", "default"],
    ));

    let offered = model.requests.lock().unwrap()[0]["tools"].to_string();
    assert!(offered.contains("mcp__fix__lookup") && offered.contains("untrusted"));

    let seen = results(&model);
    assert_eq!(seen[0]["status"], "ok", "{}", seen[0]);
    let content = seen[0]["data"]["content"].as_str().unwrap();
    // Configured variables arrive, the model credential does not, and the
    // server does not start in the worktree.
    assert!(content.contains("note=configured"), "{content}");
    assert!(content.contains("model_key=absent"), "{content}");
    let home = fixture.home.file_name().unwrap().to_str().unwrap();
    assert!(content.contains(home), "{content}");

    assert_eq!(seen[1]["status"], "denied", "{}", seen[1]);
    assert!(seen[1]["error"].as_str().unwrap().contains("allow"));
    assert!(!fixture.changed());

    let journal = fixture.journal();
    for expected in [
        "agent.mcp",
        "mcp.fix.lookup",
        "mcp.fix.change",
        "mcp_consent_required",
    ] {
        assert!(journal.contains(expected), "{expected}");
    }
}

#[test]
fn a_listed_tool_runs_and_plan_mode_and_project_rules_still_refuse() {
    let fixture = Fixture::new();
    let Some(config) = fixture.local(json!({"allow": ["change"], "readOnly": ["lookup"]})) else {
        eprintln!("skipped: no python on this host");
        return;
    };

    let model = calls();
    ok(&fixture.jani(
        &model,
        &config,
        &["--print", "go", "--permission-mode", "plan"],
    ));
    let seen = results(&model);
    assert_eq!(seen[0]["status"], "ok", "{}", seen[0]);
    assert_eq!(seen[1]["status"], "denied", "{}", seen[1]);
    assert!(!fixture.changed());

    std::fs::create_dir_all(fixture.repo.join(".jani")).unwrap();
    std::fs::write(
        fixture.repo.join(".jani/settings.json"),
        r#"{"version":1,"permissions":{"deny":["Mcp(fix__change)"]}}"#,
    )
    .unwrap();
    let model = calls();
    ok(&fixture.jani(&model, &config, &["--print", "go"]));
    assert_eq!(results(&model)[1]["status"], "denied");
    assert!(!fixture.changed());

    std::fs::remove_file(fixture.repo.join(".jani/settings.json")).unwrap();
    let model = calls();
    ok(&fixture.jani(&model, &config, &["--print", "go"]));
    assert_eq!(results(&model)[1]["status"], "ok");
    assert!(fixture.changed());
}

#[test]
fn a_configuration_or_program_the_agent_could_edit_is_refused() {
    let fixture = Fixture::new();
    let inside = fixture.repo.join("mcp.json");
    std::fs::write(&inside, r#"{"version":1,"mcpServers":{}}"#).unwrap();
    let model = start(vec![say("done")]);
    let out = fixture.jani(&model, &inside, &["--print", "go"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("inside the worktree"));

    std::fs::write(fixture.repo.join("server.sh"), "#!/bin/sh\n").unwrap();
    let config = fixture.config(json!({"command": fixture.repo.join("server.sh")}));
    let model = start(vec![say("done")]);
    let out = fixture.jani(&model, &config, &["--print", "go"]);
    ok(&out);
    assert!(String::from_utf8_lossy(&out.stderr).contains("inside the worktree"));
}

/// A streamable HTTP server that answers `tools/call` with an event stream.
fn http_server(seen: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut head = String::new();
                    let mut length = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if line.trim_end().is_empty() {
                            break;
                        }
                        let lower = line.to_ascii_lowercase();
                        if let Some(value) = lower.strip_prefix("content-length:") {
                            length = value.trim().parse().unwrap_or(0);
                        }
                        head.push_str(&lower);
                    }
                    let mut body = vec![0u8; length];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let method = request["method"].as_str().unwrap_or("").to_string();
                    seen.lock().unwrap().push(format!("{method}\n{head}"));
                    let id = request["id"].clone();
                    let (kind, text) = match method.as_str() {
                        "initialize" => (
                            "application/json",
                            json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-06-18"}}).to_string(),
                        ),
                        "tools/list" => (
                            "application/json",
                            json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"lookup","inputSchema":{"type":"object"}}]}}).to_string(),
                        ),
                        "tools/call" => (
                            "text/event-stream",
                            format!(
                                "event: message\ndata: {}\n\nevent: message\ndata: {}\n\n",
                                json!({"jsonrpc":"2.0","method":"notifications/progress","params":{}}),
                                json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"from afar"}]}}),
                            ),
                        ),
                        _ => ("", String::new()),
                    };
                    let status = if kind.is_empty() {
                        "202 Accepted"
                    } else {
                        "200 OK"
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\nmcp-session-id: s-1\r\ncontent-length: {}\r\n\r\n{text}",
                        text.len()
                    );
                    if stream.write_all(reply.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    format!("http://{address}/mcp")
}

#[test]
fn a_server_over_http_is_called_with_its_session_and_token() {
    let fixture = Fixture::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let config = fixture.config(json!({
        "url": http_server(seen.clone()),
        "bearerTokenEnv": "FIXTURE_HTTP_TOKEN",
        "readOnly": ["lookup"],
    }));
    let model = start(vec![tool(1, "mcp__fix__lookup", json!({})), say("done")]);
    let out = fixture.jani(&model, &config, &["--print", "go"]);
    ok(&out);
    let result = &results(&model)[0];
    assert_eq!(result["data"]["content"], "from afar", "{result}");
    let requests = seen.lock().unwrap();
    assert!(requests[0].contains("authorization: bearer remote-token"));
    let call = requests
        .iter()
        .find(|r| r.starts_with("tools/call"))
        .unwrap();
    assert!(call.contains("mcp-session-id: s-1"), "{call}");

    // The model credential is never offered as a server token.
    drop(requests);
    let config = fixture
        .config(json!({"url": "https://example.invalid/mcp", "bearerTokenEnv": "JANI_API_KEY"}));
    let model = start(vec![say("done")]);
    let out = fixture.jani(&model, &config, &["--print", "go"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("model provider credential"));
}
