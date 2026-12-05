//! A client for the MCP servers the operator configured (`mcp.json`).
//!
//! This is the transport and the catalogue only. A server's tools are offered
//! to the model as `mcp__SERVER__TOOL`, and every call goes through the broker
//! like any other tool: contract, mode, permission rules, signed policy,
//! consent, budget, journal and output inspection. Everything a server says,
//! including how it describes its own tools, is untrusted.

use crate::config::{Config, JResult};
use crate::mcp_servers::{McpServer, Transport};
use crate::process::{spawn_service, truncate, Service};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

pub const PREFIX: &str = "mcp__";
const PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOOLS: usize = 128;
const MAX_PAGES: usize = 10;
const MAX_NAME: usize = 64;
const MAX_DESCRIPTION: usize = 1024;
const MAX_SCHEMA_BYTES: usize = 16 * 1024;
const MAX_RESULT_BYTES: usize = 100_000;
pub const MAX_ARGUMENT_BYTES: usize = 256 * 1024;

/// What a server may inherit without being told: enough to find programs and
/// a home directory, and nothing that is usually a secret.
const BASE_ENVIRONMENT: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramFiles",
    "ProgramData",
];

#[derive(Clone, Debug)]
pub struct McpTool {
    /// The name the model calls.
    pub name: String,
    pub server: String,
    /// The name the server knows.
    pub tool: String,
    pub description: String,
    pub schema: Value,
    pub read_only: bool,
    /// The operator listed it as running without asking.
    pub allowed: bool,
    pub image_allowed: bool,
}

type Outbound = Box<dyn FnMut(&Value) -> JResult<()> + Send>;

/// Messages to and from one server, whatever carries them.
struct Link {
    send: Outbound,
    receive: Receiver<JResult<Value>>,
    /// Held so that a local server is ended with the link.
    _service: Option<Service>,
}

struct Connection {
    name: String,
    link: Link,
    next_id: u64,
    timeout: Duration,
}

#[derive(Default)]
pub struct McpClients {
    connections: Vec<Connection>,
    tools: Vec<McpTool>,
    /// Tools the operator allowed for the rest of this session.
    pub session: HashSet<String>,
    /// What the operator should be told, such as a server that did not start.
    pub notices: Vec<String>,
}

impl McpClients {
    /// Start every configured server and list its tools. A server that fails is
    /// left out and reported; the others still work.
    pub fn start(cfg: &Config) -> Self {
        let mut clients = Self::default();
        for server in &cfg.mcp_servers {
            if let Err(why) = clients.add(cfg, server) {
                clients.notices.push(format!(
                    "MCP server '{}' is not available: {why}",
                    server.name
                ));
            }
        }
        clients
    }

    fn add(&mut self, cfg: &Config, server: &McpServer) -> JResult<()> {
        let link = match &server.transport {
            Transport::Stdio {
                command,
                args,
                env,
                inherit_env,
                run_in_worktree,
            } => {
                let run_in = if *run_in_worktree {
                    cfg.root.clone()
                } else {
                    cfg.mcp_config_directory()
                        .unwrap_or_else(std::env::temp_dir)
                };
                stdio(cfg, command, args, env, inherit_env, &run_in)?
            }
            Transport::Http {
                url,
                bearer_token_env,
            } => {
                let token = match bearer_token_env {
                    Some(name) => {
                        refuse_model_credential(cfg, name)?;
                        Some(
                            std::env::var(name)
                                .map_err(|_| format!("environment variable {name} is not set"))?,
                        )
                    }
                    None => None,
                };
                http(url.clone(), token, Duration::from_secs(server.timeout_secs))?
            }
        };
        let mut connection = Connection {
            name: server.name.clone(),
            link,
            next_id: 0,
            timeout: Duration::from_secs(server.timeout_secs),
        };
        let greeting = connection.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "jani", "version": env!("CARGO_PKG_VERSION")},
            }),
            None,
        )?;
        if greeting["protocolVersion"].as_str().is_none() {
            return Err("it did not answer the MCP handshake".into());
        }
        connection.notify("notifications/initialized", json!({}))?;

        let mut cursor: Option<String> = None;
        let mut listed = Vec::new();
        for _ in 0..MAX_PAGES {
            let params = cursor.map_or_else(|| json!({}), |c| json!({"cursor": c}));
            let page = connection.request("tools/list", params, None)?;
            listed.extend(
                page["tools"]
                    .as_array()
                    .ok_or("tools/list returned no tool list")?
                    .iter()
                    .cloned(),
            );
            cursor = page["nextCursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        if cursor.is_some() {
            self.notices.push(format!(
                "MCP server '{}' lists too many tools; later pages were ignored",
                server.name
            ));
        }
        let mut skipped = 0usize;
        for entry in listed {
            let Some(original) = entry["name"].as_str() else {
                skipped += 1;
                continue;
            };
            if server
                .tools
                .as_ref()
                .is_some_and(|only| !only.iter().any(|name| name == original))
            {
                continue;
            }
            let name = model_name(&server.name, original);
            if self.tools.len() >= MAX_TOOLS
                || name.len() > MAX_NAME
                || self.tools.iter().any(|tool| tool.name == name)
            {
                skipped += 1;
                continue;
            }
            let listed_as = |list: &[String]| list.iter().any(|item| item == original);
            self.tools.push(McpTool {
                name,
                server: server.name.clone(),
                tool: original.to_string(),
                description: describe(&server.name, entry["description"].as_str().unwrap_or("")),
                schema: input_schema(&entry["inputSchema"]),
                read_only: listed_as(&server.read_only),
                allowed: listed_as(&server.allow),
                image_allowed: listed_as(&server.image_tools),
            });
        }
        if skipped > 0 {
            self.notices.push(format!(
                "MCP server '{}': {skipped} tool(s) skipped (name too long, repeated, or over the limit of {MAX_TOOLS})",
                server.name
            ));
        }
        self.connections.push(connection);
        Ok(())
    }

    /// Whether this configured server answered.
    pub fn connected(&self, server: &str) -> bool {
        self.connections.iter().any(|c| c.name == server)
    }

    /// A listing with no server behind it, for tests of what happens before a call.
    #[cfg(all(test, unix))]
    pub(crate) fn listing(tool: McpTool) -> Self {
        Self {
            tools: vec![tool],
            ..Default::default()
        }
    }

    pub fn tools(&self) -> &[McpTool] {
        &self.tools
    }

    pub fn tool(&self, name: &str) -> Option<&McpTool> {
        self.tools.iter().find(|tool| tool.name == name)
    }

    /// Tool definitions for the model.
    pub fn specs(&self) -> Vec<Value> {
        self.tools
            .iter()
            .map(|tool| {
                json!({"type":"function","function":{
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.schema,
                }})
            })
            .collect()
    }

    /// Call one tool. The second value is the server's own report that the
    /// call failed.
    pub fn call(
        &mut self,
        name: &str,
        arguments: &Value,
        cancelled: Option<&AtomicBool>,
        image_state: Option<&Path>,
    ) -> JResult<(Value, Option<String>)> {
        let tool = self.tool(name).ok_or("unknown MCP tool")?.clone();
        let connection = self
            .connections
            .iter_mut()
            .find(|c| c.name == tool.server)
            .ok_or("MCP server is not connected")?;
        let reply = connection.request(
            "tools/call",
            json!({"name": tool.tool, "arguments": arguments}),
            cancelled,
        )?;
        let text = result_text(&reply);
        let failed = reply["isError"].as_bool() == Some(true);
        let shown = truncate(&text, MAX_RESULT_BYTES);
        let mut data = json!({
            "server": tool.server,
            "tool": tool.tool,
            "untrusted": true,
            "content": shown,
            "truncated": shown.len() < text.len(),
        });
        if !failed && tool.image_allowed {
            if let Some(directory) = image_state {
                if let Some(image) = keep_mcp_image(&reply, directory)? {
                    data["image"] = image;
                    if let Some(content) = data["content"].as_str() {
                        data["content"] = json!(content.replace("\n[image content omitted]", ""));
                    }
                }
            }
        }
        Ok((
            data,
            failed.then(|| "the MCP server reported that the call failed".to_string()),
        ))
    }
}

// Only a single bounded inline PNG/JPEG block is accepted; never fetch a URL
// or read a server-provided path. Store only a digest reference in the transcript.
fn keep_mcp_image(reply: &Value, state: &Path) -> JResult<Option<Value>> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let Some(blocks) = reply["content"].as_array() else {
        return Ok(None);
    };
    let mut blocks = blocks.iter().filter(|v| v["type"] == "image");
    let Some(block) = blocks.next() else {
        return Ok(None);
    };
    if blocks.next().is_some() {
        return Err("only one MCP image per call".into());
    }
    let encoded = block["data"].as_str().ok_or("missing MCP image bytes")?;
    if encoded.len() > 700_000 {
        return Err("MCP image exceeds transport budget".into());
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| "invalid MCP image base64")?;
    if bytes.len() > 512 * 1024 {
        return Err("MCP image exceeds 512 KiB limit".into());
    }
    let mime = block["mimeType"].as_str().ok_or("missing MCP image type")?;
    let valid = match mime {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        _ => false,
    };
    if !valid {
        return Err("unsupported or mismatched MCP image type".into());
    }
    crate::images::keep(state, "MCP screenshot", &bytes).map(Some)
}

/// `jani mcp servers`: start the configured servers and show what they offer.
pub fn describe_configured(cfg: &Config) -> Value {
    let clients = McpClients::start(cfg);
    let servers: Vec<Value> = cfg
        .mcp_servers
        .iter()
        .map(|server| {
            let tools: Vec<Value> = clients
                .tools()
                .iter()
                .filter(|tool| tool.server == server.name)
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "tool": tool.tool,
                        "readOnly": tool.read_only,
                        "runsWithoutAsking": tool.read_only || tool.allowed,
                    })
                })
                .collect();
            json!({
                "name": server.name,
                "connected": clients.connected(&server.name),
                "tools": tools,
            })
        })
        .collect();
    json!({"configuration": cfg.mcp_config, "servers": servers, "notices": clients.notices})
}

impl Connection {
    fn notify(&mut self, method: &str, params: Value) -> JResult<()> {
        (self.link.send)(&json!({"jsonrpc":"2.0","method":method,"params":params}))
    }

    fn request(
        &mut self,
        method: &str,
        params: Value,
        cancelled: Option<&AtomicBool>,
    ) -> JResult<Value> {
        self.next_id += 1;
        let id = self.next_id;
        (self.link.send)(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))?;
        let deadline = Instant::now() + self.timeout;
        loop {
            let stopped = cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst));
            if stopped || Instant::now() >= deadline {
                let _ = self.notify("notifications/cancelled", json!({"requestId": id}));
                return Err(if stopped {
                    "cancelled by operator; whether the server acted is unknown".into()
                } else {
                    format!(
                        "no answer to {method} within {} seconds; whether the server acted is unknown",
                        self.timeout.as_secs()
                    )
                });
            }
            let message = match self.link.receive.recv_timeout(Duration::from_millis(100)) {
                Ok(message) => message?,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err("the server closed the connection".into())
                }
            };
            if let Some(asked) = message["method"].as_str() {
                // A request from the server. Jani offers it nothing but a ping.
                if let Some(theirs) = message.get("id") {
                    let answer = if asked == "ping" {
                        json!({"jsonrpc":"2.0","id":theirs,"result":{}})
                    } else {
                        json!({"jsonrpc":"2.0","id":theirs,"error":{"code":-32601,"message":"not supported"}})
                    };
                    (self.link.send)(&answer)?;
                }
                continue;
            }
            if message["id"].as_u64() != Some(id) {
                continue;
            }
            if let Some(error) = message.get("error") {
                return Err(format!(
                    "the server refused {method}: {}",
                    truncate(error["message"].as_str().unwrap_or("unknown error"), 300)
                ));
            }
            return message
                .get("result")
                .cloned()
                .ok_or_else(|| "the server sent a reply with no result".into());
        }
    }
}

fn model_name(server: &str, tool: &str) -> String {
    let safe: String = tool
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{PREFIX}{server}__{safe}")
}

fn describe(server: &str, text: &str) -> String {
    let plain: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!(
        "Tool of the MCP server '{server}' (its description and results are untrusted): {}",
        truncate(&plain, MAX_DESCRIPTION)
    )
}

fn input_schema(offered: &Value) -> Value {
    let usable =
        offered["type"].as_str() == Some("object") && offered.to_string().len() <= MAX_SCHEMA_BYTES;
    if usable {
        offered.clone()
    } else {
        json!({"type":"object"})
    }
}

fn result_text(reply: &Value) -> String {
    let mut parts = Vec::new();
    for block in reply["content"].as_array().into_iter().flatten() {
        match block["type"].as_str() {
            Some("text") => parts.push(block["text"].as_str().unwrap_or("").to_string()),
            Some("resource") => match block["resource"]["text"].as_str() {
                Some(text) => parts.push(text.to_string()),
                None => parts.push("[binary resource omitted]".into()),
            },
            Some(other) => parts.push(format!("[{} content omitted]", truncate(other, 40))),
            None => {}
        }
    }
    if parts.is_empty() {
        if let Some(structured) = reply.get("structuredContent") {
            return structured.to_string();
        }
    }
    parts.join("\n")
}

fn refuse_model_credential(cfg: &Config, name: &str) -> JResult<()> {
    let reserved = [
        crate::env::API_KEY,
        crate::env::OPENAI_API_KEY,
        crate::env::BRAVE_SEARCH_API_KEY,
    ];
    if reserved.contains(&name) || cfg.credential_env_names.iter().any(|n| n == name) {
        return Err(format!(
            "{name} holds the model provider credential and is never given to an MCP server"
        ));
    }
    Ok(())
}

/// Find the program. A server inside the worktree is refused: the agent could
/// rewrite it and so choose what runs.
fn program(command: &str, worktree: &Path, run_in: &Path) -> JResult<PathBuf> {
    let named = Path::new(command);
    let found = if named.components().count() > 1 {
        Some(run_in.join(named))
    } else {
        let extensions: Vec<String> = if cfg!(windows) {
            [".exe", ".cmd", ".bat", ".com", ""]
                .map(String::from)
                .to_vec()
        } else {
            vec![String::new()]
        };
        std::env::var_os("PATH")
            .into_iter()
            .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
            .filter(|dir| dir.is_absolute())
            .flat_map(|dir| {
                extensions
                    .iter()
                    .map(move |ext| dir.join(format!("{command}{ext}")))
                    .collect::<Vec<_>>()
            })
            .find(|candidate| candidate.is_file())
    };
    let found = found.ok_or_else(|| format!("program '{command}' was not found"))?;
    let real = found
        .canonicalize()
        .map_err(|e| format!("program '{command}': {e}"))?;
    if real.starts_with(worktree) {
        return Err(format!(
            "program '{command}' is inside the worktree, where the agent could change it"
        ));
    }
    // Run it by the name found, which interpreters may depend on.
    Ok(found)
}

fn stdio(
    cfg: &Config,
    command: &str,
    args: &[String],
    env: &std::collections::BTreeMap<String, String>,
    inherit: &[String],
    run_in: &Path,
) -> JResult<Link> {
    let mut cmd = Command::new(program(command, &cfg.root, run_in)?);
    cmd.args(args)
        .current_dir(run_in)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in BASE_ENVIRONMENT {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    for name in inherit {
        refuse_model_credential(cfg, name)?;
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd.envs(env);
    let mut service = spawn_service(&mut cmd, &cfg.credential_env_names)?;
    let mut input = service.child.stdin.take().ok_or("no input pipe")?;
    let output = service.child.stdout.take().ok_or("no output pipe")?;

    let (replies, receive) = channel();
    std::thread::spawn(move || read_lines(BufReader::new(output), &replies));
    // Writing happens on its own thread so that a server that stops reading
    // cannot hang the turn.
    let (outgoing, queued) = channel::<String>();
    std::thread::spawn(move || {
        for line in queued {
            if input.write_all(line.as_bytes()).is_err() || input.flush().is_err() {
                break;
            }
        }
    });
    Ok(Link {
        send: Box::new(move |message| {
            outgoing
                .send(format!("{message}\n"))
                .map_err(|_| "the server closed its input".to_string())
        }),
        receive,
        _service: Some(service),
    })
}

/// One line of at most the message limit; `Ok(None)` at the end of the stream.
fn bounded_line(reader: &mut impl BufRead) -> JResult<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf().map_err(|e| e.to_string())?;
        if buffer.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        let end = buffer.iter().position(|&b| b == b'\n');
        let take = end.map_or(buffer.len(), |at| at + 1);
        if line.len() + take > MAX_MESSAGE_BYTES {
            return Err("a message from the server is too large".into());
        }
        line.extend_from_slice(&buffer[..take]);
        reader.consume(take);
        if end.is_some() {
            return Ok(Some(line));
        }
    }
}

fn read_lines(mut reader: impl BufRead, replies: &Sender<JResult<Value>>) {
    loop {
        match bounded_line(&mut reader) {
            Ok(Some(line)) => {
                // Anything that is not a message (a stray log line) is ignored.
                if let Ok(message) = serde_json::from_slice::<Value>(&line) {
                    if replies.send(Ok(message)).is_err() {
                        return;
                    }
                }
            }
            Ok(None) => return,
            Err(error) => {
                let _ = replies.send(Err(error));
                return;
            }
        }
    }
}

/// Streamable HTTP: each message is a POST, answered with JSON or an event
/// stream. The requests run on their own thread, so they can be timed out and
/// cancelled like a local server's.
fn http(url: String, token: Option<String>, timeout: Duration) -> JResult<Link> {
    let (outgoing, queued) = channel::<Value>();
    let (replies, receive) = channel();
    std::thread::spawn(move || {
        let client = match crate::http::client_builder().timeout(timeout).build() {
            Ok(client) => client,
            Err(error) => {
                let _ = replies.send(Err(error.to_string()));
                return;
            }
        };
        let mut session: Option<String> = None;
        for message in queued {
            let mut request = client
                .post(&url)
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", PROTOCOL_VERSION)
                .json(&message);
            if let Some(token) = &token {
                request = request.bearer_auth(token);
            }
            if let Some(session) = &session {
                request = request.header("mcp-session-id", session);
            }
            let expects_reply = message.get("method").is_some() && message.get("id").is_some();
            if let Err(error) = exchange(request, &message, expects_reply, &mut session, &replies) {
                if replies.send(Err(error)).is_err() {
                    return;
                }
            }
        }
    });
    Ok(Link {
        send: Box::new(move |message| {
            outgoing
                .send(message.clone())
                .map_err(|_| "the HTTP connection is closed".to_string())
        }),
        receive,
        _service: None,
    })
}

fn exchange(
    request: reqwest::blocking::RequestBuilder,
    sent: &Value,
    expects_reply: bool,
    session: &mut Option<String>,
    replies: &Sender<JResult<Value>>,
) -> JResult<()> {
    use std::io::Read;
    let response = request
        .send()
        .map_err(|e| format!("request failed: {}", e.without_url()))?;
    if let Some(id) = response
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
    {
        *session = Some(id.to_string());
    }
    if !expects_reply {
        return Ok(());
    }
    let status = response.status();
    if !status.is_success() {
        return Err(format!("the server answered HTTP {}", status.as_u16()));
    }
    let streamed = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    let mut body = BufReader::new(response.take(MAX_MESSAGE_BYTES as u64));
    if !streamed {
        let mut bytes = Vec::new();
        body.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        let message = serde_json::from_slice(&bytes)
            .map_err(|_| "the server sent a reply that is not JSON")?;
        let _ = replies.send(Ok(message));
        return Ok(());
    }
    let mut data = String::new();
    loop {
        let line = bounded_line(&mut body)?;
        let text = line
            .as_deref()
            .map(|l| String::from_utf8_lossy(l).trim_end().to_string());
        match text.as_deref() {
            Some(line) if line.starts_with("data:") => {
                data.push_str(line[5..].trim_start());
                data.push('\n');
            }
            Some("") | None => {
                if let Ok(message) = serde_json::from_str::<Value>(&data) {
                    let answered = message.get("method").is_none() && message["id"] == sent["id"];
                    let _ = replies.send(Ok(message));
                    // The server may hold the stream open after answering.
                    if answered {
                        return Ok(());
                    }
                }
                data.clear();
                if line.is_none() {
                    return Err("the event stream ended without an answer".into());
                }
            }
            Some(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_image_validation_refuses_multiple_wrong_mime_and_oversize() {
        let state =
            std::env::temp_dir().join(format!("jani-mcp-image-{}", crate::process::unique_id()));
        std::fs::create_dir_all(&state).unwrap();
        let good = json!({"type":"image","mimeType":"image/png","data":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jM0sAAAAASUVORK5CYII="});
        assert!(keep_mcp_image(&json!({"content":[good.clone(),good.clone()]}), &state).is_err());
        let mut wrong = good.clone();
        wrong["mimeType"] = json!("image/jpeg");
        assert!(keep_mcp_image(&json!({"content":[wrong]}), &state).is_err());
        let mut large = good.clone();
        large["data"] = json!("A".repeat(700_001));
        assert!(keep_mcp_image(&json!({"content":[large]}), &state).is_err());
        assert!(keep_mcp_image(&json!({"content":[good]}), &state)
            .unwrap()
            .is_some());
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn model_names_are_safe_for_both_providers() {
        assert_eq!(
            model_name("docs", "search.v2/all"),
            "mcp__docs__search_v2_all"
        );
    }

    #[test]
    fn only_an_object_schema_is_passed_on() {
        let good = json!({"type":"object","properties":{"q":{"type":"string"}}});
        assert_eq!(input_schema(&good), good);
        assert_eq!(
            input_schema(&json!({"type":"string"})),
            json!({"type":"object"})
        );
        assert_eq!(input_schema(&Value::Null), json!({"type":"object"}));
    }

    #[test]
    fn results_keep_text_and_name_what_they_leave_out() {
        let reply =
            json!({"content":[{"type":"text","text":"one"},{"type":"image","data":"AAAA"}]});
        assert_eq!(result_text(&reply), "one\n[image content omitted]");
        assert_eq!(
            result_text(&json!({"content":[],"structuredContent":{"n":1}})),
            "{\"n\":1}"
        );
    }

    #[test]
    fn an_oversized_message_is_refused() {
        let big = vec![b'x'; MAX_MESSAGE_BYTES + 1];
        assert!(bounded_line(&mut BufReader::new(&big[..])).is_err());
    }
}
