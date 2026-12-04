//! MCP servers the operator configured.
//!
//! A local server is a program that Jani starts, so naming one is the same as
//! granting it the operator's own authority. The list therefore comes from a
//! file outside the worktree (`mcp.json` beside the user settings, or
//! `--mcp-config`), never from a project's settings: a cloned repository cannot
//! add a server, and the agent cannot edit the list.

use crate::config::JResult;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

const VERSION: u32 = 1;
const MAX_BYTES: u64 = 64 * 1024;
const MAX_SERVERS: usize = 16;
const MAX_NAME: usize = 24;
pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
const MAX_TIMEOUT_SECS: u64 = 600;
pub const FILE_NAME: &str = "mcp.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    /// A program speaking JSON-RPC on its standard input and output.
    Stdio {
        command: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        inherit_env: Vec<String>,
        /// Start it in the worktree. By default it starts beside the
        /// configuration, so that it does not load code the agent can edit.
        run_in_worktree: bool,
    },
    /// A streamable HTTP endpoint.
    Http {
        url: String,
        bearer_token_env: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpServer {
    pub name: String,
    pub transport: Transport,
    /// Expose only these tools; `None` exposes all the server lists.
    pub tools: Option<Vec<String>>,
    /// Tools that run without asking.
    pub allow: Vec<String>,
    /// Tools the operator vouches only read. They run without asking and are
    /// available in Plan mode. A server's own description of itself is not
    /// believed.
    pub read_only: Vec<String>,
    /// Local operator-approved tools whose image blocks may reach a vision model.
    pub image_tools: Vec<String>,
    pub timeout_secs: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct File {
    version: u32,
    #[serde(default)]
    mcp_servers: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Entry {
    command: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    inherit_env: Vec<String>,
    #[serde(default)]
    run_in_worktree: bool,
    url: Option<String>,
    bearer_token_env: Option<String>,
    tools: Option<Vec<String>>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    read_only: Vec<String>,
    #[serde(default)]
    image_tools: Vec<String>,
    timeout_seconds: Option<u64>,
    #[serde(default)]
    disabled: bool,
}

pub fn load(path: &Path) -> JResult<Vec<McpServer>> {
    let fail = |why: String| format!("MCP configuration {}: {why}", path.display());
    let meta = std::fs::metadata(path).map_err(|e| fail(e.to_string()))?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        return Err(fail(format!(
            "must be a regular file of at most {MAX_BYTES} bytes"
        )));
    }
    let text = std::fs::read_to_string(path).map_err(|e| fail(e.to_string()))?;
    parse(&text).map_err(fail)
}

fn parse(text: &str) -> JResult<Vec<McpServer>> {
    // A parse error may quote the file, which can hold tokens in `env`.
    let file: File = serde_json::from_str(text).map_err(|e| {
        format!(
            "invalid JSON or unknown field at line {} column {}",
            e.line(),
            e.column()
        )
    })?;
    if file.version != VERSION {
        return Err(format!(
            "unsupported version {}; expected {VERSION}",
            file.version
        ));
    }
    if file.mcp_servers.len() > MAX_SERVERS {
        return Err(format!("more than {MAX_SERVERS} servers"));
    }
    let mut servers = Vec::new();
    for (name, entry) in file.mcp_servers {
        let server = server(&name, entry).map_err(|why| format!("server '{name}': {why}"))?;
        servers.extend(server);
    }
    Ok(servers)
}

fn server(name: &str, entry: Entry) -> JResult<Option<McpServer>> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!(
            "a name is 1..{MAX_NAME} letters, digits or hyphens"
        ));
    }
    let clean = |text: &str| !text.contains('\0');
    let transport = match (entry.command, entry.url) {
        (Some(command), None) => {
            if command.trim().is_empty() || !clean(&command) {
                return Err("command is empty or invalid".into());
            }
            if entry.bearer_token_env.is_some() {
                return Err("bearerTokenEnv applies to a url server".into());
            }
            if !entry.args.iter().all(|a| clean(a)) {
                return Err("an argument contains a null byte".into());
            }
            for key in entry.env.keys().chain(&entry.inherit_env) {
                environment_name(key)?;
            }
            if !entry.env.values().all(|v| clean(v)) {
                return Err("an environment value contains a null byte".into());
            }
            Transport::Stdio {
                command,
                args: entry.args,
                env: entry.env,
                inherit_env: entry.inherit_env,
                run_in_worktree: entry.run_in_worktree,
            }
        }
        (None, Some(url)) => {
            if !entry.args.is_empty()
                || !entry.env.is_empty()
                || !entry.inherit_env.is_empty()
                || entry.run_in_worktree
            {
                return Err(
                    "args, env, inheritEnv and runInWorktree apply to a command server".into(),
                );
            }
            let authority = crate::net::url_authority(&url);
            let secure = url.starts_with("https://")
                || (url.starts_with("http://") && crate::net::is_loopback_authority(authority));
            if !secure || crate::net::authority_host(authority).is_empty() {
                return Err(
                    "url must be https, or http on this machine, without credentials".into(),
                );
            }
            if let Some(key) = entry.bearer_token_env.as_deref() {
                environment_name(key)?;
            }
            Transport::Http {
                url,
                bearer_token_env: entry.bearer_token_env,
            }
        }
        _ => return Err("give exactly one of command or url".into()),
    };
    if !entry.image_tools.is_empty() && !matches!(transport, Transport::Stdio { .. }) {
        return Err(
            "imageTools is only available to explicitly configured local stdio servers".into(),
        );
    }
    if entry.image_tools.iter().any(|name| {
        name.is_empty()
            || name.len() > 64
            || entry
                .tools
                .as_ref()
                .is_some_and(|only| !only.contains(name))
    }) {
        return Err("imageTools must name exposed tools".into());
    }
    let timeout_secs = entry.timeout_seconds.unwrap_or(DEFAULT_TIMEOUT_SECS);
    if !(1..=MAX_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(format!("timeoutSeconds must be 1..{MAX_TIMEOUT_SECS}"));
    }
    if entry.disabled {
        return Ok(None);
    }
    Ok(Some(McpServer {
        name: name.into(),
        transport,
        tools: entry.tools,
        allow: entry.allow,
        read_only: entry.read_only,
        image_tools: entry.image_tools,
        timeout_secs,
    }))
}

fn environment_name(name: &str) -> JResult<()> {
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if valid {
        Ok(())
    } else {
        Err("an environment variable name is invalid".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_tools_require_explicit_local_stdio_exposure() {
        let servers = parse(r#"{"version":1,"mcpServers":{"local":{"command":"fixture","tools":["capture"],"imageTools":["capture"]}}}"#).unwrap();
        assert_eq!(servers[0].image_tools, ["capture"]);
        assert!(parse(r#"{"version":1,"mcpServers":{"remote":{"url":"https://example.com/mcp","imageTools":["capture"]}}}"#).is_err());
        assert!(parse(r#"{"version":1,"mcpServers":{"local":{"command":"fixture","tools":["read"],"imageTools":["capture"]}}}"#).is_err());
    }

    #[test]
    fn the_documented_example_loads() {
        let servers = parse(include_str!("../../../docs/schemas/mcp.example.json")).unwrap();
        assert_eq!(servers.len(), 2);
    }

    #[test]
    fn both_transports_parse_and_disabled_servers_are_dropped() {
        let servers = parse(
            r#"{"version":1,"mcpServers":{
                "files":{"command":"files-server","args":["--root","."],"readOnly":["read"]},
                "docs":{"url":"https://example.com/mcp","bearerTokenEnv":"DOCS_TOKEN"},
                "local":{"url":"http://127.0.0.1:9000/mcp"},
                "off":{"command":"x","disabled":true}}}"#,
        )
        .unwrap();
        assert_eq!(
            servers.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["docs", "files", "local"]
        );
        assert_eq!(servers[1].read_only, ["read"]);
    }

    #[test]
    fn unsafe_or_ambiguous_entries_are_refused() {
        for entry in [
            r#"{"url":"http://example.com/mcp"}"#,
            r#"{"url":"https://user:pass@example.com/mcp"}"#,
            r#"{"command":"x","url":"https://example.com"}"#,
            r#"{}"#,
            r#"{"command":"x","inheritEnv":["A=B"]}"#,
            r#"{"url":"https://example.com","env":{"A":"b"}}"#,
            r#"{"command":"x","surprise":true}"#,
            r#"{"command":"x","timeoutSeconds":0}"#,
        ] {
            let text = format!(r#"{{"version":1,"mcpServers":{{"s":{entry}}}}}"#);
            assert!(parse(&text).is_err(), "{entry}");
        }
        assert!(parse(r#"{"version":1,"mcpServers":{"a_b":{"command":"x"}}}"#).is_err());
        // A parse error does not repeat what the file holds.
        let error =
            parse(r#"{"version":1,"mcpServers":{"s":{"env":{"T":"sekrit"},"zz":1}}}"#).unwrap_err();
        assert!(!error.contains("sekrit"), "{error}");
    }
}
