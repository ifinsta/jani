//! `jani ui`: a local web workspace over the same state the CLI reads.
//!
//! Trust boundary. The server binds loopback only, rejects any request whose
//! `Host` is not the exact loopback origin it printed (DNS rebinding), and
//! requires a per-process random token in `X-Jani-Token` for every `/api/`
//! call. The token is printed in the URL fragment so it never reaches a server
//! log or a `Referer`. Mutating calls additionally require a JSON content type
//! and, when an `Origin` is present, the same origin. The page is served with a
//! nonce-based CSP and no third-party hosts.
//!
//! Authority is the authority of the `jani ui` process: scopes are frozen at
//! startup exactly as in the terminal session, and approvals are decided with
//! the same verified-identity path as `jani approvals decide`. The browser can
//! never widen what the process was started with.

use crate::agent::{Agent, TurnEvent};
use crate::config::{Config, JResult};
use crate::goal::saved::Saved;
use crate::interrupted::Interruption;
use crate::policy::PolicyEngine;
use crate::repl::{execute_command, Flow};
use crate::skills::Catalog;
use crate::{approvals, budget, evidence, identity, journal, recovery};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{BufReader, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::mpsc;

mod canvas;
mod conversation;
mod title;
mod views;
mod worktrees;

const INDEX_HTML: &str = include_str!("ui/index.html");
const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_LINE: usize = 8 * 1024;
const DEFAULT_MAX_CONNECTIONS: usize = 32;

fn connection_limit() -> JResult<usize> {
    match std::env::var("JANI_UI_MAX_CONNECTIONS") {
        Ok(value) => value
            .parse::<usize>()
            .ok()
            .filter(|count| (1..=256).contains(count))
            .ok_or_else(|| "JANI_UI_MAX_CONNECTIONS must be in 1..=256".into()),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_MAX_CONNECTIONS),
        Err(error) => Err(error.to_string()),
    }
}
const TRANSCRIPT_CAP: usize = 2000;

/// One cooperative connection: loopback TCP or an owner-only Unix socket.
trait AsyncConn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncConn for T {}
type Conn = Box<dyn AsyncConn>;

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listener {
    async fn accept(&self) -> std::io::Result<Conn> {
        match self {
            Listener::Tcp(l) => l.accept().await.map(|(s, _)| Box::new(s) as Conn),
            #[cfg(unix)]
            Listener::Unix(l) => l.accept().await.map(|(s, _)| Box::new(s) as Conn),
        }
    }
}

/// Bind the Unix socket owner-only. A stale socket from a crashed run is
/// replaced; anything else at that path is refused rather than deleted.
#[cfg(unix)]
fn bind_unix(path: &std::path::Path) -> JResult<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(format!("{} exists and is not a socket", path.display()));
        }
        std::fs::remove_file(path).map_err(|e| format!("cannot replace stale socket: {e}"))?;
    }
    let listener =
        UnixListener::bind(path).map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot restrict {}: {e}", path.display()))?;
    Ok(listener)
}

enum Job {
    Line(String),
    Resume {
        task_id: String,
        prompt: String,
    },
    ResumeGoal {
        task_id: String,
    },
    DeleteConversation {
        task_id: String,
        reply: tokio::sync::oneshot::Sender<Reply>,
    },
}

#[derive(Default)]
struct Transcript {
    entries: Vec<Value>,
    next: u64,
    busy: bool,
    step: String,
    ended: bool,
    turns: u64,
    model: String,
    reasoning: Option<crate::model::ReasoningProfile>,
    task_id: String,
    fault: Option<String>,
    open_error: Option<Value>,
    history_warning: Option<String>,
    /// Steps that have started and not yet finished.
    live: Vec<Value>,
    /// The latest of what the model is weighing, and of what it is writing.
    musing: String,
    draft: String,
    /// When the work now running was asked for, in Unix seconds.
    since: u64,
    /// Bytes in conversation and the estimated bytes per token.
    memory: Option<(usize, f64)>,
    /// The latest goal and its measured coverage.
    goal: Option<Value>,
}

struct Shared {
    cfg: Config,
    catalog: Catalog,
    token: String,
    nonce: String,
    hosts: Vec<String>,
    transcript: Mutex<Transcript>,
    jobs: Mutex<Option<mpsc::Sender<Job>>>,
    cancel: AtomicBool,
    shutting_down: AtomicBool,
    /// Where the agent asks about commands `--exec smart` cannot classify as safe.
    gate: std::sync::Arc<crate::consent::ConsentGate>,
    /// Journals and applies permission-mode changes from the picker while a turn
    /// owns the agent. Replaced when the session resumes another task.
    mode_audit: Mutex<Option<crate::mode::ModeAudit>>,
    context_tokens: Arc<AtomicUsize>,
    effort: Arc<crate::model::EffortSettings>,
    worktrees: Option<Arc<worktrees::Worktrees>>,
}

impl Shared {
    fn set_mode_audit(&self, audit: crate::mode::ModeAudit) {
        if let Ok(mut slot) = self.mode_audit.lock() {
            *slot = Some(audit);
        }
    }
}

fn random_hex(bytes: usize) -> JResult<String> {
    let mut random = vec![0; bytes];
    getrandom::getrandom(&mut random)
        .map_err(|error| format!("cannot obtain OS entropy: {error}"))?;
    Ok(hex::encode(random))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = a.len() ^ b.len();
    for i in 0..a.len().max(b.len()) {
        diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

pub fn command(cfg: &Config, catalog: &Catalog) -> JResult<()> {
    crate::http::legacy_block_on(command_async(cfg, catalog))
}

async fn command_async(cfg: &Config, catalog: &Catalog) -> JResult<()> {
    let max_connections = connection_limit()?;
    let (listener, hosts, address) = match cfg.ui_unix_socket.as_deref() {
        #[cfg(unix)]
        Some(path) => (
            Listener::Unix(bind_unix(path)?),
            // Nothing is reachable over the network, so the only Host that makes
            // sense is a fixed name the front end sends.
            vec!["localhost".to_string()],
            format!("unix:{}", path.display()),
        ),
        #[cfg(not(unix))]
        Some(_) => return Err("--unix-socket is only supported on Unix".into()),
        None => {
            let tcp = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, cfg.ui_port))
                .await
                .map_err(|e| format!("cannot bind 127.0.0.1:{}: {e}", cfg.ui_port))?;
            let port = tcp.local_addr().map_err(|e| e.to_string())?.port();
            (
                Listener::Tcp(tcp),
                vec![format!("127.0.0.1:{port}"), format!("localhost:{port}")],
                format!("http://127.0.0.1:{port}"),
            )
        }
    };
    let worktrees = (local_controls(cfg) && cfg.ui_unix_socket.is_none())
        .then(|| Arc::new(worktrees::Worktrees::new(cfg, max_connections)));
    let shared = new_workspace(cfg.clone(), catalog.clone(), hosts, worktrees.clone())?;
    {
        // A closed stdout must not take the server down.
        let mut out = std::io::stdout();
        let _ = writeln!(out, "Jani workspace: {address}/#token={}", shared.token);
        let _ = writeln!(
            out,
            "Local only. Authority is frozen at startup (writes: {}, commands: {}; permission mode: {}). Press Ctrl+C to stop.",
            cfg.allow_write,
            cfg.exec_mode.as_str(),
            cfg.live_mode().label()
        );
        if cfg.permission_mode.bypass_available() {
            let _ = writeln!(
                out,
                "WARNING: --dangerously-bypass-permissions is on. Bypass can be chosen in this workspace; it lifts the edit and command limits and stops all prompts. Deny rules, the hard-deny list, protected paths and the audit record still apply."
            );
        }
    }
    let result = serve_workspace(listener, shared, max_connections, tokio::signal::ctrl_c()).await;
    if let Some(worktrees) = worktrees {
        worktrees.stop().await;
    }
    result
}

fn local_controls(cfg: &Config) -> bool {
    !cfg.governed() && std::env::var("JANI_UI_PROXIED").as_deref() != Ok("1")
}

fn new_workspace(
    cfg: Config,
    catalog: Catalog,
    hosts: Vec<String>,
    worktrees: Option<Arc<worktrees::Worktrees>>,
) -> JResult<Arc<Shared>> {
    Ok(Arc::new(Shared {
        context_tokens: Arc::new(AtomicUsize::new(cfg.context_tokens)),
        effort: Arc::default(),
        cfg,
        catalog,
        token: random_hex(24)?,
        nonce: random_hex(12)?,
        hosts,
        transcript: Mutex::new(Transcript::default()),
        jobs: Mutex::new(None),
        cancel: AtomicBool::new(false),
        shutting_down: AtomicBool::new(false),
        gate: Arc::new(crate::consent::ConsentGate::default()),
        mode_audit: Mutex::new(None),
        worktrees,
    }))
}

async fn serve_workspace(
    listener: Listener,
    shared: Arc<Shared>,
    max_connections: usize,
    signal: impl Future<Output = std::io::Result<()>>,
) -> JResult<()> {
    // One supervised async actor owns the session and its mutable ledgers.
    // A busy session rejects extra turns rather than accumulating work.
    let (tx, rx) = mpsc::channel(1);
    *shared.jobs.lock().map_err(|_| "ui state poisoned")? = Some(tx);
    let worker_shared = Arc::clone(&shared);
    let mut worker = tokio::spawn(async move { worker(&worker_shared, rx).await });
    let mut worker_finished = false;

    let slots = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(signal);
    let result = loop {
        tokio::select! {
            signal_result = &mut signal => break signal_result.map_err(|error| error.to_string()),
            worker_result = &mut worker => {
                worker_finished = true;
                break worker_result.map_err(|error| format!("workspace session actor failed: {error}"));
            }
            completed = connections.join_next(), if !connections.is_empty() => {
                if let Some(Err(error)) = completed {
                    eprintln!("jani: workspace connection task failed: {error}");
                }
            }
            accepted = listener.accept() => {
                let mut stream = match accepted {
                    Ok(stream) => stream,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                    // Limit overload response time as well as admitted connections.
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        respond(&mut stream, 503, "text/plain", b"busy", &[]),
                    ).await;
                    continue;
                };
                let shared = Arc::clone(&shared);
                connections.spawn(async move {
                    let _slot = slot;
                    handle(&shared, stream).await;
                });
            }
        }
    };

    // Stop accepting, refuse queued turns, and request cooperative cancellation.
    // Do not abort a synchronous effect or pretend cancellation rolls it back.
    shared.shutting_down.store(true, Ordering::SeqCst);
    shared.cancel.store(true, Ordering::SeqCst);
    shared.gate.cancel();
    if let Ok(mut jobs) = shared.jobs.lock() {
        jobs.take();
    }
    while let Some(completed) = connections.join_next().await {
        if let Err(error) = completed {
            eprintln!("jani: workspace connection task failed: {error}");
        }
    }
    if !worker_finished {
        worker
            .await
            .map_err(|error| format!("workspace session actor failed: {error}"))?;
    }
    result
}

// ---------------------------------------------------------------- session

impl Shared {
    fn push(&self, kind: &str, text: impl Into<String>, extra: Value) {
        let mut entry = Map::new();
        entry.insert("at".into(), json!(crate::types::now_unix()));
        entry.insert("kind".into(), json!(kind));
        entry.insert("text".into(), json!(text.into()));
        if let Value::Object(map) = extra {
            for (key, value) in map {
                entry.insert(key, value);
            }
        }
        let mut entry = Value::Object(entry);
        if conversation::records(kind) && local_controls(&self.cfg) {
            let task_id = self
                .transcript
                .lock()
                .map(|t| t.task_id.clone())
                .unwrap_or_default();
            if !task_id.is_empty() {
                match tokio::task::block_in_place(|| {
                    conversation::append(self, &task_id, entry.clone())
                }) {
                    Ok(position) => entry["historyPosition"] = json!(position.to_string()),
                    Err(error) => {
                        eprintln!("jani: cannot save conversation message: {error}");
                        self.meta(|t| {
                            t.history_warning =
                                Some("A message could not be saved to conversation history.".into())
                        });
                    }
                }
            }
        }
        self.meta(|t| {
            entry["n"] = json!(t.next);
            t.next += 1;
            t.entries.push(entry);
            if t.entries.len() > TRANSCRIPT_CAP {
                let excess = t.entries.len() - TRANSCRIPT_CAP;
                t.entries.drain(..excess);
            }
        });
    }

    fn meta(&self, f: impl FnOnce(&mut Transcript)) {
        if let Ok(mut t) = self.transcript.lock() {
            f(&mut t);
        }
    }
}

async fn worker(shared: &Shared, mut rx: mpsc::Receiver<Job>) {
    let mut agent = match tokio::task::block_in_place(|| Agent::new(&shared.cfg, &shared.catalog)) {
        Ok(agent) => agent,
        Err(error) => {
            shared.meta(|t| t.fault = Some(error.clone()));
            shared.push(
                "error",
                format!("jani: cannot start the session: {error}"),
                json!({}),
            );
            while rx.recv().await.is_some() {
                shared.push(
                    "error",
                    "jani: this session did not start; the read-only views still work.",
                    json!({}),
                );
                shared.meta(|t| t.busy = false);
            }
            return;
        }
    };
    agent.set_consent(shared.gate.clone());
    agent.use_context_tokens(shared.context_tokens.clone());
    agent.use_effort(shared.effort.clone());
    shared.set_mode_audit(agent.mode_audit());
    shared.meta(|t| {
        t.model = agent.model().to_string();
        t.reasoning = agent.reasoning_profile();
        t.task_id = agent.task_id().to_string();
        t.turns = agent.turns();
        t.memory = Some(agent.history_use());
    });
    while let Some(job) = rx.recv().await {
        if shared.shutting_down.load(Ordering::SeqCst) {
            break;
        }
        shared.meta(|t| {
            t.busy = true;
            t.step = "working".into();
        });
        let mut deletion = None;
        match job {
            Job::Line(line) => {
                if let Some(goal) = goal_text(&line) {
                    run_goal(shared, &mut agent, goal).await;
                } else if line.trim() == "/new" && local_controls(&shared.cfg) {
                    match tokio::task::block_in_place(|| {
                        Agent::new_local_task(&shared.cfg, &shared.catalog)
                    }) {
                        Ok(fresh) => replace_conversation(shared, &mut agent, fresh),
                        Err(error) => shared.push("error", format!("jani: {error}"), json!({})),
                    }
                } else if line.starts_with('/') && !line.contains('\n') {
                    shared.push("command", line.clone(), json!({}));
                    // A goal belongs to the conversation it was set in.
                    if line.split_whitespace().next() == Some("/new") {
                        shared.meta(|t| t.goal = None);
                    }
                    match tokio::task::block_in_place(|| {
                        execute_command(&mut agent, &shared.catalog, &line)
                    }) {
                        Ok((Flow::Exit, _)) => {
                            shared.meta(|t| t.ended = true);
                            shared.push(
                                "note",
                                "Session closed. Journal entries are kept. Restart `jani ui` to begin another.",
                                json!({}),
                            );
                        }
                        Ok((_, text)) => shared.push("note", text, json!({})),
                        Err(error) => shared.push("error", format!("jani: {error}"), json!({})),
                    }
                } else {
                    run_prompt(shared, &mut agent, line).await;
                }
            }
            Job::Resume { task_id, prompt } => {
                if take_up(shared, &mut agent, &task_id, prompt.is_empty()) && !prompt.is_empty() {
                    run_prompt(shared, &mut agent, prompt).await;
                }
            }
            Job::ResumeGoal { task_id } => {
                if agent.task_id() == task_id || take_up(shared, &mut agent, &task_id, false) {
                    resume_goal(shared, &mut agent).await;
                }
            }
            Job::DeleteConversation { task_id, reply } => {
                let result = tokio::task::block_in_place(|| {
                    let fresh = if task_id == agent.task_id() {
                        Some(
                            Agent::new_local_task(&shared.cfg, &shared.catalog)
                                .map_err(server_error)?,
                        )
                    } else {
                        None
                    };
                    conversation::update(shared, &task_id, None)?;
                    if let Some(fresh) = fresh {
                        replace_conversation(shared, &mut agent, fresh);
                    }
                    Ok((200, json!({"currentTaskId": agent.task_id()})))
                });
                deletion = Some((reply, result));
            }
        }
        shared.meta(|t| {
            t.busy = false;
            t.step.clear();
            t.model = agent.model().to_string();
            t.reasoning = agent.reasoning_profile();
            t.task_id = agent.task_id().to_string();
            t.turns = agent.turns();
            t.memory = Some(agent.history_use());
        });
        if let Some((reply, result)) = deletion {
            let _ = reply.send(result);
        }
    }
}

fn replace_conversation<'a>(shared: &Shared, agent: &mut Agent<'a>, mut fresh: Agent<'a>) {
    fresh.use_context_tokens(shared.context_tokens.clone());
    fresh.use_effort(shared.effort.clone());
    fresh.set_consent(shared.gate.clone());
    shared.set_mode_audit(fresh.mode_audit());
    *agent = fresh;
    shared.meta(|t| {
        t.entries.clear();
        t.goal = None;
        t.open_error = None;
        t.history_warning = None;
        t.task_id = agent.task_id().to_string();
    });
}

/// Make a saved task the session's conversation. With `offer`, nothing follows
/// at once, so whatever it left unfinished is offered on screen.
fn take_up<'a>(shared: &'a Shared, agent: &mut Agent<'a>, task_id: &str, offer: bool) -> bool {
    shared.meta(|t| t.open_error = None);
    // Asked before resuming, which settles what was left behind.
    let waiting = crate::interrupted::pending_one(&shared.cfg, agent.tenant(), task_id);
    let reopened = tokio::task::block_in_place(|| {
        let (entries, clipped) = conversation::restore(shared, task_id)?;
        let resumed = Agent::resume(&shared.cfg, &shared.catalog, task_id)?;
        Ok::<_, String>((resumed, entries, clipped))
    });
    match reopened {
        Ok((mut resumed, entries, clipped)) => {
            resumed.use_context_tokens(shared.context_tokens.clone());
            resumed.use_effort(shared.effort.clone());
            resumed.set_consent(shared.gate.clone());
            shared.set_mode_audit(resumed.mode_audit());
            *agent = resumed;
            let saved = Saved::load(&shared.cfg, agent.tenant(), task_id);
            let panel = saved.as_ref().map(saved_goal);
            shared.meta(|t| {
                t.model = agent.model().to_string();
                t.reasoning = agent.reasoning_profile();
                if t.task_id != task_id {
                    t.entries = entries
                        .into_iter()
                        .map(|mut entry| {
                            entry["n"] = json!(t.next);
                            t.next += 1;
                            entry
                        })
                        .collect();
                    t.history_warning =
                        clipped.then(|| "Showing the latest 2,000 conversation messages.".into());
                }
                t.goal = panel;
                t.task_id = task_id.to_owned();
            });
            if !offer {
                if let Some(item) = waiting {
                    shared.push(
                        "note",
                        format!(
                            "The previous turn had stopped because {}.",
                            item.cause.why()
                        ),
                        json!({}),
                    );
                }
                return true;
            }
            match (saved.filter(|goal| !goal.reported), waiting) {
                (Some(goal), _) => offer_goal(shared, &goal),
                (None, Some(item)) => shared.push(
                    "stopped",
                    Interruption::Kept(item.cause).notice(),
                    json!({"resume": "turn", "taskId": task_id}),
                ),
                (None, None) => {}
            }
            true
        }
        Err(error) => {
            shared.meta(|t| t.open_error = Some(json!({"taskId":task_id,"message":error})));
            if !offer {
                shared.push(
                    "error",
                    format!("jani: cannot resume task {task_id}: {error}"),
                    json!({}),
                );
            }
            false
        }
    }
}

/// The goal panel for a saved goal.
fn saved_goal(saved: &Saved) -> Value {
    json!({
        "title": saved.goal,
        "read": saved.covered(),
        "total": saved.total,
        "state": if saved.reported { "done" } else { "stopped" },
        "why": (!saved.reported).then(|| saved.reason()),
        "resumable": saved.unfinished(),
    })
}

/// Say what a goal left unfinished, with the way to take it up.
fn offer_goal(shared: &Shared, saved: &Saved) {
    let left = format!("{} of {} files", saved.covered(), saved.total);
    let (label, text) = if saved.reported {
        (
            "Incomplete",
            format!("The report is written, but its notes cover only {left}. Resuming reads the rest and writes the report again."),
        )
    } else {
        let why = match saved.reason() {
            "it was stopped" => "The goal was stopped.".to_owned(),
            why => format!("The goal stopped because {why}."),
        };
        (
            "Stopped",
            format!("{why} Its notes on {left} are saved, and resuming reads only the rest."),
        )
    };
    shared.push(
        "stopped",
        text,
        json!({"resume": "goal", "taskId": saved.task_id, "label": label}),
    );
}

const MUSING_CHARS: usize = 600;
const DRAFT_CHARS: usize = 8000;

fn tail(text: &str, max: usize) -> String {
    let skip = text.chars().count().saturating_sub(max);
    text.chars().skip(skip).collect()
}

/// What the model has said in the current step. It is filed into the transcript
/// as the step moves on, so the line of thought keeps its real order.
#[derive(Default)]
struct Thought {
    reasoning: String,
    said: String,
}

impl Thought {
    fn settle(&mut self, shared: &Shared) {
        let reasoning = std::mem::take(&mut self.reasoning);
        if !reasoning.trim().is_empty() {
            shared.push("think", reasoning.trim().to_string(), json!({}));
        }
        let said = std::mem::take(&mut self.said);
        if !said.trim().is_empty() {
            shared.push("aside", said.trim().to_string(), json!({}));
        }
        shared.meta(|t| {
            t.musing.clear();
            t.draft.clear();
        });
    }
}

async fn run_prompt(shared: &Shared, agent: &mut Agent<'_>, line: String) {
    shared.push("you", line.clone(), json!({}));
    run_turn(shared, agent, &line, false).await;
}

/// `/goal TEXT`: the text, which may be empty. Anything else is not a goal.
fn goal_text(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("/goal")?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(|| rest.trim())
}

fn stopped(shared: &Shared) -> bool {
    shared.cancel.load(Ordering::SeqCst) || shared.shutting_down.load(Ordering::SeqCst)
}

/// `/goal TEXT` starts a goal; `/goal resume` takes up the saved one.
async fn run_goal(shared: &Shared, agent: &mut Agent<'_>, text: &str) {
    if text == "resume" {
        resume_goal(shared, agent).await;
        return;
    }
    if text.is_empty() || text.chars().count() > crate::goal::MAX_GOAL_CHARS {
        shared.push(
            "note",
            format!(
                "Say what the goal is, in up to {} characters. For example: /goal Review the entire project",
                crate::goal::MAX_GOAL_CHARS
            ),
            json!({}),
        );
        return;
    }
    shared.push("you", format!("Goal: {text}"), json!({"goalHead": true}));
    if crate::goal::is_comparison(text) {
        shared.meta(|t| t.goal = None);
        if !shared.cfg.mcp_agent_only {
            if let Err(error) = tokio::task::block_in_place(|| {
                Saved::dismiss(&shared.cfg, agent.tenant(), agent.task_id())
            }) {
                shared.push(
                    "note",
                    format!("The older goal could not be set aside: {error}"),
                    json!({}),
                );
            }
        }
        let can_fetch = !shared.cfg.allow_fetch.is_empty();
        let can_search = crate::fetch::search_key(&shared.cfg).is_some();
        let evidence = if can_search {
            "I’ll search for authoritative sources and check the relevant local files."
        } else if can_fetch {
            "I’ll check the relevant local files and look for authoritative sources on the allowed hosts."
        } else {
            "I’ll check the relevant local files. External sources are unverified in this session unless you supply them."
        };
        shared.push("note", format!("Focused comparison. {evidence}"), json!({}));
        run_turn(
            shared,
            agent,
            &crate::goal::comparison_prompt(text, can_fetch, can_search),
            false,
        )
        .await;
        return;
    }
    let fresh = Saved::new(&shared.cfg, agent.tenant(), agent.task_id(), text);
    cover(shared, agent, text, fresh).await;
}

async fn resume_goal(shared: &Shared, agent: &mut Agent<'_>) {
    let Some(saved) =
        Saved::load(&shared.cfg, agent.tenant(), agent.task_id()).filter(Saved::unfinished)
    else {
        shared.push(
            "note",
            "This conversation has no unfinished goal to resume.",
            json!({}),
        );
        return;
    };
    shared.push(
        "you",
        format!("Resume goal: {}", saved.goal),
        json!({"goalHead": true}),
    );
    let text = saved.goal.clone();
    cover(shared, agent, &text, saved).await;
}

/// Work through every source file no saved note covers, in parts, counting the
/// reads that succeed, then write one report.
async fn cover(shared: &Shared, agent: &mut Agent<'_>, text: &str, mut saved: Saved) {
    // A restricted session leaves nothing behind to resume from.
    let keeping = !shared.cfg.mcp_agent_only;
    let tenant = agent.tenant().to_owned();
    let task = agent.task_id().to_owned();
    let _running = match keeping.then(|| crate::goal::saved::lock(&shared.cfg, &tenant, &task)) {
        Some(Err(error)) => {
            shared.push("error", format!("jani: {error}"), json!({}));
            return;
        }
        held => held.and_then(Result::ok),
    };
    let inventory = match tokio::task::block_in_place(|| crate::goal::inventory(&shared.cfg)) {
        Ok(inventory) => inventory,
        Err(error) => {
            shared.push("error", format!("jani: {error}"), json!({}));
            return;
        }
    };
    if inventory.files.is_empty() {
        shared.push(
            "note",
            "Jani found no source files it may read, so there is nothing to cover.",
            json!({}),
        );
        return;
    }
    let mut coverage = crate::goal::Coverage::new(&inventory.files);
    let resuming = !saved.notes.is_empty();
    let changed = tokio::task::block_in_place(|| saved.restore(&shared.cfg, &mut coverage));
    let unread = coverage.unread(&inventory.files);
    let mut parts = crate::goal::parts(&unread);
    let planned = parts.len();
    parts.truncate(crate::goal::MAX_PARTS);
    let total = parts.len();
    let mut plan = if resuming {
        let mut plan = format!(
            "Saved notes cover {} of {} source files; {} are left to read.",
            coverage.counts().0,
            inventory.files.len(),
            unread.len()
        );
        if !changed.is_empty() {
            plan.push_str(&format!(
                " {} changed or went since they were read.",
                changed.len()
            ));
        }
        if total == 0 {
            plan.push_str(" Jani writes the report from the saved notes.");
        } else {
            plan.push_str(&format!(
                " {total} sections remain before the final synthesis."
            ));
        }
        plan
    } else {
        format!(
            "Review map: {} source files across {total} sections. Each section leaves a short evidence note for the final synthesis.",
            inventory.files.len()
        )
    };
    if planned > total {
        plan.push_str(&format!(
            " The remaining files need {planned} sections. This run covers up to {total}; the coverage report lists the rest as unread."
        ));
    }
    shared.push("note", plan, json!({}));
    let mut findings = saved.notes.clone();
    let base_context = local_controls(&shared.cfg).then(|| agent.goal_context());
    saved.total = inventory.files.len();
    saved.reported = false;
    saved.why = None;
    let store = |saved: &mut Saved| {
        if !keeping {
            return false;
        }
        if let Err(error) = tokio::task::block_in_place(|| saved.save(&shared.cfg)) {
            shared.push(
                "note",
                format!("jani: the goal's progress could not be saved: {error}"),
                json!({}),
            );
            return false;
        }
        true
    };
    store(&mut saved);
    let progress = |coverage: &crate::goal::Coverage, part: usize, state: &str| {
        let (read, files) = coverage.counts();
        shared.meta(|t| {
            t.goal = Some(json!({"title": text, "read": read, "total": files,
                "part": part, "parts": total, "state": state}));
        });
    };
    let mut failures = 0;
    let mut trouble = None;
    for (i, files) in parts.iter().enumerate() {
        if stopped(shared) || failures >= 2 {
            break;
        }
        progress(&coverage, i + 1, "reading");
        let section = format!(
            "Section {} of {total} · {}",
            i + 1,
            crate::goal::section_title(files)
        );
        shared.push("goal", section.clone(), json!({"goalSection":true}));
        let notes_start = findings.len();
        let mut notes_saved = false;
        let mut prompt = crate::goal::part_prompt(text, i + 1, total, files);
        // One second chance for whatever was skipped.
        for _ in 0..2 {
            let outcome = run_turn(shared, agent, &prompt, true).await;
            let Some((answer, reads)) = outcome else {
                failures += 1;
                trouble = agent.interruption();
                break;
            };
            failures = 0;
            let covered: Vec<String> = reads.iter().filter_map(|path| coverage.saw(path)).collect();
            let note = crate::goal::section_note(&answer);
            let earlier = saved.notes.len();
            saved.keep(&shared.cfg, &covered, &note);
            if let Some(note) = saved.notes.get(earlier) {
                findings.push(note.clone());
            }
            notes_saved = store(&mut saved);
            progress(&coverage, i + 1, "reading");
            let missed = coverage.unread(files);
            if missed.is_empty() || stopped(shared) {
                break;
            }
            prompt = crate::goal::retry_prompt(text, i + 1, &missed);
        }
        let read = files.len() - coverage.unread(files).len();
        let notes = crate::goal::section_note(&findings[notes_start..].join("\n\n"));
        let status = if failures > 0 || notes.is_empty() {
            "Needs review"
        } else if read < files.len() {
            "Partial"
        } else {
            "Done"
        };
        shared.push(
            "section-end",
            notes.clone(),
            json!({"read":read,"total":files.len(),"status":status}),
        );
        if let Some(base) = base_context
            .as_deref()
            .filter(|_| notes_saved && failures == 0 && !notes.is_empty())
        {
            tokio::task::block_in_place(|| agent.compact_goal_section(base, &section, &notes));
        }
    }
    let mut finished = false;
    if !stopped(shared) && failures < 2 && !findings.is_empty() {
        progress(&coverage, total, "writing");
        shared.push("goal", "Writing the consolidated report", json!({}));
        let prompt = crate::goal::closing_prompt(text, &findings, &changed);
        finished = run_turn(shared, agent, &prompt, true).await.is_some();
        if !finished {
            trouble = agent.interruption();
        }
    }
    let why = (!finished).then(|| match trouble {
        _ if stopped(shared) => "it was stopped".to_owned(),
        Some(Interruption::Kept(cause)) => cause.why().to_owned(),
        _ => "a request in it could not be completed".to_owned(),
    });
    saved.reported = finished;
    saved.why = why.clone();
    store(&mut saved);
    progress(&coverage, total, if finished { "done" } else { "stopped" });
    let resumable = keeping && saved.unfinished();
    shared.meta(|t| {
        if let Some(goal) = t.goal.as_mut() {
            goal["why"] = json!(why);
            goal["resumable"] = json!(resumable);
        }
    });
    let mut report = coverage.report(&inventory);
    if !finished {
        report.intro = Some("The goal stopped before its final report.");
    }
    shared.push("coverage", report.to_string(), json!({"coverage":report}));
    if resumable {
        offer_goal(shared, &saved);
    }
}

/// Run one model turn into the transcript. On success: the answer, and the paths
/// of the reads that worked. A failed turn reports neither: what it keeps of
/// itself is the agent's business, and nothing in it counts as covered.
async fn run_turn(
    shared: &Shared,
    agent: &mut Agent<'_>,
    line: &str,
    in_goal: bool,
) -> Option<(String, Vec<String>)> {
    let mut reads = Vec::new();
    // The admission path resets cancellation before queueing, not here. A
    // cancel arriving while the worker starts must not be lost.
    if shared.shutting_down.load(Ordering::SeqCst) {
        shared.cancel.store(true, Ordering::SeqCst);
        shared.gate.cancel();
        return None;
    }
    let mut thought = Thought::default();
    let result = agent
        .run_turn_events_async(
            line,
            &mut |event| match event {
                TurnEvent::Step { step, max_steps } => {
                    thought.settle(shared);
                    shared.meta(|t| {
                        t.step = format!("step {step} of {max_steps}");
                        t.live.clear();
                    });
                }
                TurnEvent::ToolStarted { name, activity } => {
                    thought.settle(shared);
                    shared.meta(|t| {
                        t.step = activity.clone();
                        t.live.push(json!({
                            "name": name,
                            "activity": activity,
                            "since": crate::types::now_unix(),
                        }));
                    });
                }
                TurnEvent::ToolFinished {
                    name,
                    activity,
                    ok,
                    duration_ms,
                    insight,
                } => {
                    shared.meta(|t| {
                        if let Some(at) = t.live.iter().position(|l| l["name"] == name.as_str()) {
                            t.live.remove(at);
                        }
                    });
                    if ok && name == "read" {
                        if let Some(path) = insight["target"].as_str() {
                            reads.push(path.to_owned());
                        }
                    }
                    shared.push(
                        "tool",
                        activity,
                        json!({"name": name, "ok": ok, "ms": duration_ms, "insight": insight}),
                    );
                }
                TurnEvent::Reasoning(text) => {
                    thought.reasoning.push_str(&text);
                    let musing = tail(&thought.reasoning, MUSING_CHARS);
                    shared.meta(|t| t.musing = musing);
                }
                TurnEvent::Notice(text) => shared.push("note", text, json!({})),
                TurnEvent::Memory {
                    used,
                    bytes_per_token,
                    dropped,
                } => {
                    shared.meta(|t| t.memory = Some((used, bytes_per_token)));
                    // A goal keeps its own notes between parts.
                    if dropped > 0 && !in_goal {
                        shared.push("note", crate::agent::forgot_notice(dropped), json!({}));
                    }
                }
                TurnEvent::Text(text) => {
                    thought.said.push_str(&text);
                    let draft = tail(&thought.said, DRAFT_CHARS);
                    shared.meta(|t| t.draft = draft);
                }
            },
            &shared.cancel,
        )
        .await;
    // What is left of the text is the answer itself, which follows.
    thought.said.clear();
    thought.settle(shared);
    shared.meta(|t| t.live.clear());
    let outcome = match result {
        Ok(answer) => {
            shared.push("jani", answer.clone(), json!({}));
            Some((answer, reads))
        }
        Err(error) => {
            shared.push("error", format!("jani: {error}"), json!({}));
            match agent.interruption() {
                // The goal carries on, or says at its end how to resume.
                Some(Interruption::Kept(cause)) if in_goal => shared.push(
                    "note",
                    format!("This part did not finish because {}.", cause.why()),
                    json!({}),
                ),
                Some(kept @ Interruption::Kept(_)) => shared.push(
                    "stopped",
                    kept.notice(),
                    json!({"resume": "turn", "taskId": agent.task_id()}),
                ),
                Some(removed) => shared.push("note", removed.notice(), json!({})),
                // Refused before it began, so nothing changed.
                None => {}
            }
            None
        }
    };
    for request in tokio::task::block_in_place(|| agent.pending_approvals()) {
        shared.push(
            "note",
            format!(
                "approval required: {} ({} {}). A verified approver decides it outside this session; then attach it with /approval {}.",
                request["approvalId"].as_str().unwrap_or("unknown"),
                request["capability"].as_str().unwrap_or("unknown"),
                request["resource"].as_str().unwrap_or("unknown"),
                request["approvalId"].as_str().unwrap_or("ID"),
            ),
            json!({}),
        );
    }
    outcome
}

// ------------------------------------------------------------------- http

struct Request {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_request(stream: &mut Conn) -> Result<Request, (u16, &'static str)> {
    let mut reader = tokio::io::BufReader::new(stream);
    let mut line = String::new();
    let n = (&mut reader)
        .take(MAX_LINE as u64)
        .read_line(&mut line)
        .await
        .map_err(|_| (400, "unreadable request"))?;
    if n == 0 || !line.ends_with('\n') {
        return Err((400, "malformed request line"));
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().ok_or((400, "missing method"))?.to_string();
    let target = parts.next().ok_or((400, "missing target"))?.to_string();
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || parts.next().is_some()
        || !target.starts_with('/')
        || target.starts_with("//")
        || target.chars().any(char::is_control)
        || target.contains('#')
    {
        return Err((400, "malformed request target or version"));
    }
    let (path, raw_query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target, String::new()),
    };
    let mut query = BTreeMap::new();
    for pair in raw_query.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        query.insert(percent_decode(key), percent_decode(value));
    }
    let mut headers = BTreeMap::new();
    loop {
        let mut header = String::new();
        let n = (&mut reader)
            .take(MAX_LINE as u64)
            .read_line(&mut header)
            .await
            .map_err(|_| (400, "unreadable header"))?;
        if n == 0 {
            return Err((400, "truncated headers"));
        }
        if !header.ends_with('\n') {
            return Err((431, "header line too long"));
        }
        let header = header.trim_end_matches(['\r', '\n']);
        if header.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err((431, "too many headers"));
        }
        let Some((name, value)) = header.split_once(':') else {
            return Err((400, "malformed header"));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&b))
            || value.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err((400, "invalid header name or value"));
        }
        let key = name.to_ascii_lowercase();
        let val = value.trim().to_string();
        if key == "transfer-encoding" {
            return Err((501, "transfer-encoding not supported"));
        }
        if headers.insert(key, val).is_some() {
            return Err((400, "duplicate request header"));
        }
    }
    let length: usize = headers
        .get("content-length")
        .map(|v| v.parse().map_err(|_| (400, "bad content-length")))
        .transpose()?
        .unwrap_or(0);
    if length > MAX_BODY {
        return Err((413, "body too large"));
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| (400, "truncated body"))?;
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

async fn respond(
    stream: &mut Conn,
    status: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, String)],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Service Unavailable",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    tokio::time::timeout(Duration::from_secs(10), async {
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "response write timed out"))?
}

async fn json_response(stream: &mut Conn, status: u16, value: &Value) {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let _ = respond(
        stream,
        status,
        "application/json; charset=utf-8",
        &body,
        &[],
    )
    .await;
}

async fn fail(stream: &mut Conn, status: u16, message: &str) {
    json_response(stream, status, &json!({ "error": message })).await;
}

async fn handle(shared: &Arc<Shared>, mut stream: Conn) {
    serve(shared, &mut stream).await;
    // Half-close, then drain a bounded amount with an absolute deadline. A
    // trickling peer must not hold an admission slot indefinitely.
    let _ = tokio::time::timeout(Duration::from_millis(200), stream.shutdown()).await;
    let _ = tokio::time::timeout(
        Duration::from_millis(200),
        tokio::io::copy(&mut (&mut stream).take(1 << 20), &mut tokio::io::sink()),
    )
    .await;
}

async fn serve(shared: &Arc<Shared>, stream: &mut Conn) {
    let request = match tokio::time::timeout(Duration::from_secs(10), read_request(stream)).await {
        Ok(Ok(request)) => request,
        Ok(Err((status, message))) => return fail(stream, status, message).await,
        Err(_) => return fail(stream, 400, "request deadline exceeded").await,
    };
    let host = request
        .headers
        .get("host")
        .map(String::as_str)
        .unwrap_or("");
    if !shared.hosts.iter().any(|allowed| allowed == host) {
        return fail(stream, 403, "unexpected Host header").await;
    }
    if request.method != "GET" && request.method != "POST" {
        return fail(stream, 405, "method not allowed").await;
    }
    if request.method == "GET" && request.path == "/" {
        let csp = format!(
            "default-src 'none'; script-src 'nonce-{n}'; style-src 'nonce-{n}'; style-src-attr 'unsafe-inline'; connect-src 'self'; img-src data:; worker-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            n = shared.nonce
        );
        let page = INDEX_HTML.replace("__NONCE__", &shared.nonce);
        let _ = respond(
            stream,
            200,
            "text/html; charset=utf-8",
            page.as_bytes(),
            &[
                ("Content-Security-Policy", csp),
                ("X-Frame-Options", "DENY".into()),
            ],
        )
        .await;
        return;
    }
    if !request.path.starts_with("/api/") {
        return fail(stream, 404, "not found").await;
    }
    let presented = request
        .headers
        .get("x-jani-token")
        .map(String::as_str)
        .unwrap_or("");
    if !constant_time_eq(presented, &shared.token) {
        return fail(stream, 401, "missing or invalid token").await;
    }
    if request
        .headers
        .get("sec-fetch-site")
        .is_some_and(|site| site != "same-origin" && site != "none")
    {
        return fail(stream, 403, "cross-origin browser request refused").await;
    }
    if request.method == "POST" {
        let json_type = request
            .headers
            .get("content-type")
            .map(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
            })
            .unwrap_or(false);
        if !json_type {
            return fail(stream, 415, "POST requires application/json").await;
        }
        if let Some(origin) = request.headers.get("origin") {
            if !shared
                .hosts
                .iter()
                .any(|h| *origin == format!("http://{h}"))
            {
                return fail(stream, 403, "cross-origin request refused").await;
            }
        }
    }
    if shared.shutting_down.load(Ordering::SeqCst) {
        return fail(stream, 503, "workspace is shutting down").await;
    }
    // Existing domain/admin handlers use synchronous filesystem and database
    // APIs. Isolate them from executor threads; admission limits bound this pool.
    let shared = Arc::clone(shared);
    match tokio::task::spawn_blocking(move || route(&shared, &request)).await {
        Ok(Ok((status, value))) => json_response(stream, status, &value).await,
        Ok(Err((status, message))) => fail(stream, status, &message).await,
        Err(_) => fail(stream, 500, "workspace handler failed").await,
    }
}

type Reply = Result<(u16, Value), (u16, String)>;

fn server_error(message: String) -> (u16, String) {
    (500, message)
}

/// A subsystem refusal (bad input, denied by policy, nothing to show) is a 422
/// with the subsystem's own words, not a server fault.
fn view(result: JResult<Value>) -> Reply {
    result.map(|v| (200, v)).map_err(|e| (422, e))
}

fn json_body(request: &Request) -> Result<Value, (u16, String)> {
    serde_json::from_slice(&request.body).map_err(|_| (400, "body must be JSON".to_string()))
}

fn route(shared: &Shared, request: &Request) -> Reply {
    let cfg = &shared.cfg;
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/overview") => overview(shared).map(|v| (200, v)).map_err(server_error),
        ("GET", "/api/runs") => runs(cfg).map(|v| (200, v)).map_err(server_error),
        ("GET", "/api/run") => {
            let id = request
                .query
                .get("id")
                .ok_or((400, "id is required".to_string()))?;
            run_detail(cfg, id)
        }
        ("GET", "/api/journal") => journal_page(cfg, &request.query),
        ("GET", "/api/approval") => approval_detail(cfg, &request.query),
        ("GET", "/api/policy") => view(views::policy(cfg)),
        ("POST", "/api/policy/check") => view(views::policy_check(cfg, &json_body(request)?)),
        ("GET", "/api/audit") => view(views::audit(cfg)),
        ("GET", "/api/evidence") => {
            let id = request
                .query
                .get("id")
                .ok_or((400, "id is required".to_string()))?;
            view(views::evidence_export(cfg, id))
        }
        ("GET", "/api/evidence/list") => {
            let events = load_verified_events(cfg)?;
            let values: Vec<Value> = events
                .iter()
                .map(|event| serde_json::to_value(event).unwrap_or(Value::Null))
                .collect();
            let ids: Vec<String> = run_list(&values)
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| r["runId"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Ok((200, views::evidence_list(&events, &ids)))
        }
        ("GET", "/api/mirror") => {
            let sub = request
                .query
                .get("sub")
                .map(String::as_str)
                .unwrap_or("workflows");
            view(views::mirror(
                cfg,
                sub,
                request.query.get("run").map(String::as_str),
                request.query.get("other").map(String::as_str),
            ))
        }
        ("GET", "/api/lab") => view(views::lab(
            cfg,
            request.query.get("run").map(String::as_str),
        )),
        ("GET", "/api/attention") => view(crate::attention::overview(cfg)),
        ("GET", "/api/system") => Ok((200, views::system(cfg))),
        ("GET", "/api/plugins") => Ok((200, views::plugins(cfg))),
        ("GET", "/api/plugin") => {
            let id = request
                .query
                .get("id")
                .ok_or((400, "id is required".to_string()))?;
            view(views::plugin_detail(cfg, id))
        }
        ("GET", "/api/plugins/catalog") => Ok((200, plugin_catalog_view(cfg))),
        ("GET", "/api/plugins/contributions") => view(plugin_contributions(cfg)),
        ("POST", "/api/plugins/install") => plugin_install(shared, request),
        ("POST", "/api/plugins/uninstall") => plugin_uninstall(shared, request),
        ("POST", "/api/plugins/access") => plugin_access_change(shared, request),
        ("POST", "/api/plugins/command") => plugin_command(shared, request),
        ("POST", "/api/plugins/panel") => plugin_panel(shared, request),
        ("GET", "/api/native") => Ok((200, views::native_catalog())),
        ("POST", "/api/native/run") => view(views::native_run(cfg, &json_body(request)?)),
        ("GET", "/api/updates") => Ok((200, views::updates_info(cfg))),
        ("POST", "/api/updates/check") => view(views::updates_check(cfg)),
        ("GET", "/api/approvals") => {
            let store = approvals::ApprovalStore::open(&cfg.state_dir).map_err(server_error)?;
            Ok((200, store.to_json()))
        }
        ("POST", "/api/approvals/decide") => decide(shared, request),
        ("GET", "/api/budgets") => Ok((200, budgets(cfg))),
        ("GET", "/api/recovery") => {
            if !cfg.state_dir.join(journal::JOURNAL_FILE).is_file() {
                return Ok((
                    200,
                    json!({
                        "schemaVersion": "jani.recovery-status/v1",
                        "journalChainVerified": true,
                        "unreconciledRuns": 0,
                        "runs": [],
                        "note": "No audit journal exists yet, so no run has been recorded.",
                    }),
                ));
            }
            recovery::status(&cfg.state_dir)
                .map(|v| (200, v))
                .map_err(server_error)
        }
        ("GET", "/api/session") => Ok((200, session(shared, request))),
        ("GET" | "POST", "/api/canvas") => canvas::route(shared, request),
        ("POST", "/api/session/context") => set_context(shared, request),
        ("POST", "/api/session/effort") => set_effort(shared, request),
        ("GET" | "POST", "/api/preferences") => operator_preferences(shared, request),
        ("GET", "/api/worktrees") => worktrees::list(shared),
        ("POST", "/api/worktrees/browse") => {
            tokio::task::block_in_place(|| worktrees::browse(shared, request))
        }
        ("GET", "/api/project/files") => project_files(shared, &request.query),
        ("POST", "/api/worktrees/open") => worktrees::open(shared, request),
        ("GET", "/api/tasks") => list_tasks(cfg, &request.query),
        ("POST", "/api/tasks/rename") => manage_conversation(shared, request, false),
        ("POST", "/api/tasks/delete") => manage_conversation(shared, request, true),
        ("POST", "/api/conversation/branch") => conversation::branch(shared, request),
        ("GET", "/api/conversation/branch/verify") => conversation::verify_branch(shared, request),
        ("POST", "/api/session/send") => send(shared, request),
        ("POST", "/api/session/resume") => resume_session(shared, request),
        ("GET", "/api/interrupted") => Ok((200, interrupted_work(shared))),
        ("POST", "/api/interrupted/dismiss") => dismiss_interrupted(shared, request),
        ("POST", "/api/goal/resume") => resume_saved_goal(shared, request),
        ("GET", "/api/mode") => Ok((200, mode_view(cfg))),
        ("POST", "/api/mode") => set_mode(shared, request),
        ("POST", "/api/consent") => answer_consent(shared, request),
        ("POST", "/api/feedback") => give_feedback(shared, request),
        ("POST", "/api/answer") => answer_question(shared, request),
        ("POST", "/api/session/cancel") => {
            // Serialize cancellation with admission/rearming.
            let _state = shared
                .transcript
                .lock()
                .map_err(|_| server_error("session state unavailable".into()))?;
            shared.cancel.store(true, Ordering::SeqCst);
            shared.gate.cancel();
            Ok((202, json!({"ok": true})))
        }
        _ => Err((404, "not found".into())),
    }
}

// ------------------------------------------------------------------ views

fn overview(shared: &Shared) -> JResult<Value> {
    let cfg = &shared.cfg;
    let identity = identity::load(cfg);
    let policy = PolicyEngine::load(cfg);
    let journal_path = cfg.state_dir.join(journal::JOURNAL_FILE);
    let integrity = if journal_path.is_file() {
        journal::verify(&cfg.state_dir)?
    } else {
        json!({"ok": true, "events": 0, "created": false})
    };
    let host = cfg
        .api_base
        .split("://")
        .nth(1)
        .unwrap_or(&cfg.api_base)
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    Ok(json!({
        "version": env!("CARGO_PKG_VERSION"),
        // Set by a front end (jani-cloud) that signs people in and proxies to this process.
        "proxied": std::env::var("JANI_UI_PROXIED").as_deref() == Ok("1"),
        "worktree": cfg.root.display().to_string(),
        "worktreePicker": shared.worktrees.is_some(),
        "manageConversations": local_controls(cfg),
        "operatorPreferences": crate::preferences::enabled(cfg),
        "projectFiles": local_controls(cfg),
        "canvas": local_controls(cfg),
        "stateDir": cfg.state_dir.display().to_string(),
        "mode": cfg.mode.as_str(),
        "tenant": cfg.tenant,
        "principal": cfg.principal,
        "identity": match &identity {
            Ok(id) => json!({"principal": id.principal, "verified": id.verified, "issuer": id.issuer}),
            Err(error) => json!({"error": error}),
        },
        "policy": match &policy {
            Ok(engine) => json!({
                "summary": engine.describe(),
                "revision": engine.effective.revision,
                "data": engine.data_policy(),
                "budgets": engine.budget_limits(),
            }),
            Err(error) => json!({"error": error}),
        },
        "authority": {
            "allowWrite": cfg.allow_write,
            "writePaths": cfg.write_paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "allowExec": cfg.allow_exec,
            "execMode": cfg.exec_mode.as_str(),
            "execPrograms": cfg.exec_programs,
            "sandbox": cfg.sandbox_mode.as_str(),
            "network": cfg.sandbox_net.as_str(),
            "webFetch": !cfg.allow_fetch.is_empty(),
            "webSearch": crate::fetch::search_key(cfg).is_some(),
            "permissions": cfg.permissions.as_ref().map(|p| p.describe()),
            "writesEnabled": cfg.writes_enabled(),
            "execEnabled": cfg.exec_enabled(),
            "mode": mode_view(cfg),
        },
        "model": {
            "name": cfg.model,
            "endpointHost": host,
            "protocol": cfg.protocol.as_str(),
            "keyConfigured": cfg.api_key.is_some(),
            "providerHealth": crate::provider::Provider::for_choice(&crate::config::ModelChoice::from_config(cfg))
                .and_then(|provider| provider.snapshot()).unwrap_or_else(|_| json!({"available": false})),
            "profile": cfg.model_profile,
            "profiles": cfg.model_choices.iter().map(|c| json!({"label": c.label, "model": c.model})).collect::<Vec<_>>(),
        },
        "skills": shared.catalog.skills.values().map(|s| json!({"name": s.name, "description": s.description})).collect::<Vec<_>>(),
        "journal": integrity,
        "warnings": cfg.settings_warnings,
    }))
}

#[derive(Default)]
struct JournalCache {
    path: std::path::PathBuf,
    offset: u64,
    last_digest: String,
    events: Vec<crate::types::AuditEvent>,
}

fn load_verified_events(cfg: &Config) -> Result<Vec<crate::types::AuditEvent>, (u16, String)> {
    use std::io::{BufRead, Seek, SeekFrom};
    use std::sync::OnceLock;
    static CACHE: OnceLock<Mutex<JournalCache>> = OnceLock::new();
    let path = cfg.state_dir.join(journal::JOURNAL_FILE);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let meta = std::fs::metadata(&path).map_err(|e| (409, e.to_string()))?;
    let len = meta.len();
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(JournalCache::default()))
        .lock()
        .map_err(|_| (500, "journal cache lock poisoned".into()))?;
    if cache.path == path && len == cache.offset {
        return Ok(cache.events.clone());
    }
    if cache.path == path && len > cache.offset && cache.offset > 0 {
        let mut file = std::fs::File::open(&path).map_err(|e| (409, e.to_string()))?;
        if file.seek(SeekFrom::Start(cache.offset)).is_ok() {
            let mut reader = BufReader::new(&mut file);
            let mut line = String::new();
            let mut pos = cache.offset;
            let mut prev = cache.last_digest.clone();
            let mut appended = Vec::new();
            let mut ok = true;
            loop {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .map_err(|e| (409, e.to_string()))?;
                if n == 0 {
                    break;
                }
                if !line.ends_with('\n') {
                    ok = false;
                    break;
                }
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    match serde_json::from_str::<crate::types::AuditEvent>(trimmed)
                        .map_err(|e| e.to_string())
                        .and_then(|ev| journal::verify_next(&ev, &prev).map(|d| (ev, d)))
                    {
                        Ok((ev, next_digest)) => {
                            prev = next_digest;
                            appended.push(ev);
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                pos += n as u64;
            }
            if ok {
                cache.events.extend(appended);
                cache.offset = pos;
                cache.last_digest = prev;
                return Ok(cache.events.clone());
            }
        }
    }
    let events = journal::read_verified_events(&path).map_err(|error| {
        (
            409,
            format!(
                "audit journal could not be verified: refusing to show unverified events: {error}"
            ),
        )
    })?;
    cache.path = path;
    cache.offset = len;
    cache.last_digest = events
        .last()
        .map(|e| e.event_digest.clone())
        .unwrap_or_default();
    cache.events = events.clone();
    Ok(events)
}

fn load_events(cfg: &Config) -> Result<Vec<Value>, (u16, String)> {
    Ok(load_verified_events(cfg)?
        .into_iter()
        .map(|event| serde_json::to_value(event).unwrap_or(Value::Null))
        .collect())
}

fn run_list(events: &[Value]) -> Value {
    struct Run {
        task: String,
        first: u64,
        last: u64,
        count: usize,
        denials: usize,
        status: &'static str,
    }
    let mut map: BTreeMap<String, Run> = BTreeMap::new();
    for event in events {
        let id = event["run_id"].as_str().unwrap_or("").to_string();
        let ts = event["timestamp"].as_u64().unwrap_or(0);
        let entry = map.entry(id).or_insert(Run {
            task: event["task_id"].as_str().unwrap_or("").to_string(),
            first: ts,
            last: ts,
            count: 0,
            denials: 0,
            status: "unreconciled",
        });
        entry.last = ts;
        entry.count += 1;
        if event["decision"] == "deny" {
            entry.denials += 1;
        }
        if event["action"] == "agent.run" {
            entry.status = match event["decision"].as_str() {
                Some("completed") => "completed",
                Some("failed") => "failed",
                _ => entry.status,
            };
        }
    }
    // Only agent runs are runs. Governed operations that share the journal
    // (native tools, for example) have no completion record and would
    // otherwise be shown as unfinished work.
    let agent_runs: std::collections::BTreeSet<String> = events
        .iter()
        .filter(|e| e["action"] == "agent.run")
        .filter_map(|e| e["run_id"].as_str().map(str::to_string))
        .collect();
    let mut list: Vec<Value> = map
        .into_iter()
        .filter(|(id, _)| agent_runs.contains(id))
        .map(|(id, r)| {
            json!({
                "runId": id, "taskId": r.task, "firstAt": r.first, "lastAt": r.last,
                "events": r.count, "denials": r.denials, "status": r.status,
            })
        })
        .collect();
    list.sort_by(|a, b| b["firstAt"].as_u64().cmp(&a["firstAt"].as_u64()));
    json!(list)
}

fn runs(cfg: &Config) -> Result<Value, String> {
    let events = load_events(cfg).map_err(|e| e.1)?;
    Ok(run_list(&events))
}

fn run_detail(cfg: &Config, id: &str) -> Reply {
    let events: Vec<_> = load_verified_events(cfg)?
        .into_iter()
        .filter(|event| event.run_id == id)
        .collect();
    if events.is_empty() {
        return Err((404, format!("no journal events for run '{id}'")));
    }
    let receipt = evidence::receipt_from_verified_events(&events, id).ok();
    let events: Vec<Value> = events
        .into_iter()
        .map(|event| serde_json::to_value(event).unwrap_or(Value::Null))
        .collect();
    Ok((
        200,
        json!({"runId": id, "events": events, "evidence": receipt}),
    ))
}

fn journal_page(cfg: &Config, query: &BTreeMap<String, String>) -> Reply {
    let all = load_events(cfg)?;
    let total = all.len();
    let limit = query
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let before = query
        .get("before")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(usize::MAX);
    let needle = query
        .get("q")
        .map(|q| q.to_lowercase())
        .filter(|q| !q.is_empty());
    let field = |event: &Value, key: &str| event[key].as_str().unwrap_or("").to_string();
    let mut matched: Vec<Value> = Vec::new();
    for (index, mut event) in all.into_iter().enumerate() {
        let seq = index + 1;
        if seq >= before {
            break;
        }
        let keep = ["run", "decision", "action"].iter().all(|k| {
            let want = query.get(*k).map(String::as_str).unwrap_or("");
            let key = if *k == "run" { "run_id" } else { k };
            want.is_empty() || field(&event, key) == want
        }) && needle.as_ref().is_none_or(|n| {
            [
                "run_id",
                "action",
                "decision",
                "reason_code",
                "actor_id",
                "invocation_id",
                "event_digest",
            ]
            .iter()
            .any(|k| field(&event, k).to_lowercase().contains(n.as_str()))
        });
        if keep {
            event["seq"] = json!(seq);
            matched.push(event);
        }
    }
    let matched_count = matched.len();
    let skip = matched_count.saturating_sub(limit);
    let events: Vec<Value> = matched.into_iter().skip(skip).collect();
    Ok((
        200,
        json!({
            "total": total,
            "matched": matched_count,
            "hasMore": skip > 0,
            "oldestSeq": events.first().and_then(|e| e["seq"].as_u64()),
            "events": events,
        }),
    ))
}

fn approval_detail(cfg: &Config, query: &BTreeMap<String, String>) -> Reply {
    let id = query.get("id").ok_or((400, "id is required".to_string()))?;
    let store = approvals::ApprovalStore::open(&cfg.state_dir).map_err(server_error)?;
    let request = store
        .find(id)
        .ok_or((404, format!("unknown approval '{id}'")))?;
    let mut value = serde_json::to_value(request).unwrap_or(Value::Null);
    // The nonce is a replay guard, not something an operator needs on screen.
    if let Some(map) = value.as_object_mut() {
        map.remove("nonce");
    }
    let related: Vec<Value> = load_events(cfg)?
        .into_iter()
        .filter(|e| e["approval_id"] == id.as_str())
        .collect();
    Ok((200, json!({"approval": value, "events": related})))
}

fn budgets(cfg: &Config) -> Value {
    let dir = cfg.state_dir.join(budget::BUDGETS_DIR);
    let mut out = Vec::new();
    if let Ok(read) = std::fs::read_dir(&dir) {
        for entry in read.flatten() {
            let Some(name) = entry
                .path()
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
            else {
                continue;
            };
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                if let Ok(value) = serde_json::from_str::<Value>(&text) {
                    out.push(json!({"file": name, "ledger": value}));
                }
            }
        }
    }
    out.sort_by(|a, b| {
        b["ledger"]["updatedAt"]
            .as_u64()
            .cmp(&a["ledger"]["updatedAt"].as_u64())
    });
    json!(out)
}

fn decide(shared: &Shared, request: &Request) -> Reply {
    let cfg = &shared.cfg;
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| (400, "body must be JSON".to_string()))?;
    let id = body["id"]
        .as_str()
        .ok_or((400, "id is required".to_string()))?;
    let approve = body["approve"]
        .as_bool()
        .ok_or((400, "approve must be true or false".to_string()))?;
    let role = body["role"].as_str().filter(|r| !r.is_empty()).ok_or((
        400,
        "role is required to record an approval decision".to_string(),
    ))?;
    let who = identity::load(cfg).map_err(|e| (403, e))?;
    if !who.verified {
        return Err((
            403,
            "approval decisions require a verified identity assertion; start `jani ui` with --identity".into(),
        ));
    }
    let mut store = approvals::ApprovalStore::open(&cfg.state_dir).map_err(server_error)?;
    let decided = store
        .decide_with_scopes(
            id,
            &who.tenant,
            &who.principal,
            &who.subject_type,
            role,
            &who.approval_scopes,
            approve,
        )
        .map_err(|e| (409, e))?;
    Ok((200, serde_json::to_value(decided).unwrap_or(Value::Null)))
}

/// Running steps with their age in seconds, so the page never has to trust that
/// its clock agrees with this machine's.
fn live_view(live: &[Value], now: u64) -> Vec<Value> {
    live.iter()
        .map(|step| {
            json!({
                "name": step["name"],
                "activity": step["activity"],
                "secs": now.saturating_sub(step["since"].as_u64().unwrap_or(now)),
            })
        })
        .collect()
}

/// Time spent waiting for a person is not the step's own time.
fn restart_step_clocks(shared: &Shared) {
    let now = crate::types::now_unix();
    shared.meta(|t| {
        for step in &mut t.live {
            step["since"] = json!(now);
        }
    });
}

fn session(shared: &Shared, request: &Request) -> Value {
    let after: i64 = request
        .query
        .get("after")
        .and_then(|v| v.parse().ok())
        .unwrap_or(-1);
    let Ok(t) = shared.transcript.lock() else {
        return json!({"error": "session state unavailable"});
    };
    let entries: Vec<&Value> = t
        .entries
        .iter()
        .filter(|e| e["n"].as_i64().unwrap_or(0) > after)
        .collect();
    let context_tokens = shared.context_tokens.load(Ordering::Relaxed);
    json!({
        "entries": entries,
        "busy": t.busy,
        "step": t.step,
        "ended": t.ended,
        "turns": t.turns,
        "model": t.model,
        "effort": t.reasoning.filter(|_| local_controls(&shared.cfg)).map(|profile| json!({
            "level": shared.effort.get(&t.model).unwrap_or("default"),
            "levels": profile.levels(),
        })),
        "taskId": t.task_id,
        "openError": t.open_error,
        "historyWarning": t.history_warning,
        "fault": t.fault,
        "live": live_view(&t.live, crate::types::now_unix()),
        "musing": t.musing,
        "draft": t.draft,
        "goal": t.goal,
        "memory": t.memory.map(|(used, bytes_per_token)| json!({
            "used": used,
            "limit": crate::agent::history_limit(context_tokens, bytes_per_token),
            "contextTokens": context_tokens,
            "defaultTokens": shared.cfg.context_tokens,
            "minimumTokens": crate::config::defaults::MIN_CONTEXT_TOKENS,
            "maximumTokens": crate::config::defaults::MAX_CONTEXT_TOKENS,
            "adjustable": local_controls(&shared.cfg),
        })),
        "elapsed": if t.busy { crate::types::now_unix().saturating_sub(t.since) } else { 0 },
        "question": shared.gate.pending_question().map(|(id, q)| json!({
            "id": id,
            "text": q.text,
            "options": q.options,
        })),
        "mode": mode_view(&shared.cfg),
        "consent": shared.gate.pending().map(|(id, q)| json!({
            "id": id,
            "kind": match q.kind {
                crate::consent::ConsentKind::Edit => "edit",
                crate::consent::ConsentKind::Command => "command",
                crate::consent::ConsentKind::Tool => "tool",
            },
            "argv": q.argv,
            "command": q.argv.join(" "),
            "reason": q.reason,
            "suggest": q.suggest.join(" "),
            "preview": q.preview.as_ref().map(crate::preview::Preview::to_json),
        })),
    })
}

/// The operator's reply to a question the agent asked: their words, or `text: null` to
/// leave it for later (the turn then ends with the question).
fn answer_question(shared: &Shared, request: &Request) -> Reply {
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| (400, "body must be JSON".to_string()))?;
    let id = body["id"]
        .as_u64()
        .ok_or((400, "id is required".to_string()))?;
    let text = match &body["text"] {
        Value::Null => None,
        Value::String(t) if t.chars().count() <= 4000 => Some(t.trim().to_string()),
        _ => {
            return Err((
                400,
                "text must be a string of at most 4000 characters, or null".into(),
            ))
        }
    };
    if shared.gate.answer_question(id, text) {
        restart_step_clocks(shared);
        Ok((200, json!({"ok": true})))
    } else {
        Err((409, "that question is no longer waiting".into()))
    }
}

/// The permission mode and the modes this session may switch to. Bypass is
/// listed only when the process was started with --dangerously-bypass-permissions.
fn mode_view(cfg: &Config) -> Value {
    let live = cfg.live_mode();
    json!({
        "id": live.as_str(),
        "label": live.label(),
        "summary": live.summary(),
        "bypassAvailable": cfg.permission_mode.bypass_available(),
        "modes": cfg.permission_mode.available().into_iter().map(|mode| json!({
            "id": mode.as_str(),
            "label": mode.label(),
            "summary": mode.summary(),
        })).collect::<Vec<_>>(),
    })
}

/// Installing, removing and limiting plugins is for the person running this
/// workspace. A front end that signs people in and proxies here keeps these in its
/// own admin screens, so the browser is refused.
fn operator_only(shared: &Shared) -> Result<(), (u16, String)> {
    let _ = shared;
    if std::env::var("JANI_UI_PROXIED").as_deref() == Ok("1") {
        return Err((
            403,
            "Plugins are managed by your administrator in the organisation gateway, not from this page.".into(),
        ));
    }
    Ok(())
}

fn plugin_catalog_view(cfg: &Config) -> Value {
    if cfg.plugin_catalog.is_none() {
        return json!({"configured": false});
    }
    match crate::plugin_install::list(cfg) {
        Ok(listing) => {
            let mut out = crate::plugin_install::listing_json(cfg, &listing);
            out["configured"] = json!(true);
            out
        }
        // A catalog that cannot be reached or does not verify is shown, not hidden.
        Err(error) => json!({"configured": true, "error": error, "entries": []}),
    }
}

fn plugin_contributions(cfg: &Config) -> JResult<Value> {
    let identity = identity::load(cfg)?;
    let registry = crate::plugins::PluginRegistry::load(cfg)?;
    Ok(registry.contributions(cfg, &identity))
}

fn plugin_admin(shared: &Shared) -> Result<crate::plugin_install::PluginAdmin, (u16, String)> {
    let identity = identity::load(&shared.cfg).map_err(|e| (422, e))?;
    Ok(crate::plugin_install::PluginAdmin::new(
        &shared.cfg,
        &identity,
    ))
}

fn body_str<'a>(body: &'a Value, key: &str) -> Result<&'a str, (u16, String)> {
    body[key]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or((400, format!("{key} is required")))
}

fn plugin_install(shared: &Shared, request: &Request) -> Reply {
    operator_only(shared)?;
    let body = json_body(request)?;
    let (id, digest) = (body_str(&body, "id")?, body_str(&body, "digest")?);
    let admin = plugin_admin(shared)?;
    let done =
        crate::plugin_install::install(&shared.cfg, &admin, id, digest).map_err(|e| (422, e))?;
    shared.push("note", format!("Installed plugin {id}."), json!({}));
    Ok((200, done))
}

fn plugin_uninstall(shared: &Shared, request: &Request) -> Reply {
    operator_only(shared)?;
    let body = json_body(request)?;
    let id = body_str(&body, "id")?;
    let admin = plugin_admin(shared)?;
    crate::plugin_install::uninstall(&shared.cfg, &admin, id)
        .map(|v| (200, v))
        .map_err(|e| (422, e))
}

fn plugin_access_change(shared: &Shared, request: &Request) -> Reply {
    operator_only(shared)?;
    let body = json_body(request)?;
    let id = body_str(&body, "id")?;
    let action = body_str(&body, "action")?;
    let who = match (body["kind"].as_str(), body["name"].as_str()) {
        (Some(kind), Some(name)) => {
            Some(crate::plugin_access::Who::from_parts(kind, name).map_err(|e| (400, e))?)
        }
        _ => None,
    };
    let registry = crate::plugins::PluginRegistry::load(&shared.cfg).map_err(|e| (422, e))?;
    if !registry.plugins.contains_key(id) {
        return Err((404, format!("'{id}' is not installed")));
    }
    let change = crate::plugin_access::Change::parse(action, who).map_err(|e| (400, e))?;
    let rule = plugin_admin(shared)?
        .set_access(id, &change)
        .map_err(|e| (422, e))?;
    Ok((
        200,
        json!({"id": id, "summary": rule.summary(), "rule": rule}),
    ))
}

fn shown_json(shown: crate::plugin_host::Shown) -> Value {
    json!({
        "status": shown.status,
        "view": shown.rendered,
        "message": shown.message,
        "approvalId": shown.approval_id,
    })
}

fn plugin_command(shared: &Shared, request: &Request) -> Reply {
    let body = json_body(request)?;
    let (plugin, name) = (body_str(&body, "plugin")?, body_str(&body, "command")?);
    let typed: std::collections::BTreeMap<String, String> = body["args"]
        .as_object()
        .map(|map| {
            map.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let registry = crate::plugins::PluginRegistry::load(&shared.cfg).map_err(|e| (422, e))?;
    crate::plugin_host::run_command(&shared.cfg, &registry, plugin, name, &typed, None)
        .map(|s| (200, shown_json(s)))
        .map_err(|e| (422, e))
}

fn plugin_panel(shared: &Shared, request: &Request) -> Reply {
    let body = json_body(request)?;
    let (plugin, id) = (body_str(&body, "plugin")?, body_str(&body, "id")?);
    let registry = crate::plugins::PluginRegistry::load(&shared.cfg).map_err(|e| (422, e))?;
    crate::plugin_host::load_panel(&shared.cfg, &registry, plugin, id, None)
        .map(|s| (200, shown_json(s)))
        .map_err(|e| (422, e))
}

/// The operator picks a mode. The model has no tool that reaches this route, and
/// Bypass is refused unless the process was started with the explicit flag.
fn set_mode(shared: &Shared, request: &Request) -> Reply {
    let body = json_body(request)?;
    let wanted = body["mode"]
        .as_str()
        .ok_or((400, "mode is required".to_string()))?;
    let mode = crate::permissions::Mode::from_input(wanted).map_err(|e| (400, e))?;
    let audit = shared
        .mode_audit
        .lock()
        .map_err(|_| server_error("session state unavailable".into()))?
        .clone()
        .ok_or((503, "the session has not started yet".to_string()))?;
    if mode == crate::permissions::Mode::Bypass && !shared.cfg.permission_mode.bypass_available() {
        return Err((
            403,
            "Bypass permissions is not enabled for this workspace. It can only be turned on by restarting with --dangerously-bypass-permissions".into(),
        ));
    }
    let from = audit.cell().get();
    let applied = audit.switch(mode).map_err(|e| (422, e))?;
    if applied != from {
        shared.push("note", crate::agent::mode_notice(applied), json!({}));
    }
    Ok((200, mode_view(&shared.cfg)))
}

/// The operator's opinion of one answer, saved on this machine and nowhere else.
fn give_feedback(shared: &Shared, request: &Request) -> Reply {
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| (400, "body must be JSON".to_string()))?;
    let n = body["n"]
        .as_u64()
        .ok_or((400, "n is required".to_string()))?;
    let rating = body["rating"]
        .as_str()
        .filter(|r| matches!(*r, "up" | "down" | "cleared"))
        .ok_or((400, "rating must be up, down or cleared".to_string()))?;
    let reason = body["reason"].as_str().unwrap_or("");
    if reason.chars().count() > crate::feedback::MAX_REASON_CHARS {
        return Err((400, "the reason is too long".into()));
    }
    let mut t = shared
        .transcript
        .lock()
        .map_err(|_| server_error("session state unavailable".into()))?;
    let (task, model) = (t.task_id.clone(), t.model.clone());
    let entry = t
        .entries
        .iter_mut()
        .find(|e| e["n"] == n && e["kind"] == "jani")
        .ok_or((404, "that answer is no longer here".to_string()))?;
    crate::feedback::record(
        &shared.cfg.state_dir,
        &crate::feedback::Feedback {
            task: &task,
            entry: n,
            rating,
            reason,
            answer: entry["text"].as_str().unwrap_or(""),
            model: &model,
        },
    )
    .map_err(server_error)?;
    if let Value::Object(map) = entry {
        if rating == "cleared" {
            map.remove("rating");
        } else {
            map.insert("rating".into(), json!(rating));
        }
    }
    Ok((200, json!({"ok": true})))
}

/// The operator's answer to a "may I run this?" card.
fn answer_consent(shared: &Shared, request: &Request) -> Reply {
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| (400, "body must be JSON".to_string()))?;
    let id = body["id"]
        .as_u64()
        .ok_or((400, "id is required".to_string()))?;
    let answer = match body["answer"].as_str() {
        Some("once") => crate::consent::ConsentAnswer::Once,
        Some("session") => crate::consent::ConsentAnswer::Session,
        Some("always") => crate::consent::ConsentAnswer::Always,
        Some("deny") => crate::consent::ConsentAnswer::Deny,
        _ => return Err((400, "answer must be once, session, always or deny".into())),
    };
    if shared.gate.answer(id, answer) {
        restart_step_clocks(shared);
        Ok((200, json!({"ok": true})))
    } else {
        Err((409, "that question is no longer waiting".into()))
    }
}

fn list_tasks(cfg: &Config, query: &BTreeMap<String, String>) -> Reply {
    let store = jani_store::tasks::TaskStore::open(&cfg.state_dir).map_err(server_error)?;
    let identity = identity::load(cfg).map_err(server_error)?;
    let tenant = identity.tenant;
    let status = query
        .get("status")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let workspace = cfg.root.to_string_lossy();
    let tasks = store
        .list_conversations(&tenant, status, &identity.principal, &workspace)
        .map_err(server_error)?;
    let tasks = tasks
        .into_iter()
        .map(|(t, title)| {
            let title = title.or_else(|| task_title(&store, &tenant, &t.task_id, t.updated_at));
            let mut v = serde_json::to_value(&t).map_err(|e| server_error(e.to_string()))?;
            v["title"] = title.map_or(Value::Null, Value::String);
            Ok(v)
        })
        .collect::<Result<Vec<Value>, _>>()?;
    Ok((200, json!({"tenant": tenant, "tasks": tasks})))
}

fn manage_conversation(shared: &Shared, request: &Request, delete: bool) -> Reply {
    if !local_controls(&shared.cfg) {
        return Err((
            403,
            "Conversation management is available in a local workspace.".into(),
        ));
    }
    let body = json_body(request)?;
    let task_id = task_of(&body)?;
    if !crate::types::valid_id(&task_id, 128) {
        return Err(conversation::unavailable());
    }
    if delete {
        let (reply, result) = tokio::sync::oneshot::channel();
        dispatch_job(shared, Job::DeleteConversation { task_id, reply })?;
        return result.blocking_recv().map_err(|_| {
            (
                503,
                "The workspace could not delete the conversation.".into(),
            )
        })?;
    }
    let title = body["title"]
        .as_str()
        .map(str::trim)
        .filter(|title| {
            !title.is_empty()
                && title.chars().count() <= 120
                && !title.chars().any(char::is_control)
        })
        .ok_or((
            400,
            "Enter a single-line name of 1 to 120 characters.".into(),
        ))?;
    conversation::update(shared, &task_id, Some(title))
}

/// A readable title for a task, from the first thing the person asked. The interface polls this
/// list every few seconds, so a title is remembered for as long as the task is unchanged
/// (`updated_at`) rather than re-reading its saved transcript each time. A task that is
/// updated is re-derived, so `/new` followed by a different request is named for that request.
fn task_title(
    store: &jani_store::tasks::TaskStore,
    tenant: &str,
    task_id: &str,
    updated_at: u64,
) -> Option<String> {
    use std::collections::HashMap;
    use std::sync::OnceLock;
    /// `(task updated_at, title)` per tenant and task.
    type TitleCache = Mutex<HashMap<String, (u64, Option<String>)>>;
    static CACHE: OnceLock<TitleCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = format!("{tenant}\u{1f}{task_id}");
    if let Some((_, title)) = cache
        .lock()
        .ok()
        .and_then(|c| c.get(&key).cloned())
        .filter(|(at, _)| *at == updated_at)
    {
        return title;
    }
    let title = store
        .first_user_text(tenant, task_id)
        .ok()
        .flatten()
        .and_then(|text| title::smart_title(&text));
    if let Ok(mut c) = cache.lock() {
        if c.len() >= 4096 {
            c.clear();
        }
        c.insert(key, (updated_at, title.clone()));
    }
    title
}

fn task_of(body: &Value) -> Result<String, (u16, String)> {
    body["taskId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or((400, "taskId is required".to_string()))
}

fn own_tenant(cfg: &Config) -> String {
    identity::load(cfg)
        .map(|id| id.tenant)
        .unwrap_or_else(|_| cfg.tenant.clone())
}

/// Most unfinished items offered at once.
const INTERRUPTED_SHOWN: usize = 4;

/// Work in this worktree that stopped before it finished, newest first. The
/// conversation on screen is left out: it says so itself.
fn interrupted_work(shared: &Shared) -> Value {
    let cfg = &shared.cfg;
    let Ok(identity) = identity::load(cfg) else {
        return json!({"items":[],"more":0});
    };
    let tenant = identity.tenant;
    let (current, entries) = shared
        .transcript
        .lock()
        .map(|t| (t.task_id.clone(), !t.entries.is_empty()))
        .unwrap_or_default();
    let store = jani_store::tasks::TaskStore::open(&cfg.state_dir).ok();
    let title = |task: &str, at: u64| {
        store
            .as_ref()
            .and_then(|store| task_title(store, &tenant, task, at))
    };
    let mut items: Vec<(u64, Value)> = Saved::waiting(cfg, &tenant)
        .into_iter()
        .map(|goal| {
            let item = json!({"taskId": goal.task_id, "kind": "goal",
                "title": title::smart_title(&goal.goal), "why": goal.reason(),
                "at": goal.updated_at, "read": goal.covered(), "total": goal.total});
            (goal.updated_at, item)
        })
        .collect();
    for turn in crate::interrupted::pending(cfg, &tenant) {
        // A goal still running elsewhere is between two of its turns.
        if items.iter().any(|(_, item)| item["taskId"] == turn.task_id)
            || crate::goal::saved::lock(cfg, &tenant, &turn.task_id).is_err()
        {
            continue;
        }
        let item = json!({"taskId": turn.task_id, "kind": "turn",
            "title": title(&turn.task_id, turn.at), "why": turn.cause.why(), "at": turn.at});
        items.push((turn.at, item));
    }
    items.retain(|(_, item)| {
        let task_id = item["taskId"].as_str().unwrap_or_default();
        !(entries && task_id == current)
            && store.as_ref().is_some_and(|store| {
                store
                    .task_belongs_to(
                        &tenant,
                        task_id,
                        &identity.principal,
                        &cfg.root.to_string_lossy(),
                    )
                    .unwrap_or(false)
            })
    });
    items.sort_by_key(|item| std::cmp::Reverse(item.0));
    let more = items.len().saturating_sub(INTERRUPTED_SHOWN);
    let shown: Vec<Value> = items
        .into_iter()
        .take(INTERRUPTED_SHOWN)
        .map(|(_, item)| item)
        .collect();
    json!({"items": shown, "more": more})
}

fn dismiss_interrupted(shared: &Shared, request: &Request) -> Reply {
    let task = task_of(&json_body(request)?)?;
    let cfg = &shared.cfg;
    let tenant = own_tenant(cfg);
    let waiting = crate::interrupted::pending_one(cfg, &tenant, &task).is_some();
    let goal = Saved::load(cfg, &tenant, &task).is_some();
    if !waiting && !goal {
        return Err((404, "nothing is waiting for that task".into()));
    }
    Saved::dismiss(cfg, &tenant, &task).map_err(server_error)?;
    if waiting {
        crate::interrupted::dismiss(cfg, &tenant, &task).map_err(server_error)?;
    }
    Ok((200, json!({"ok": true})))
}

fn resume_saved_goal(shared: &Shared, request: &Request) -> Reply {
    let task_id = task_of(&json_body(request)?)?;
    let tenant = own_tenant(&shared.cfg);
    if !Saved::load(&shared.cfg, &tenant, &task_id).is_some_and(|goal| goal.unfinished()) {
        return Err((404, "that task has no unfinished goal".into()));
    }
    // Checked before the task is taken over, which would cut a running goal off.
    if crate::goal::saved::lock(&shared.cfg, &tenant, &task_id).is_err() {
        return Err((409, "that goal is still running".into()));
    }
    dispatch_job(shared, Job::ResumeGoal { task_id })
}

fn resume_session(shared: &Shared, request: &Request) -> Reply {
    let body: Value = json_body(request)?;
    let task_id = task_of(&body)?;
    let prompt = body["prompt"].as_str().unwrap_or("").trim_end().to_string();
    dispatch_job(shared, Job::Resume { task_id, prompt })
}

fn send(shared: &Shared, request: &Request) -> Reply {
    let body: Value = json_body(request)?;
    let text = body["text"].as_str().unwrap_or("").trim_end().to_string();
    if text.is_empty() || text.len() > MAX_BODY {
        return Err((400, "text must be 1..65536 bytes".into()));
    }
    dispatch_job(shared, Job::Line(text))
}

fn project_files(shared: &Shared, query: &BTreeMap<String, String>) -> Reply {
    if !local_controls(&shared.cfg) {
        return Err((
            403,
            "The project browser is available in local unmanaged workspaces.".into(),
        ));
    }
    let directory = query.get("path").map_or(".", String::as_str);
    let offset = query
        .get("offset")
        .map_or(Ok(0), |value| value.parse::<usize>())
        .map_err(|_| (400, "Invalid project page offset.".into()))?;
    if directory.len() > 4096
        || (directory != "."
            && (directory.contains('\\')
                || crate::config::validate_relative(std::path::Path::new(directory)).is_err()))
    {
        return Err((400, "Choose a folder relative to the project root.".into()));
    }
    let workspace = crate::workspace::Workspace { cfg: &shared.cfg };
    let listing = workspace.project_children(directory, offset).map_err(|_| {
        (
            404,
            "This folder is unavailable in the project browser.".into(),
        )
    })?;
    Ok((
        200,
        json!({"entries":listing.entries,"nextOffset":listing.next_offset,"incomplete":listing.incomplete}),
    ))
}

fn set_context(shared: &Shared, request: &Request) -> Reply {
    use crate::config::defaults::{MAX_CONTEXT_TOKENS, MIN_CONTEXT_TOKENS};
    if !local_controls(&shared.cfg) {
        return Err((403, "Context is set by the workspace administrator.".into()));
    }
    let tokens = json_body(request)?["tokens"]
        .as_u64()
        .and_then(|tokens| usize::try_from(tokens).ok())
        .filter(|tokens| (MIN_CONTEXT_TOKENS..=MAX_CONTEXT_TOKENS).contains(tokens))
        .ok_or_else(|| {
            (
                400,
                format!("Enter a whole number from {MIN_CONTEXT_TOKENS} to {MAX_CONTEXT_TOKENS}."),
            )
        })?;
    shared.context_tokens.store(tokens, Ordering::Relaxed);
    Ok((200, json!({"tokens": tokens})))
}

fn operator_preferences(shared: &Shared, request: &Request) -> Reply {
    let cfg = &shared.cfg;
    if !crate::preferences::enabled(cfg) {
        return Err((
            403,
            "Operator preferences are available in local unmanaged workspaces.".into(),
        ));
    }
    let id = identity::load(cfg).map_err(|_| (403, "Workspace identity is unavailable.".into()))?;
    let value = if request.method == "GET" {
        let profile = crate::preferences::load(cfg, &id)
            .map_err(|_| (500, "Unable to load operator preferences.".into()))?;
        serde_json::to_value(profile)
    } else {
        let edit = serde_json::from_value(json_body(request)?)
            .map_err(|_| (400, "Choose valid preference options and a scope.".into()))?;
        serde_json::to_value(crate::preferences::save(cfg, &id, edit)?)
    }
    .map_err(|e| server_error(e.to_string()))?;
    Ok((200, value))
}

fn set_effort(shared: &Shared, request: &Request) -> Reply {
    if !local_controls(&shared.cfg) {
        return Err((
            403,
            "Thinking effort is set by the workspace administrator.".into(),
        ));
    }
    let body = json_body(request)?;
    let state = shared
        .transcript
        .lock()
        .map_err(|_| server_error("session state unavailable".into()))?;
    if state.ended || body["model"].as_str() != Some(state.model.as_str()) {
        return Err((
            409,
            "The active model changed or the session ended. Reopen the effort control.".into(),
        ));
    }
    let profile = state.reasoning.ok_or((
        400,
        "This model has no supported thinking effort options.".into(),
    ))?;
    let level = match body["level"].as_str() {
        Some("default") => None,
        Some(level) => Some(
            profile
                .levels()
                .iter()
                .copied()
                .find(|&value| value == level)
                .ok_or((
                    400,
                    "Choose a thinking effort supported by this model.".into(),
                ))?,
        ),
        None => return Err((400, "Choose a thinking effort.".into())),
    };
    shared
        .effort
        .set(&state.model, level)
        .map_err(server_error)?;
    Ok((200, json!({"level": level.unwrap_or("default")})))
}

fn dispatch_job(shared: &Shared, job: Job) -> Reply {
    let sender = shared
        .jobs
        .lock()
        .map_err(|_| server_error("session state unavailable".into()))?
        .clone()
        .ok_or_else(|| (409, "the session is not running".into()))?;
    let mut state = shared
        .transcript
        .lock()
        .map_err(|_| server_error("session state unavailable".into()))?;
    if shared.shutting_down.load(Ordering::SeqCst) {
        return Err((503, "workspace is shutting down".into()));
    }
    if state.ended {
        return Err((409, "the session has ended".into()));
    }
    if state.busy {
        return Err((409, "a turn is already running".into()));
    }
    shared.cancel.store(false, Ordering::SeqCst);
    shared.gate.rearm();
    if shared.shutting_down.load(Ordering::SeqCst) {
        shared.cancel.store(true, Ordering::SeqCst);
        shared.gate.cancel();
        return Err((503, "workspace is shutting down".into()));
    }
    state.busy = true;
    state.since = crate::types::now_unix();
    if matches!(&job, Job::Resume { .. } | Job::ResumeGoal { .. }) {
        state.open_error = None;
    }
    match sender.try_send(job) {
        Ok(()) => Ok((202, json!({"ok": true}))),
        Err(error) => {
            state.busy = false;
            let (status, message) = match error {
                mpsc::error::TrySendError::Full(_) => (503, "the session queue is full"),
                mpsc::error::TrySendError::Closed(_) => (409, "the session is not running"),
            };
            Err((status, message.into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_distinct_and_compare_safely() {
        let a = random_hex(24).unwrap();
        let b = random_hex(24).unwrap();
        let nonce = random_hex(12).unwrap();
        assert_eq!(nonce.len(), 24);
        assert!(a.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(nonce.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(a.len(), 48);
        assert_ne!(a, b);
        assert!(constant_time_eq(&a, &a));
        assert!(!constant_time_eq(&a, &b));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    #[test]
    fn percent_decoding_handles_edges() {
        assert_eq!(percent_decode("run%5F1+x"), "run_1 x");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }
}

#[cfg(test)]
mod live_view_tests {
    use super::*;

    #[test]
    fn a_running_step_reports_its_age_and_never_a_negative_one() {
        let live = [json!({"name": "command", "activity": "running x", "since": 100})];
        assert_eq!(live_view(&live, 142)[0]["secs"], 42);
        assert_eq!(live_view(&live, 90)[0]["secs"], 0);
    }
}
