//! Source-only enterprise queue. Operator-owned launch profiles are kept
//! outside the queue; only their immutable digest and signed scope are stored.
use crate::config::{Config, JResult};
const EXPECTED_ATTEMPT: &str = "JANI_MCP_DISPATCH_EXPECTED_ATTEMPT";
pub(crate) fn expected_attempt() -> JResult<Option<u32>> {
    match std::env::var(EXPECTED_ATTEMPT) {
        Ok(raw) => raw
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 0)
            .map(Some)
            .ok_or("MCP_DISPATCH_ATTEMPT_INVALID".into()),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err("MCP_DISPATCH_ATTEMPT_INVALID".into()),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::types::sha256_hex;
    use jani_store::tasks::{McpDispatchItem, TaskStore};
    use serde_json::{json, Value};
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    use std::{
        fs,
        path::{Path, PathBuf},
        process::{Command, Stdio},
        time::Duration,
    };

    struct Profile {
        args: Vec<String>,
        item: McpDispatchItem,
    }

    fn directory(cfg: &Config) -> JResult<PathBuf> {
        let path = cfg
            .mcp_dispatch_dir
            .as_ref()
            .ok_or("MCP_DISPATCH_DIRECTORY_REQUIRED")?;
        if !path.is_absolute() {
            return Err("MCP_DISPATCH_ABSOLUTE_DIRECTORY_REQUIRED".into());
        }
        let meta = fs::symlink_metadata(path).map_err(|_| "MCP_DISPATCH_DIRECTORY_UNAVAILABLE")?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err("MCP_DISPATCH_DIRECTORY_UNSAFE".into());
        }
        Ok(path.clone())
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LaunchProfile {
        args: Vec<String>,
    }

    fn profile(controller: &Config, dir: &Path, id: &str) -> JResult<Profile> {
        if !crate::types::valid_id(id, 128) || id == "." || id == ".." {
            return Err("MCP_DISPATCH_PROFILE_INVALID".into());
        }
        let raw = crate::mcp::read_bounded(&dir.join(format!("{id}.json")), 128 * 1024, true)?;
        let profile: LaunchProfile =
            serde_json::from_str(&raw).map_err(|_| "MCP_DISPATCH_PROFILE_INVALID")?;
        let args = profile.args;
        if args.len() < 2
            || args.len() > 256
            || args[0] != "run"
            || args.iter().any(|a| a.len() > 65536 || a.contains('\0'))
        {
            return Err("MCP_DISPATCH_PROFILE_INVALID".into());
        }
        let cfg = Config::from_args(&args).map_err(|_| "MCP_DISPATCH_PROFILE_CONFIG_INVALID")?;
        if cfg.command != "run"
            || cfg.prompt.as_ref() != args.get(1)
            || !cfg.mcp_agent_only
            || cfg.mcp_supervise
            || cfg.mcp_assignment_path.is_none()
            || cfg.mcp_dispatch_dir.is_some()
            || cfg.run_id.is_some()
            || !cfg.positional.is_empty()
            || cfg.sub.is_some()
            || cfg.tenant != controller.tenant
            || cfg.state_dir != controller.state_dir
        {
            return Err("MCP_DISPATCH_PROFILE_SCOPE_INVALID".into());
        }
        let who = crate::identity::load(&cfg)?;
        let engine = crate::policy::PolicyEngine::load(&cfg)?;
        engine
            .authority_window(Some(&who))
            .require_current()
            .map_err(|e| e.to_string())?;
        let binding = crate::mcp::recovery_binding(&cfg, &who, &engine)?;
        let assignment = crate::mcp_manager::read_grant(&cfg)?.ok_or("MCP_ASSIGNMENT_REQUIRED")?;
        let digest = assignment.digest()?;
        // Reverify the identical envelope under a pin to avoid a replacement
        // between the binding check and the metadata extraction.
        let mut pinned = cfg.clone();
        pinned.mcp_assignment_expected_digest = Some(digest.clone());
        if crate::mcp::recovery_binding(&pinned, &who, &engine)? != binding {
            return Err("MCP_DISPATCH_BINDING_CHANGED".into());
        }
        let item = McpDispatchItem {
            tenant: who.tenant,
            task_id: cfg.task_id.clone().ok_or("MCP_DISPATCH_TASK_REQUIRED")?,
            profile: id.into(),
            profile_digest: sha256_hex(raw.as_bytes()),
            binding,
            assignment_digest: digest,
            nonce: assignment.grant.nonce,
            status: "queued".into(),
            attempt: 0,
        };
        Ok(Profile { args, item })
    }

    fn visible(item: &McpDispatchItem) -> Value {
        json!({"taskId":item.task_id,"profile":item.profile,"status":item.status,"attempt":item.attempt,"assignmentDigest":item.assignment_digest})
    }
    fn finish(controller: &Config, item: &mut McpDispatchItem, status: &str) -> JResult<Value> {
        let mut store = TaskStore::open(&controller.state_dir)?;
        let status = if store.mcp_dispatch_revoked(&item.tenant, &item.task_id)? {
            "revoked"
        } else {
            status
        };
        store.finish_mcp_dispatch(item, status)?;
        item.status = status.into();
        Ok(visible(item))
    }

    fn process(
        controller: &Config,
        dir: &Path,
        mut item: McpDispatchItem,
    ) -> JResult<Option<Value>> {
        let mut lock_cfg = controller.clone();
        lock_cfg.task_id = Some(item.task_id.clone());
        let _lock = match crate::mcp_supervisor::lock(&lock_cfg, "dispatch") {
            Ok(lock) => lock,
            Err(e) if e == "MCP_SUPERVISOR_TASK_ALREADY_ACTIVE" => return Ok(None),
            Err(e) => return Err(e),
        };
        // A child holds the normal worker lock, even after a controller
        // crash. Never take over while a live worker still owns it.
        match crate::mcp_supervisor::worker_lock(&lock_cfg) {
            Ok(lock) => drop(lock),
            Err(e) if e == "MCP_SUPERVISOR_TASK_ALREADY_ACTIVE" => return Ok(None),
            Err(e) => return Err(e),
        }
        let mut store = TaskStore::open(&controller.state_dir)?;
        // A stale list read must not claim a later generation.
        let Some(current) = store
            .list_mcp_dispatch(&item.tenant, true)?
            .into_iter()
            .find(|r| r.task_id == item.task_id)
        else {
            return Ok(None);
        };
        if current != item {
            return Ok(None);
        }
        if store.mcp_dispatch_revoked(&item.tenant, &item.task_id)? {
            drop(store);
            return finish(controller, &mut item, "revoked").map(Some);
        }
        let cp = store.load(&item.tenant, &item.task_id)?;
        // Reconcile only independently persisted terminal state. Process
        // exit status, model text and stdout are never completion evidence.
        if let Some(cp) = cp.as_ref() {
            if matches!(
                cp.status.as_str(),
                "completed" | "paused" | "awaiting_certification"
            ) {
                if item.status == cp.status {
                    return Ok(None);
                }
                let status = cp.status.clone();
                drop(store);
                return finish(controller, &mut item, &status).map(Some);
            }
        }
        if item.status == "awaiting_certification" {
            drop(store);
            return finish(controller, &mut item, "reconciliation_required").map(Some);
        }
        let loaded = match profile(controller, dir, &item.profile) {
            Ok(p)
                if p.item.profile_digest == item.profile_digest
                    && p.item.binding == item.binding
                    && p.item.assignment_digest == item.assignment_digest
                    && p.item.task_id == item.task_id =>
            {
                p
            }
            _ => {
                drop(store);
                return finish(controller, &mut item, "reconciliation_required").map(Some);
            }
        };
        let mut args = loaded.args;
        if let Some(cp) = cp {
            // Only interrupted running sessions with a valid safe boundary
            // may be resumed; ready/failed/blocked and uncertain ordinary
            // batches are quarantined.
            let safe = cp.status == "running"
                && store
                    .restricted_mcp_recovery_status(
                        &item.tenant,
                        &item.task_id,
                        &cp.principal,
                        &cp.purpose,
                        &cp.workspace,
                        &item.binding,
                    )
                    .is_ok_and(|s| s["recoverable"] == true);
            if !safe {
                drop(store);
                return finish(controller, &mut item, "reconciliation_required").map(Some);
            }
            args.remove(1);
            args[0] = "resume".into();
        }
        let attempt = match store.claim_mcp_dispatch(&item) {
            Ok(n) => n,
            Err(e) if e == "MCP_DISPATCH_ATTEMPT_LIMIT_OR_TERMINAL" => {
                drop(store);
                return finish(controller, &mut item, "reconciliation_required").map(Some);
            }
            Err(e) => return Err(e),
        };
        item.status = "running".into();
        item.attempt = attempt;
        drop(store);
        args.push("--mcp-supervise".into());
        let exe = std::env::current_exe().map_err(|_| "MCP_DISPATCH_EXECUTABLE_UNAVAILABLE")?;
        let mut child = Command::new(exe);
        child
            .args(args)
            .env(EXPECTED_ATTEMPT, attempt.to_string())
            .env("JANI_MCP_SUPERVISOR_EXPECTED_BINDING", &item.binding)
            .env_remove("JANI_MCP_SUPERVISOR_EXPECTED_EPOCH")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let parent = unsafe { libc::getpid() };
        unsafe {
            child.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        let _exit = child.status();
        let store = TaskStore::open(&controller.state_dir)?;
        let status = store.load(&item.tenant, &item.task_id)?.map(|cp| cp.status);
        drop(store);
        // The supervisor handled permitted crash retries. No blind retry on
        // nonzero exits or a normal return without a durable terminal state.
        let final_status = match status.as_deref() {
            Some("completed") => "completed",
            Some("paused") => "paused",
            Some("awaiting_certification") => "awaiting_certification",
            _ => "reconciliation_required",
        };
        finish(controller, &mut item, final_status).map(Some)
    }

    fn once(cfg: &Config, dir: &Path) -> JResult<Option<Value>> {
        if jani_core::kill::is_killed(&cfg.state_dir, &cfg.tenant)?.is_some() {
            return Err("MCP_DISPATCH_TENANT_KILLED".into());
        }
        let items = TaskStore::open(&cfg.state_dir)?.list_mcp_dispatch(&cfg.tenant, true)?;
        for item in items {
            if let Some(value) = process(cfg, dir, item)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    pub(super) fn run(cfg: &Config) -> JResult<()> {
        let dir = directory(cfg)?;
        let sub = cfg
            .sub
            .as_deref()
            .ok_or("MCP_DISPATCH_SUBCOMMAND_REQUIRED")?;
        if sub == "dispatch-enqueue" {
            if cfg.positional.len() != 1 {
                return Err("MCP_DISPATCH_PROFILE_REQUIRED".into());
            }
            let loaded = profile(cfg, &dir, &cfg.positional[0])?;
            let inserted = TaskStore::open(&cfg.state_dir)?.enqueue_mcp_dispatch(&loaded.item)?;
            return crate::print_json(
                &json!({"enqueued":inserted,"taskId":loaded.item.task_id,"profile":loaded.item.profile,"networkInvoked":false}),
            );
        }
        if !cfg.positional.is_empty() {
            return Err("MCP_DISPATCH_UNEXPECTED_ARGUMENTS".into());
        }
        match sub {
            "dispatch-status" => {
                let store = TaskStore::open(&cfg.state_dir)?;
                let items = store.list_mcp_dispatch(&cfg.tenant, false)?;
                let mut out = Vec::new();
                for item in &items {
                    let mut value = visible(item);
                    value["taskStatus"] =
                        json!(store.load(&item.tenant, &item.task_id)?.map(|cp| cp.status));
                    value["revoked"] =
                        json!(store.mcp_dispatch_revoked(&item.tenant, &item.task_id)?);
                    out.push(value);
                }
                crate::print_json(
                    &json!({"items":out,"limit":256,"possiblyTruncated":items.len()==256,"networkInvoked":false}),
                )
            }
            "dispatch-once" => {
                crate::print_json(&once(cfg, &dir)?.unwrap_or(json!({"status":"idle"})))
            }
            "dispatch-watch" => loop {
                if let Some(value) = once(cfg, &dir)? {
                    println!("{}", value);
                } else {
                    std::thread::sleep(Duration::from_millis(500));
                }
            },
            _ => Err("MCP_DISPATCH_UNKNOWN_SUBCOMMAND".into()),
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn run(cfg: &Config) -> JResult<()> {
    linux::run(cfg)
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn run(_cfg: &Config) -> JResult<()> {
    Err("MCP_DISPATCH_LINUX_ONLY".into())
}
