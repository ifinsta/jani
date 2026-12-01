//! Explicit local supervisor for restricted MCP sessions. It does not retry
//! uncertain remote invocations or turn ordinary failures into retry loops.
use crate::config::{Config, JResult};
use std::fs::File;
const EXPECTED_EPOCH: &str = "JANI_MCP_SUPERVISOR_EXPECTED_EPOCH";
const EXPECTED_BINDING: &str = "JANI_MCP_SUPERVISOR_EXPECTED_BINDING";

pub(crate) fn expected_epoch() -> JResult<Option<u64>> {
    match std::env::var(EXPECTED_EPOCH) {
        Ok(value) => value
            .parse::<u64>()
            .map(Some)
            .map_err(|_| "MCP_SUPERVISOR_EXPECTED_EPOCH_INVALID".into()),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => Err("MCP_SUPERVISOR_EXPECTED_EPOCH_INVALID".into()),
    }
}

pub(crate) fn require_expected_binding(binding: &str) -> JResult<()> {
    match std::env::var(EXPECTED_BINDING) {
        Ok(value) if value == binding => Ok(()),
        Err(std::env::VarError::NotPresent) => Ok(()),
        _ => Err("MCP_SUPERVISOR_BINDING_CHANGED".into()),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn lock(cfg: &Config, kind: &str) -> JResult<File> {
    use std::fs::{self, DirBuilder, OpenOptions, TryLockError};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    let task = cfg
        .task_id
        .as_deref()
        .ok_or("MCP_SUPERVISOR_TASK_REQUIRED")?;
    fs::create_dir_all(&cfg.state_dir).map_err(|e| e.to_string())?;
    let root = fs::symlink_metadata(&cfg.state_dir).map_err(|e| e.to_string())?;
    if !root.is_dir() || root.uid() != unsafe { libc::geteuid() } {
        return Err("MCP_SUPERVISOR_STATE_UNSAFE".into());
    }
    let dir = cfg.state_dir.join("mcp-supervisor");
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.to_string()),
    }
    let metadata = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err("MCP_SUPERVISOR_LOCK_DIRECTORY_UNSAFE".into());
    }
    let digest = crate::types::sha256_hex(format!("{}\0{task}", cfg.tenant).as_bytes());
    let path = dir.join(format!("{kind}-{digest}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
    {
        return Err("MCP_SUPERVISOR_LOCK_UNSAFE".into());
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err("MCP_SUPERVISOR_TASK_ALREADY_ACTIVE".into()),
        Err(TryLockError::Error(e)) => Err(e.to_string()),
    }
}

pub(crate) fn worker_lock(cfg: &Config) -> JResult<Option<File>> {
    #[cfg(target_os = "linux")]
    {
        lock(cfg, "worker").map(Some)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
fn restart_signal(signal: Option<i32>) -> Option<i32> {
    signal.filter(|s| {
        matches!(
            *s,
            libc::SIGILL
                | libc::SIGABRT
                | libc::SIGBUS
                | libc::SIGFPE
                | libc::SIGKILL
                | libc::SIGSEGV
        )
    })
}

#[cfg(target_os = "linux")]
fn child_args(cfg: &Config, mut args: Vec<String>) -> JResult<(Vec<String>, Vec<String>)> {
    if args.last().map(String::as_str) != Some("--mcp-supervise")
        || args.first().map(String::as_str) != Some(cfg.command.as_str())
    {
        return Err("MCP_SUPERVISOR_REQUIRES_COMMAND_FIRST_AND_FLAG_LAST".into());
    }
    args.pop();
    if args.iter().any(|a| a == "--mcp-supervise") {
        return Err("MCP_SUPERVISOR_DUPLICATE_FLAG".into());
    }
    let mut resume = args.clone();
    if cfg.command == "run" {
        if args.get(1) != cfg.prompt.as_ref() {
            return Err("MCP_SUPERVISOR_REQUIRES_INLINE_RUN_PROMPT".into());
        }
        resume.remove(1);
        resume[0] = "resume".into();
    }
    let parsed = Config::from_args(&resume)?;
    if parsed.command != "resume"
        || !parsed.mcp_agent_only
        || parsed.mcp_supervise
        || parsed.task_id != cfg.task_id
        || parsed.tenant != cfg.tenant
        || parsed.root != cfg.root
        || parsed.state_dir != cfg.state_dir
    {
        return Err("MCP_SUPERVISOR_RESUME_SCOPE_MISMATCH".into());
    }
    Ok((args, resume))
}

#[cfg(target_os = "linux")]
fn authority(cfg: &Config) -> JResult<(crate::identity::VerifiedIdentity, String)> {
    let who = crate::identity::load(cfg)?;
    let policy = crate::policy::PolicyEngine::load(cfg)?;
    policy
        .authority_window(Some(&who))
        .require_current()
        .map_err(|e| e.to_string())?;
    let binding = crate::mcp::recovery_binding(cfg, &who, &policy)?;
    Ok((who, binding))
}

#[cfg(target_os = "linux")]
pub(crate) fn run(cfg: &Config) -> JResult<()> {
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::process::Command;
    let (initial, resume) = child_args(cfg, std::env::args().skip(1).collect())?;
    let (who, binding) = authority(cfg)?;
    require_expected_binding(&binding)?;
    let task = cfg
        .task_id
        .as_deref()
        .ok_or("MCP_SUPERVISOR_TASK_REQUIRED")?;
    let _supervisor = lock(cfg, "supervisor")?;
    // Refuse an already running worker, even for an explicit resume. The
    // actual child holds its own lock until exit, including if we disappear.
    drop(lock(cfg, "worker")?);
    let mut expected = if cfg.command == "resume" {
        let store = jani_store::tasks::TaskStore::open(&cfg.state_dir)?;
        let status = store.restricted_mcp_recovery_status(
            &who.tenant,
            task,
            &who.principal,
            &cfg.purpose,
            &cfg.root.display().to_string(),
            &binding,
        )?;
        if status["recoverable"] != true {
            return Err("MCP_SUPERVISOR_RECONCILIATION_REQUIRED".into());
        }
        Some(
            status["epoch"]
                .as_u64()
                .ok_or("MCP_SUPERVISOR_EPOCH_INVALID")?,
        )
    } else {
        None
    };
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut args = &initial;
    loop {
        // Validate each launch. Scope changes are never treated as retries.
        let (_, current) = authority(cfg)?;
        if current != binding {
            return Err("MCP_SUPERVISOR_BINDING_CHANGED".into());
        }
        let child_epoch = expected
            .map_or(Some(1), |e| e.checked_add(1))
            .ok_or("MCP_RECOVERY_EPOCH_EXHAUSTED")?;
        let mut command = Command::new(&executable);
        command
            .args(args)
            .env(EXPECTED_BINDING, &binding)
            .env_remove(EXPECTED_EPOCH);
        if let Some(epoch) = expected {
            command.env(EXPECTED_EPOCH, epoch.to_string());
        }
        // Linux parent-death signal closes the orphan-worker gap when the
        // supervisor itself is terminated. Check the parent PID after
        // registration to close the fork-to-prctl race. Only syscalls here.
        let parent = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        let status = command
            .status()
            .map_err(|e| format!("MCP_SUPERVISOR_LAUNCH_FAILED: {e}"))?;
        if status.success() {
            return Ok(());
        }
        let signal =
            restart_signal(status.signal()).ok_or("MCP_SUPERVISOR_CHILD_FAILED_NO_RETRY")?;
        let (_, current) = authority(cfg)?;
        if current != binding {
            return Err("MCP_SUPERVISOR_BINDING_CHANGED".into());
        }
        let mut store = jani_store::tasks::TaskStore::open(&cfg.state_dir)?;
        let attempt =
            store.reserve_mcp_restart(&who.tenant, task, child_epoch, &binding, signal)?;
        drop(store);
        eprintln!(
            "jani: restricted worker crashed; reserved supervised restart {attempt}/{}",
            jani_store::tasks::MAX_MCP_RESTARTS
        );
        // Retry allowance is durable and the next child must claim exactly
        // this epoch. Another claimant in the gap cannot be superseded.
        expected = Some(child_epoch);
        args = &resume;
        std::thread::sleep(std::time::Duration::from_millis(100u64 << (attempt - 1)));
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn run(_cfg: &Config) -> JResult<()> {
    Err("MCP_SUPERVISOR_LINUX_ONLY".into())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn only_abnormal_crash_signals_restart() {
        for s in [
            libc::SIGILL,
            libc::SIGABRT,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGKILL,
            libc::SIGSEGV,
        ] {
            assert_eq!(restart_signal(Some(s)), Some(s));
        }
        for s in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGPIPE,
        ] {
            assert_eq!(restart_signal(Some(s)), None);
        }
        assert_eq!(restart_signal(None), None);
    }

    #[test]
    fn local_task_lock_excludes_other_workers_and_releases_on_drop() {
        let mut cfg = Config::baseline();
        cfg.state_dir = std::env::temp_dir().join(crate::types::new_id("mcp-supervisor-lock"));
        cfg.task_id = Some("task".into());
        let worker = worker_lock(&cfg).unwrap().unwrap();
        assert!(worker_lock(&cfg).is_err());
        let supervisor = lock(&cfg, "supervisor").unwrap();
        assert!(lock(&cfg, "supervisor").is_err());
        drop(worker);
        assert!(worker_lock(&cfg).is_ok());
        drop(supervisor);
        std::fs::remove_dir_all(cfg.state_dir).unwrap();
    }
}
