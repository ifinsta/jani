//! Local workspace switching. Each folder owns an independent session and origin.

use super::{json_body, new_workspace, serve_workspace, Listener, Reply, Request, Shared};
use crate::config::{defaults, Config};
use crate::skills::Catalog;
use serde_json::json;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const MAX_OPEN_WORKTREES: usize = 16;
const MAX_BROWSE_FOLDERS: usize = 300;
const MAX_BROWSE_ENTRIES: usize = 5_000;

struct OpenWorktree {
    root: PathBuf,
    url: String,
    server: JoinHandle<()>,
}

pub(super) struct Worktrees {
    original: PathBuf,
    original_state: PathBuf,
    max_connections: usize,
    opened: Mutex<Vec<OpenWorktree>>,
    shutdown: watch::Sender<bool>,
}

impl Worktrees {
    pub(super) fn new(cfg: &Config, max_connections: usize) -> Self {
        Self {
            original: cfg.root.clone(),
            original_state: cfg
                .state_dir
                .canonicalize()
                .unwrap_or_else(|_| cfg.state_dir.clone()),
            max_connections,
            opened: Mutex::new(Vec::new()),
            shutdown: watch::channel(false).0,
        }
    }

    pub(super) async fn stop(&self) {
        self.shutdown.send_replace(true);
        let opened = self
            .opened
            .lock()
            .map(|mut opened| std::mem::take(&mut *opened))
            .unwrap_or_default();
        for worktree in opened {
            let _ = worktree.server.await;
        }
    }
}

fn pool(shared: &Shared) -> Result<&Arc<Worktrees>, (u16, String)> {
    shared.worktrees.as_ref().ok_or_else(|| {
        (
            403,
            "Folder selection is available in a local workspace.".into(),
        )
    })
}

pub(super) fn list(shared: &Shared) -> Reply {
    let opened = pool(shared)?.opened.lock().map_err(|_| unavailable())?;
    let paths = opened
        .iter()
        .filter(|entry| entry.root != shared.cfg.root && !entry.server.is_finished())
        .map(|entry| path_text(&entry.root))
        .collect::<Vec<_>>();
    Ok((200, json!({"paths": paths})))
}

pub(super) fn browse(shared: &Shared, request: &Request) -> Reply {
    let worktrees = pool(shared)?;
    let body = json_body(request)?;
    if body.get("path").is_some_and(serde_json::Value::is_null) {
        let mut folders = Vec::new();
        if let Some(parent) = shared.cfg.root.parent() {
            folders.push(folder_entry("Workspace’s parent", parent));
        }
        if let Some(home) = crate::config::home_dir().filter(|path| local_absolute_path(path)) {
            folders.push(folder_entry("Home", &home));
        }
        for drive in local_roots() {
            folders.push(folder_entry(&path_text(&drive), &drive));
        }
        return Ok((
            200,
            json!({"path": null, "parent": null, "folders": folders}),
        ));
    }
    let path = selected_folder(&body)?;
    if path.starts_with(&worktrees.original_state) || path.starts_with(&workspace_state_base()?) {
        return Err(state_path_error());
    }
    let mut folders = Vec::new();
    let mut incomplete = false;
    let entries =
        std::fs::read_dir(&path).map_err(|_| (400, "That folder could not be listed.".into()))?;
    for (index, entry) in entries.enumerate() {
        if index == MAX_BROWSE_ENTRIES {
            incomplete = true;
            break;
        }
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with('.')
            || name.chars().any(char::is_control)
            || crate::config::protected_component(name)
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
            || entry.path() == worktrees.original_state
        {
            continue;
        }
        folders.push((name.to_owned(), entry.path()));
    }
    folders.sort_unstable_by(|a, b| {
        a.0.to_lowercase()
            .cmp(&b.0.to_lowercase())
            .then(a.0.cmp(&b.0))
    });
    incomplete |= folders.len() > MAX_BROWSE_FOLDERS;
    let folders = folders
        .into_iter()
        .take(MAX_BROWSE_FOLDERS)
        .map(|(name, path)| folder_entry(&name, &path))
        .collect::<Vec<_>>();
    Ok((
        200,
        json!({"path": path_text(&path), "parent": path.parent().map(path_text),
        "folders": folders, "incomplete": incomplete}),
    ))
}

fn folder_entry(name: &str, path: &Path) -> serde_json::Value {
    json!({"name": name, "path": path_text(path)})
}

pub(super) fn open(shared: &Shared, request: &Request) -> Reply {
    let worktrees = pool(shared)?;
    let root = selected_folder(&json_body(request)?)?;
    if root == worktrees.original {
        return Err((409, "This project is open in the original Jani tab.".into()));
    }
    if root == shared.cfg.root {
        return Err((409, "This project is already open in this tab.".into()));
    }
    if root.starts_with(&worktrees.original_state) || worktrees.original_state.starts_with(&root) {
        return Err(state_path_error());
    }

    let mut opened = worktrees.opened.lock().map_err(|_| unavailable())?;
    if *worktrees.shutdown.borrow() {
        return Err((503, "Jani is shutting down.".into()));
    }
    opened.retain(|entry| !entry.server.is_finished());
    if let Some(entry) = opened.iter().find(|entry| entry.root == root) {
        return Ok((200, json!({"url": entry.url})));
    }
    if opened.len() >= MAX_OPEN_WORKTREES {
        return Err((
            409,
            "This Jani process has reached its open project limit.".into(),
        ));
    }

    let cfg = project_config(&shared.cfg, &root)?;
    let catalog = Catalog::load(&cfg).map_err(|_| unavailable())?;
    let listener = std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| unavailable())?;
    listener.set_nonblocking(true).map_err(|_| unavailable())?;
    let host = listener
        .local_addr()
        .map_err(|_| unavailable())?
        .to_string();
    let listener = TcpListener::from_std(listener).map_err(|_| unavailable())?;
    let child = new_workspace(
        cfg,
        catalog,
        vec![host.clone()],
        Some(Arc::clone(worktrees)),
    )
    .map_err(|_| unavailable())?;
    let url = format!("http://{host}/#token={}", child.token);
    let mut shutdown = worktrees.shutdown.subscribe();
    let max_connections = worktrees.max_connections;
    let server = tokio::spawn(async move {
        let signal = async move {
            let _ = shutdown.wait_for(|stopping| *stopping).await;
            Ok(())
        };
        if let Err(error) =
            serve_workspace(Listener::Tcp(listener), child, max_connections, signal).await
        {
            eprintln!("jani: switched workspace stopped: {error}");
        }
    });
    opened.push(OpenWorktree {
        root,
        url: url.clone(),
        server,
    });
    Ok((201, json!({"url": url})))
}

fn project_config(source: &Config, root: &Path) -> Result<Config, (u16, String)> {
    let key = crate::types::sha256_hex(root.as_os_str().as_encoded_bytes());
    // Keep session files out of the selected folder. Its files and settings
    // cannot supply startup credentials, authority or a state directory.
    let state_base = workspace_state_base()?;
    if state_base.starts_with(root) || root.starts_with(&state_base) {
        return Err(state_path_error());
    }
    Ok(Config {
        command: "ui".into(),
        root: root.to_path_buf(),
        state_dir: state_base.join(key),
        model: source.model.clone(),
        api_base: source.api_base.clone(),
        api_key: source.api_key.clone(),
        credential_origin: source.credential_origin.clone(),
        credential_env_names: source.credential_env_names.clone(),
        protocol: source.protocol,
        protocol_explicit: source.protocol_explicit,
        max_output_tokens: source.max_output_tokens,
        output_limit_explicit: source.output_limit_explicit,
        max_steps: source.max_steps,
        context_tokens: source.context_tokens,
        project_instructions: source.project_instructions,
        permissions: source.permissions.clone(),
        tenant: source.tenant.clone(),
        principal: source.principal.clone(),
        purpose: source.purpose.clone(),
        provider_region: source.provider_region.clone(),
        provider_class: source.provider_class.clone(),
        permission_mode: Arc::new(crate::permissions::ModeCell::new(
            crate::permissions::Mode::Manual,
            false,
        )),
        mcp_disabled: true,
        vision: Some(false),
        ..Config::baseline()
    })
}

fn workspace_state_base() -> Result<PathBuf, (u16, String)> {
    let home = crate::config::home_dir()
        .filter(|path| path.is_absolute())
        .and_then(|path| path.canonicalize().ok())
        .ok_or_else(unavailable)?;
    let base = home.join(defaults::STATE_DIR_NAME).join("ui-workspaces");
    Ok(base.canonicalize().unwrap_or(base))
}

fn state_path_error() -> (u16, String) {
    (
        400,
        "Choose a folder separate from Jani’s workspace state.".into(),
    )
}

fn selected_folder(body: &serde_json::Value) -> Result<PathBuf, (u16, String)> {
    let invalid = || (400, "Enter an absolute path to a local folder.".into());
    let path = body["path"]
        .as_str()
        .filter(|path| path.len() <= 4096 && !path.chars().any(char::is_control))
        .map(Path::new)
        .filter(|path| local_absolute_path(path))
        .ok_or_else(invalid)?;
    let protected = |path: &Path| {
        path.components().any(|part| {
        matches!(part, Component::Normal(name) if crate::config::protected_component(&name.to_string_lossy()))
    })
    };
    let denied = || (400, "That folder is protected.".into());
    if protected(path) {
        return Err(denied());
    }
    let root = path
        .canonicalize()
        .map_err(|_| (400, "That folder could not be opened.".into()))?;
    if !local_absolute_path(&root) || root.to_str().is_none() || !root.is_dir() {
        return Err(invalid());
    }
    if protected(&root) {
        return Err(denied());
    }
    Ok(root)
}

fn local_absolute_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::path::Prefix;
        matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(disk) | Prefix::VerbatimDisk(disk) if local_drive(disk)))
    }
    #[cfg(not(windows))]
    true
}

#[cfg(windows)]
fn local_drive(disk: u8) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
    };
    let root = [u16::from(disk), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: root is a nul-terminated UTF-16 drive path.
    matches!(
        unsafe { GetDriveTypeW(root.as_ptr()) },
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK
    )
}

fn local_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        (b'A'..=b'Z')
            .filter(|&disk| local_drive(disk))
            .map(|disk| PathBuf::from(format!("{}:\\", char::from(disk))))
            .collect()
    }
    #[cfg(not(windows))]
    vec![PathBuf::from("/")]
}

fn path_text(path: &Path) -> String {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    text.to_string()
}

fn unavailable() -> (u16, String) {
    (503, "The project workspace could not be started.".into())
}
