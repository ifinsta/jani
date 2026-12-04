//! jani-cloud: a prototype single-container front end for Jani.
//!
//! People sign in with ifinsta (`ifinsta-auth`, against ifinsta accounts). Each signed-in
//! person is proxied to their own `jani ui` process. The browser never sees that
//! process's token and cannot reach any other person's.

mod approvals;
mod auth;
mod cgroup;
mod controls;
mod egress;
mod intake;
mod organisation;
mod proxy;
mod scim;
mod secure_fs;
mod workspace;

use anyhow::{Context, Result};
use auth::{MaybePerson, Person};
use axum::{
    extract::{FromRef, Request, State},
    http::{header, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, get, post},
    Json, Router,
};
use cgroup::{Limits, Mode};
use ifinsta_auth::{AccountsClient, Config, MemoryStore};
use ifinsta_auth_axum::SensitiveAuthUser;
use serde::Deserialize;
use serde_json::json;
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use workspace::{Failure, Manager, NetMode, Sandbox, Settings};

pub struct App {
    pub manager: Arc<Manager>,
    /// Exact origin of the registered redirect URI; the only Origin we accept.
    pub origin: String,
    pub tenant: String,
    pub organisation: Option<organisation::Scope>,
    /// Lowercase-hex SHA-256 of the SCIM bearer token. SCIM routes answer 404 when this is unset.
    pub scim_token_sha256: Option<String>,
    pub allow_consent_proxy: bool,
    pub inbox_dir: Option<PathBuf>,
    pub approvers: approvals::Approvers,
    pub profiles: approvals::Profiles,
    pub data_dir: PathBuf,
    pub self_bin: PathBuf,
    pub uid_isolation: bool,
}

#[derive(Clone, FromRef)]
struct AppState {
    auth: Arc<AccountsClient>,
    app: Arc<App>,
}

fn env_list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.into())
        .split([',', ' '])
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .collect()
}

fn settings_from_env() -> Result<Settings> {
    let sandbox = match std::env::var("JANI_CLOUD_SANDBOX").as_deref() {
        Ok("off") => Sandbox::Off,
        Ok("auto") => Sandbox::Auto,
        Ok("bwrap") | Err(_) => Sandbox::Bwrap,
        Ok(other) => anyhow::bail!("JANI_CLOUD_SANDBOX must be bwrap, auto or off, not {other:?}"),
    };
    let net = match std::env::var("JANI_CLOUD_NET").as_deref() {
        Ok("shared") => NetMode::Shared,
        Ok("isolated") => NetMode::Isolated,
        Ok("auto") | Err(_) => NetMode::Auto,
        Ok(other) => {
            anyhow::bail!("JANI_CLOUD_NET must be auto, isolated or shared, not {other:?}")
        }
    };
    let quotas = match std::env::var("JANI_CLOUD_QUOTAS").as_deref() {
        Ok("require") => Mode::Require,
        Ok("off") => Mode::Off,
        Ok("auto") | Err(_) => Mode::Auto,
        Ok(other) => anyhow::bail!("JANI_CLOUD_QUOTAS must be require, auto or off, not {other:?}"),
    };
    let number = |name: &str, default: u64| -> Result<u64> {
        match std::env::var(name) {
            Ok(v) => v
                .parse()
                .with_context(|| format!("{name} must be a number")),
            Err(_) => Ok(default),
        }
    };
    // 0 means "no limit".
    let limit = |name: &str, default: u64| -> Result<Option<u64>> {
        Ok(Some(number(name, default)?).filter(|v| *v > 0))
    };
    let cpus = match std::env::var("JANI_CLOUD_LIMIT_CPUS") {
        Ok(v) => Some(
            v.parse::<f64>()
                .with_context(|| "JANI_CLOUD_LIMIT_CPUS must be a number")?,
        )
        .filter(|v| *v > 0.0),
        Err(_) => None,
    };
    Ok(Settings {
        data_dir: PathBuf::from(
            std::env::var("JANI_CLOUD_DATA").unwrap_or_else(|_| "./data".into()),
        ),
        jani_bin: PathBuf::from(
            std::env::var("JANI_CLOUD_JANI_BIN").unwrap_or_else(|_| "jani".into()),
        ),
        self_bin: std::env::current_exe().context("cannot find this executable")?,
        jani_args: std::env::var("JANI_CLOUD_JANI_ARGS")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        passthrough_env: env_list(
            "JANI_CLOUD_PASSTHROUGH_ENV",
            "JANI_API_KEY,JANI_API_BASE,JANI_MODEL",
        ),
        template: std::env::var("JANI_CLOUD_TEMPLATE").ok().map(PathBuf::from),
        settings_file: std::env::var("JANI_CLOUD_SETTINGS").ok().map(PathBuf::from),
        max_active: number("JANI_CLOUD_MAX_ACTIVE", 8)? as usize,
        max_waiting: usize::try_from(number("JANI_CLOUD_MAX_WAITING", 0)?)
            .context("JANI_CLOUD_MAX_WAITING is too large")?,
        idle_ttl: Duration::from_secs(number("JANI_CLOUD_IDLE_SECONDS", 1800)?),
        sandbox,
        uid_base: match std::env::var("JANI_CLOUD_UID_BASE") {
            Ok(v) => Some(v.parse().context("JANI_CLOUD_UID_BASE must be a number")?),
            Err(_) => None,
        },
        net,
        egress_allow: env_list("JANI_CLOUD_EGRESS_ALLOW", ""),
        limits: Limits {
            memory_mb: limit("JANI_CLOUD_LIMIT_MEMORY_MB", 1024)?,
            pids: limit("JANI_CLOUD_LIMIT_PIDS", 256)?,
            cpus,
            open_files: limit("JANI_CLOUD_LIMIT_OPEN_FILES", 1024)?,
            disk_mb: limit("JANI_CLOUD_LIMIT_DISK_MB", 2048)?,
        },
        quotas,
        disk_check: Duration::from_secs(number("JANI_CLOUD_DISK_CHECK_SECONDS", 10)?.max(1)),
    })
}

#[cfg(unix)]
fn is_root() -> bool {
    // SAFETY-free check: root owns /proc/self.
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid() == 0)
        .unwrap_or(false)
}
#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

fn main() -> Result<()> {
    // `jani-cloud sandbox-init ...` runs inside a workspace's sandbox as its network relay.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("sandbox-init") {
        return sandbox_init(&args[2..]);
    }
    // `jani-cloud decide-approval ...` runs as the requester's own Unix user.
    if args.get(1).map(String::as_str) == Some("decide-approval") {
        return approvals::helper(&args[2..]);
    }
    if args.get(1).map(String::as_str) == Some("org-admin") {
        if args.len() != 3 || !is_root() {
            anyhow::bail!("org-admin requires root and one operation: enroll, disable, offboard, attest-region or purge");
        }
        use std::io::Read;
        let config = Config::from_env()?;
        let settings = settings_from_env()?;
        let data = &settings.data_dir;
        std::fs::create_dir_all(data)?;
        secure_fs::control_dir(data, false)?;
        let data = std::fs::canonicalize(data)?;
        let _lock = organisation::instance_lock(&data)?;
        let tenant = std::env::var("JANI_CLOUD_TENANT").context("explicit tenant required")?;
        let department =
            std::env::var("JANI_CLOUD_DEPARTMENT").context("explicit department required")?;
        let scope = organisation::Scope::configure(
            &data,
            &tenant,
            &department,
            &config.issuer,
            &config.client_id,
        )?;
        let mut input = Vec::new();
        std::io::stdin()
            .take(16 * 1024 + 1)
            .read_to_end(&mut input)?;
        println!("{}", organisation::administer(&scope, &args[2], &input)?);
        return Ok(());
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

fn sandbox_init(args: &[String]) -> Result<()> {
    let (mut socket, mut listen) = (None, None);
    let mut it = args.iter();
    let mut command: Vec<String> = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--socket" => socket = it.next().cloned(),
            "--listen" => listen = it.next().cloned(),
            "--" => {
                command = it.cloned().collect();
                break;
            }
            other => anyhow::bail!("sandbox-init: unexpected argument {other:?}"),
        }
    }
    let code = egress::sandbox_init(
        &socket.context("sandbox-init needs --socket")?,
        &listen.context("sandbox-init needs --listen")?,
        &command,
    )?;
    std::process::exit(code);
}

async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let config = Config::from_env()?;
    let origin = config.redirect_uri.origin().ascii_serialization();
    let mut settings = settings_from_env()?;
    let plan = settings.plan(is_root())?;
    let production = match std::env::var("JANI_CLOUD_PROFILE").as_deref() {
        Ok("production") => true,
        Ok("development") | Err(_) => false,
        Ok(_) => anyhow::bail!("JANI_CLOUD_PROFILE must be production or development"),
    };
    if production {
        settings.require_production(&plan)?;
        if !config.secure_cookies() {
            anyhow::bail!("production requires secure ifinsta-auth cookies");
        }
        if std::env::var("JANI_CLOUD_ALLOW_CONSENT").as_deref() == Ok("1") {
            anyhow::bail!("production forbids direct command consent");
        }
    } else {
        tracing::warn!("development isolation profile; not a production deployment");
    }
    std::fs::create_dir_all(&settings.data_dir)?;
    secure_fs::control_dir(&settings.data_dir, false)?;
    settings.data_dir = std::fs::canonicalize(&settings.data_dir)?;
    for name in ["users", "run"] {
        secure_fs::control_dir(&settings.data_dir.join(name), false)?;
    }
    for name in ["uids", "profiles", "over-quota", "audit"] {
        secure_fs::control_dir(&settings.data_dir.join(name), true)?;
    }
    let _instance_lock = {
        use std::os::unix::fs::OpenOptionsExt;
        let lock_file = std::fs::OpenOptions::new()
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(settings.data_dir.join(".lock"))
            .context("cannot open jani-cloud startup lock")?;
        if !lock_file.metadata()?.is_file() {
            anyhow::bail!("startup lock must be a regular file");
        }
        lock_file
            .try_lock()
            .context("another jani-cloud instance already owns data_dir")?;
        lock_file
    };
    tracing::info!(
        sandbox = ?plan.sandbox,
        uid_isolation = settings.uid_base.is_some(),
        isolated_network = plan.isolated_net,
        egress_allow = %plan.egress.describe(),
        max_active = settings.max_active,
        max_waiting = settings.max_waiting,
        "workspace isolation"
    );
    for note in &plan.notes {
        tracing::warn!("{note}");
    }
    let store: Arc<dyn ifinsta_auth::Store> = match std::env::var("IFINSTA_REDIS_URL") {
        #[cfg(feature = "redis")]
        Ok(_) => Arc::new(ifinsta_auth_redis::RedisStore::from_env().await?),
        #[cfg(not(feature = "redis"))]
        Ok(_) => anyhow::bail!("IFINSTA_REDIS_URL is set but this build has no `redis` feature"),
        Err(_) => {
            tracing::warn!("IFINSTA_REDIS_URL not set: sessions live in memory and end when the gateway restarts");
            Arc::new(MemoryStore::new())
        }
    };
    let department = match std::env::var("JANI_CLOUD_DEPARTMENT") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => return Err(e.into()),
    };
    let organisation = match department {
        Some(department) => {
            let tenant = std::env::var("JANI_CLOUD_TENANT")
                .context("managed scope requires an explicit tenant")?;
            if settings.uid_base.is_none() || !is_root() {
                anyhow::bail!("managed scope requires dedicated Unix UIDs and a root gateway");
            }
            Some(organisation::Scope::configure(
                &settings.data_dir,
                &tenant,
                &department,
                &config.issuer,
                &config.client_id,
            )?)
        }
        None => {
            if production || std::fs::symlink_metadata(settings.data_dir.join("management")).is_ok()
            {
                anyhow::bail!(
                    "production and existing managed data roots require an explicit department"
                );
            }
            None
        }
    };
    let scim_token_sha256 = match std::env::var("JANI_CLOUD_SCIM_TOKEN_SHA256") {
        Ok(hash) => {
            if organisation.is_none() {
                anyhow::bail!("JANI_CLOUD_SCIM_TOKEN_SHA256 requires a managed scope");
            }
            if !scim::valid_token_hash(&hash) {
                anyhow::bail!("JANI_CLOUD_SCIM_TOKEN_SHA256 must be a lowercase hex SHA-256");
            }
            Some(hash)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => return Err(e.into()),
    };
    let auth = Arc::new(AccountsClient::new(config, store)?);
    let disk_check = settings.disk_check;
    let (data_dir, self_bin, uid_isolation) = (
        settings.data_dir.clone(),
        settings.self_bin.clone(),
        settings.uid_base.is_some(),
    );
    let approvers = approvals::Approvers::from_env();
    if !approvers.configured() {
        tracing::warn!("no approvers configured (JANI_CLOUD_APPROVERS / JANI_CLOUD_APPROVERS_FILE): held actions cannot be approved");
    }
    let manager = Manager::new(settings, plan);
    let reaper = manager.clone();
    let tick =
        (manager.settings().idle_ttl / 4).clamp(Duration::from_secs(1), Duration::from_secs(60));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tick).await;
            let n = reaper.reap().await;
            if n > 0 {
                tracing::info!(stopped = n, "stopped idle workspaces");
            }
        }
    });
    let watcher = manager.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(disk_check).await;
            watcher.enforce_disk().await;
        }
    });
    let app_manager = manager.clone();
    let profiles = approvals::Profiles::new(&data_dir);
    let tenant = std::env::var("JANI_CLOUD_TENANT")
        .ok()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| jani_core::config::defaults::TENANT.into());
    let allow_consent_proxy = std::env::var("JANI_CLOUD_ALLOW_CONSENT").as_deref() == Ok("1");
    if std::env::var_os("JANI_CLOUD_INTAKE_TOKEN").is_some() {
        tracing::warn!("legacy intake token is retired and is not used");
    }
    if !matches!(jani_core::kill::is_killed(&data_dir, &tenant), Ok(None)) {
        manager.halt();
        tracing::warn!("workspace admission is halted by persisted or unreadable stop state");
    }
    let inbox_dir = if organisation.is_some() {
        None
    } else {
        intake::configure(&data_dir, uid_isolation)?
    };
    let app = Arc::new(App {
        manager,
        origin,
        tenant,
        organisation,
        scim_token_sha256,
        allow_consent_proxy,
        inbox_dir,
        approvers,
        profiles,
        data_dir,
        self_bin,
        uid_isolation,
    });
    let router = router(AppState {
        auth: auth.clone(),
        app,
    });
    let bind: SocketAddr = std::env::var("JANI_CLOUD_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .context("JANI_CLOUD_BIND must be host:port")?;
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, "jani-cloud listening");
    let manager = app_manager;
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    let stopped = manager.stop_all().await;
    tracing::info!(stopped, "shut down");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The managed-scope route table. An explicit allowlist: all other HTTP paths, including the legacy
/// worker proxy, approvals, intake and stop/reset, are denied before routing.
fn managed_routes(auth: Arc<AccountsClient>) -> Router<AppState> {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/favicon.svg", get(asset_favicon))
        .route("/cloud.css", get(asset_css))
        .route("/cloud.js", get(asset_js))
        .route("/", get(organisation::root))
        .route("/cloud/identity", get(organisation::identity))
        .route("/cloud/organisation", get(organisation::summary))
        .route("/cloud/organisation/tasks", get(organisation::tasks))
        .route("/cloud/organisation/missions", get(organisation::missions))
        .route(
            "/cloud/organisation/missionAdmin",
            get(organisation::mission_admin_list).post(organisation::mission_change),
        )
        .route(
            "/cloud/organisation/missionHistory",
            get(organisation::mission_history),
        )
        .route("/cloud/organisation/members", get(organisation::members))
        .route("/cloud/organisation/events", get(organisation::events))
        .route("/cloud/organisation/groups", get(controls::groups))
        .route(
            "/cloud/organisation/groupAdmin",
            post(controls::group_admin),
        )
        .route(
            "/cloud/organisation/entitlements",
            get(controls::entitlements).post(controls::entitlement_admin),
        )
        .route("/cloud/organisation/audit", get(controls::audit))
        .route(
            "/cloud/organisation/auditExport",
            post(controls::audit_export),
        )
        .route(
            "/cloud/organisation/auditControls",
            get(controls::audit_controls),
        )
        .route("/cloud/organisation/holds", post(controls::holds))
        .route("/cloud/organisation/usage", get(controls::usage))
        .route(
            "/cloud/organisation/settings",
            get(controls::settings).post(controls::settings_admin),
        )
        .route(
            "/scim/v2/ServiceProviderConfig",
            get(scim::service_provider_config),
        )
        .route("/scim/v2/Groups", any(scim::groups))
        .route("/scim/v2/Groups/{id}", any(scim::group))
        .route("/scim/v2/Users", any(scim::users))
        .route("/scim/v2/Users/{id}", any(scim::user))
        .route(
            "/cloud/organisation/dashboard.js",
            get(organisation::dashboard_script),
        )
        .merge(ifinsta_auth_axum::routes(auth))
        .fallback(organisation::unavailable)
}

fn router(state: AppState) -> Router {
    if state.app.organisation.is_some() {
        return managed_routes(state.auth.clone()).with_state(state);
    }
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/favicon.svg", get(asset_favicon))
        .route("/cloud.css", get(asset_css))
        .route("/cloud.js", get(asset_js))
        .route("/cloud/stop", post(stop))
        .route("/cloud/storage", get(storage))
        .route("/cloud/reset", post(reset))
        .route("/cloud/me", get(me))
        .route("/cloud/approvals", get(approvals_list))
        .route("/cloud/approvals/decide", post(approvals_decide))
        .route("/cloud/kill-switch", post(kill_switch))
        .route("/cloud/intake", post(intake::submit).get(intake::list))
        .route("/cloud/approver", get(approver_page))
        .route(
            "/cloud-approver.js",
            get(|| async { asset(APPROVER_JS, "text/javascript; charset=utf-8").await }),
        )
        .route(
            "/cloud-storage.js",
            get(|| async { asset(STORAGE_JS, "text/javascript; charset=utf-8").await }),
        )
        .merge(ifinsta_auth_axum::routes(state.auth.clone()))
        .fallback(gateway)
        .with_state(state)
}

const LOGIN: &str = r##"<!doctype html>
<html lang="en" data-density="comfortable"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Jani</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<script src="/auth/ifinsta/theme.js"></script>
<link rel="stylesheet" href="/auth/ifinsta/ui.css">
<link rel="stylesheet" href="/cloud.css">
<script type="module" src="/auth/ifinsta/client.js"></script>
<script type="module" src="/cloud.js"></script>
</head><body>
<a class="c-skip-link" href="#main">Skip to content</a>
<main class="c-cloud" id="main"><div class="c-panel"><div class="c-panel__body o-stack">
 <div class="o-stack o-stack--sm"><h1>Jani</h1><p class="u-muted">A governed coding assistant. Every action is checked against policy and written to an audit journal you can read.</p></div>
 <div class="o-cluster"><ifinsta-signin data-testid="sign-in"></ifinsta-signin><ifinsta-signin intent="sign_up" theme="light" data-testid="sign-up"></ifinsta-signin></div>
 <p class="u-muted" id="status" role="status" aria-live="polite" data-testid="status"></p>
 <p class="u-muted c-cloud__fine">You sign in with your ifinsta account. Your workspace is private to you and runs in its own isolated process. Prototype: not for production use.</p>
</div></div></main></body></html>"##;

const CLOUD_JS: &str = r#"
import { accounts } from "/auth/ifinsta/client.js";
const client = accounts();
const status = document.getElementById("status");
const say = (t) => { status.textContent = t; };
// The same address serves this page signed out and the workspace signed in,
// so a reload after sign-in is the whole redirect.
client.addEventListener("ifinsta:signed-in", () => { say("Signed in. Opening your workspace…"); location.reload(); });
client.addEventListener("ifinsta:error", (e) => say("Sign-in did not complete (" + (e.detail && e.detail.error || "error") + "). Try again."));
"#;

const CLOUD_CSS: &str = r#"
.c-cloud{min-height:100vh;display:grid;place-items:center;padding:24px}
.c-cloud .c-panel{width:min(440px,100%)}
.c-cloud--wide .c-panel{width:min(1100px,100%)}
.c-cloud__table{width:100%;border-collapse:collapse}
.c-cloud__table th,.c-cloud__table td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border,#ccd)}
.mono{font-family:ui-monospace,Menlo,monospace;font-size:.9em;overflow-wrap:anywhere}
.c-cloud h1{margin:0}
.c-cloud__fine{font-size:.85em}
"#;

fn headers(mut r: Response, frame_origin: Option<&str>) -> Response {
    let frame = frame_origin
        .map(|o| format!("'self' {o}"))
        .unwrap_or_else(|| "'none'".into());
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&format!(
            "default-src 'self'; script-src 'self'; style-src 'self'; frame-src {frame}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        ))
        .expect("validated provider origin"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn asset(body: &'static str, kind: &'static str) -> Response {
    let mut r = body.into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    r.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}
/// The ifinsta mark, as the tab icon of every page the gateway serves itself. The
/// workspace page carries its own copy, with a status badge drawn on it.
const FAVICON: &str = include_str!("../../design/brand/ifinsta-favicon.svg");
async fn asset_favicon() -> Response {
    asset(FAVICON, "image/svg+xml").await
}
async fn asset_css() -> Response {
    asset(CLOUD_CSS, "text/css; charset=utf-8").await
}
async fn asset_js() -> Response {
    asset(CLOUD_JS, "text/javascript; charset=utf-8").await
}

async fn login_page(auth: &AccountsClient) -> Response {
    let frame = auth.metadata().await.ok().and_then(|m| m.ui_origin());
    headers(Html(LOGIN).into_response(), frame.as_deref())
}

/// Everything that is not a gateway route. Signed out: the sign-in page at `/`,
/// 401 for the API, a redirect for anything else. Signed in: the person's own
/// workspace, proxied.
async fn gateway(
    State(app): State<Arc<App>>,
    State(auth): State<Arc<AccountsClient>>,
    MaybePerson(user): MaybePerson,
    req: Request,
) -> Response {
    let path = req.uri().path().to_string();
    let Some(user) = user else {
        return if path == "/" && req.method() == axum::http::Method::GET {
            login_page(&auth).await
        } else if path.starts_with("/api/") {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"error": "login_required"})),
            )
                .into_response()
        } else {
            Redirect::to("/").into_response()
        };
    };
    if app.manager.is_halted()
        || !matches!(
            jani_core::kill::is_killed(&app.data_dir, &app.tenant),
            Ok(None)
        )
    {
        app.manager.halt_and_stop().await;
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "workspace_admission_halted"})),
        )
            .into_response();
    }
    if user.degraded && req.method() != axum::http::Method::GET {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "fresh_session_required"})),
        )
            .into_response();
    }
    app.profiles.record(&workspace::user_key(&user.sub), &user);
    proxy::forward(&app, &user.sub, req).await
}

/// Sign-out hook: stop the caller's workspace before the session ends.
async fn stop(State(app): State<Arc<App>>, user: Person, req: Request) -> Response {
    if let Err(why) = proxy::same_origin(&app, req.headers()) {
        return proxy::forbidden(why);
    }
    let stopped = app.manager.stop(&user.sub).await;
    Json(json!({"ok": true, "stopped": stopped})).into_response()
}

/// What a person sees when their workspace cannot be reached. The detail is
/// logged, not shown: it can name paths and processes.
pub fn failure_response(f: &Failure, html: bool) -> Response {
    tracing::error!(error = %f, "workspace unavailable");
    match f {
        Failure::Capacity => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "workspace_unavailable", "message": "All workspaces are busy. Try again in a moment."})),
        )
            .into_response(),
        Failure::Queued { position } => {
            let mut response = if html {
                headers(
                    Html(format!(
                        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Workspace queue</title><link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\"><link rel=\"stylesheet\" href=\"/cloud.css\"></head><body><main class=\"c-cloud\"><div><h1>Waiting for a workspace</h1><p>Queue position: {position}. No task has started.</p><p><a href=\"/\">Check again</a> within two minutes to keep your place.</p></div></main></body></html>"
                    ))
                    .into_response(),
                    None,
                )
                .with_status(StatusCode::SERVICE_UNAVAILABLE)
            } else {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({"error": "workspace_queued", "position": position, "message": "Waiting for a workspace. No task has started."})),
                )
                    .into_response()
            };
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Failure::Start(_) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error": "workspace_unavailable", "message": "Your workspace could not start. Try again shortly."})),
        )
            .into_response(),
        Failure::OverQuota { used_mb, limit_mb } => {
            if html {
                let page = STORAGE_PAGE.replace("__USED__", &used_mb.to_string()).replace("__LIMIT__", &limit_mb.to_string());
                return headers(Html(page).into_response(), None).with_status(StatusCode::INSUFFICIENT_STORAGE);
            }
            (
                StatusCode::INSUFFICIENT_STORAGE,
                Json(json!({"error": "storage_full", "message": format!("Your workspace storage is over its limit ({used_mb} of {limit_mb} MB)."), "usedMb": used_mb, "limitMb": limit_mb})),
            )
                .into_response()
        }
    }
}

trait WithStatus {
    fn with_status(self, status: StatusCode) -> Response;
}
impl WithStatus for Response {
    fn with_status(mut self, status: StatusCode) -> Response {
        *self.status_mut() = status;
        self
    }
}

const STORAGE_PAGE: &str = r##"<!doctype html>
<html lang="en" data-density="comfortable"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Storage full</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<script src="/auth/ifinsta/theme.js"></script>
<link rel="stylesheet" href="/auth/ifinsta/ui.css"><link rel="stylesheet" href="/cloud.css">
<script type="module" src="/cloud-storage.js"></script>
</head><body><main class="c-cloud" id="main"><div class="c-panel"><div class="c-panel__body o-stack">
 <h1>Your workspace is full</h1>
 <p>It is using <b>__USED__ MB</b> of its <b>__LIMIT__ MB</b> limit, so it was stopped. Your audit journal and approvals are kept.</p>
 <p class="u-muted">You can delete your workspace files and start again with an empty worktree. This cannot be undone.</p>
 <div class="o-cluster"><button class="c-button c-button--primary" type="button" id="reset" data-testid="reset">Delete my workspace files</button></div>
 <p class="u-muted" id="status" role="status" aria-live="polite"></p>
</div></div></main></body></html>"##;

const STORAGE_JS: &str = r#"
const status = document.getElementById("status");
document.getElementById("reset").addEventListener("click", async () => {
  status.textContent = "Deleting…";
  const r = await fetch("/cloud/reset", { method: "POST", credentials: "same-origin", headers: { "x-ifinsta-auth": "1", "content-type": "application/json" }, body: "{}" });
  if (r.ok) location.reload(); else if (r.status === 503) status.textContent = "Isolated maintenance is required. Contact your workspace administrator."; else status.textContent = "Could not delete (" + r.status + ").";
});
"#;

/// A person's own storage use, for the page to show.
async fn storage(State(app): State<Arc<App>>, user: Person) -> Response {
    let (used, limit) = app.manager.storage(&user.sub);
    Json(json!({"usedMb": used, "limitMb": limit})).into_response()
}

/// Delete the person's worktree and start over. State is kept.
async fn reset(State(app): State<Arc<App>>, user: Person, req: Request) -> Response {
    if let Err(why) = proxy::same_origin(&app, req.headers()) {
        return proxy::forbidden(why);
    }
    if app.uid_isolation {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "isolated_maintenance_required"})),
        )
            .into_response();
    }
    match app.manager.reset(&user.sub).await {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "reset failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "reset_failed"})),
            )
                .into_response()
        }
    }
}

// ----------------------------------------------------------------- approvals

#[derive(Deserialize)]
struct DecideBody {
    user: String,
    id: String,
    approve: bool,
}

fn not_an_approver() -> Response {
    (StatusCode::FORBIDDEN, Json(json!({"error": "not_an_approver", "message": "Your account is not on this deployment's approver list."}))).into_response()
}

/// Who the signed-in person is, and whether they may approve. Also what an
/// operator copies `sub` from to add the first approver.
async fn me(State(app): State<Arc<App>>, person: Person) -> Response {
    let approver = app.approvers.is_approver(&person);
    let pending = if approver {
        let me = workspace::user_key(&person.sub);
        approvals::list_pending(
            &app.data_dir,
            &app.profiles,
            &me,
            &app.tenant,
            app.uid_isolation,
        )
        .iter()
        .filter(|v| v["own"] == false)
        .count()
    } else {
        0
    };
    Json(json!({
        "email": person.email,
        "emailVerified": person.email_verified,
        "name": person.name,
        "sub": person.sub,
        "approver": approver,
        "pending": pending,
    }))
    .into_response()
}

async fn approvals_list(State(app): State<Arc<App>>, person: Person) -> Response {
    if person.degraded || !app.approvers.is_approver(&person) {
        return not_an_approver();
    }
    let me = workspace::user_key(&person.sub);
    headers(
        Json(json!({"pending": approvals::list_pending(&app.data_dir, &app.profiles, &me, &app.tenant, app.uid_isolation)})).into_response(),
        None,
    )
}

async fn approvals_decide(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: SensitiveAuthUser,
    headers: axum::http::HeaderMap,
    Json(body): Json<DecideBody>,
) -> Response {
    if person.degraded || sensitive.user().sub != person.sub || !app.approvers.is_approver(&person)
    {
        return not_an_approver();
    }
    if let Err(why) = proxy::same_origin(&app, &headers) {
        return proxy::forbidden(why);
    }
    if app.manager.is_halted()
        || !matches!(
            jani_core::kill::is_killed(&app.data_dir, &app.tenant),
            Ok(None)
        )
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "workspace_admission_halted"})),
        )
            .into_response();
    }
    if body.user == workspace::user_key(&person.sub) {
        return (StatusCode::CONFLICT, Json(json!({"error": "refused", "message": "separation of duties: requester cannot decide their own approval"}))).into_response();
    }
    match approvals::decide(
        &app.data_dir,
        &app.self_bin,
        app.uid_isolation,
        &app.tenant,
        &person,
        (&body.user, &body.id),
        body.approve,
    )
    .await
    {
        Ok(result) => Json(result).into_response(),
        Err(_) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "refused", "message": "Approval refused or requires reconciliation."})),
        )
            .into_response(),
    }
}

async fn approver_page(
    State(app): State<Arc<App>>,
    State(auth): State<Arc<AccountsClient>>,
    person: Person,
) -> Response {
    if person.degraded || !app.approvers.is_approver(&person) {
        return not_an_approver();
    }
    let _ = auth;
    headers(Html(APPROVER_PAGE).into_response(), None)
}

const APPROVER_PAGE: &str = r##"<!doctype html>
<html lang="en" data-density="comfortable"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approvals</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<script src="/auth/ifinsta/theme.js"></script>
<link rel="stylesheet" href="/auth/ifinsta/ui.css"><link rel="stylesheet" href="/cloud.css">
<script type="module" src="/cloud-approver.js"></script>
</head><body><main class="c-cloud c-cloud--wide" id="main"><div class="c-panel"><div class="c-panel__body o-stack">
 <div class="o-cluster" style="justify-content:space-between"><h1>Approvals</h1><div class="o-cluster"><button class="c-button" type="button" id="kill-switch" data-testid="kill-switch">Activate org kill switch</button><a class="c-button" href="/">Back to my workspace</a></div></div>
 <p class="u-muted">Actions people's assistants are waiting to take. You see purpose, verification receipt status, and a redacted resource preview. Approving lets that one action run once.</p>
 <div id="list" data-testid="approvals"></div>
 <p class="u-muted" id="status" role="status" aria-live="polite"></p>
</div></div></main></body></html>"##;

const APPROVER_JS: &str = r#"
const list = document.getElementById("list");
const status = document.getElementById("status");
const killBtn = document.getElementById("kill-switch");
const when = (t) => new Date(t * 1000).toLocaleString();
const mono = (t) => { const s = document.createElement("span"); s.className = "mono"; s.textContent = t; return s; };
let armed = null;
let killArmed = false;
if (killBtn) {
  killBtn.addEventListener("click", async () => {
    if (!killArmed) { killArmed = true; killBtn.textContent = "Confirm fleet kill switch"; return; }
    killArmed = false; killBtn.textContent = "Activate org kill switch"; status.textContent = "Stopping fleet…";
    const res = await fetch("/cloud/kill-switch", { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json", "x-ifinsta-auth": "1" }, body: JSON.stringify({ reason: "approver console trigger" }) });
    if (res.status === 401) { location.assign("/auth/ifinsta/login?intent=step_up&acr=urn%3Aifinsta%3Aacr%3A2&max_age=300&return_to=%2Fcloud%2Fapprover"); return; }
    const out = await res.json().catch(() => ({}));
    status.textContent = res.ok ? ("Gateway halted. Stopped " + (out.stopped || 0) + " tracked workspaces; reconciliation required.") : (out.message || "Stop incomplete (" + res.status + ").");
  });
}
async function load() {
  const r = await fetch("/cloud/approvals", { credentials: "same-origin" });
  if (!r.ok) { status.textContent = "Could not load approvals (" + r.status + ")."; return; }
  const { pending } = await r.json();
  list.textContent = "";
  if (!pending.length) { const p = document.createElement("p"); p.className = "u-muted"; p.textContent = "Nothing is waiting for you."; list.append(p); return; }
  const table = document.createElement("table"); table.className = "c-cloud__table";
  table.innerHTML = "<thead><tr><th>Requested by</th><th>Action</th><th>Context / Verified</th><th>Preview</th><th>Risk</th><th>Expires</th><th></th></tr></thead>";
  const body = document.createElement("tbody");
  for (const a of pending) {
    const tr = document.createElement("tr");
    const cell = (...nodes) => { const td = document.createElement("td"); td.append(...nodes); tr.append(td); return td; };
    cell(a.requester + (a.own ? " (you)" : ""));
    cell(mono(a.capability));
    const ctx = (a.taskContext && a.taskContext.purpose ? a.taskContext.purpose : a.taskId) + " | " + (a.verification ? (a.verification.passed ? "verified" : "failed-checks") : "unverified");
    cell(ctx);
    cell(mono(a.resourcePreview || "[unavailable]"));
    cell(a.risk);
    cell(when(a.expiresAt));
    const actions = cell();
    if (a.own) { actions.textContent = "Someone else must decide this"; }
    else {
      const key = a.user + ":" + a.approvalId;
      for (const approve of [true, false]) {
        const b = document.createElement("button");
        b.type = "button"; b.className = "c-button" + (approve ? " c-button--primary" : "");
        const mine = armed && armed.key === key && armed.approve === approve;
        b.textContent = mine ? "Confirm " + (approve ? "approve" : "reject") : (approve ? "Approve" : "Reject");
        b.dataset.testid = (approve ? "approve-" : "reject-") + a.approvalId;
        b.addEventListener("click", async () => {
          if (!mine) { armed = { key, approve }; load(); return; }
          armed = null; status.textContent = "Recording…";
          const res = await fetch("/cloud/approvals/decide", { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json", "x-ifinsta-auth": "1" }, body: JSON.stringify({ user: a.user, id: a.approvalId, approve }) });
          if (res.status === 401) { location.assign("/auth/ifinsta/login?intent=step_up&acr=urn%3Aifinsta%3Aacr%3A2&max_age=300&return_to=%2Fcloud%2Fapprover"); return; }
          const out = await res.json().catch(() => ({}));
          status.textContent = res.ok ? (approve ? "Approved." : "Rejected.") : (out.message || "Refused (" + res.status + ").");
          load();
        });
        actions.append(b, " ");
      }
    }
    body.append(tr);
  }
  table.append(body); list.append(table);
}
load();
setInterval(() => { if (!document.hidden && !armed) load(); }, 10000);
"#;

#[derive(Deserialize)]
struct KillSwitchBody {
    #[serde(default)]
    reason: Option<String>,
}

async fn kill_switch(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: SensitiveAuthUser,
    req: Request,
) -> Response {
    if let Err(why) = proxy::same_origin(&app, req.headers()) {
        return proxy::forbidden(why);
    }
    if person.degraded || sensitive.user().sub != person.sub || !app.approvers.is_approver(&person)
    {
        return not_an_approver();
    }
    let body_bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": "invalid body"})),
            )
                .into_response()
        }
    };
    let Ok(parsed) = serde_json::from_slice::<KillSwitchBody>(&body_bytes) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid stop request"})),
        )
            .into_response();
    };
    let reason = parsed
        .reason
        .as_deref()
        .unwrap_or("cloud approver emergency kill switch");
    // Refuse new admission even if the durable marker cannot be written.
    app.manager.halt();
    let persisted =
        match jani_core::kill::activate(&app.data_dir, Some(&app.tenant), &person.sub, reason) {
            Ok(_) => true,
            Err(e) => {
                tracing::error!(error = %e, "kill switch persistence failed");
                false
            }
        };
    let (stopped, failed) = app.manager.halt_and_stop().await;
    // Do not traverse or mutate worker-owned directories as the gateway.
    // Local child termination is not proof of external effect containment.
    let status = if persisted && failed == 0 {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "ok": persisted && failed == 0,
            "admissionHalted": true,
            "persisted": persisted,
            "stopped": stopped,
            "unconfirmedStops": failed,
            "taskStateReconciled": false,
            "containmentScope": "tracked_gateway_children_only",
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn legacy_intake_never_acknowledges_work() {
        let response = intake::disabled();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["error"],
            "intake_temporarily_disabled"
        );
    }

    #[test]
    fn every_page_the_gateway_writes_names_the_tab_icon() {
        const LINK: &str = r#"<link rel="icon" type="image/svg+xml" href="/favicon.svg">"#;
        for page in [
            LOGIN,
            STORAGE_PAGE,
            APPROVER_PAGE,
            include_str!("organisation_dashboard.html"),
        ] {
            assert!(page.contains(LINK), "{}", &page[..200]);
        }
        assert!(FAVICON.starts_with("<svg ") && !FAVICON.contains("<text"));
    }

    mod managed_http {
        use super::*;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;
        use workspace::Plan;

        const ISS: &str = "https://issuer.test";

        fn app(scim_hash: Option<String>) -> (Router, std::path::PathBuf) {
            let dir = std::env::temp_dir().join(format!(
                "jani-http-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir(&dir).unwrap();
            let scope = organisation::Scope::configure(&dir, "org-a", "risk", ISS, "jani").unwrap();
            let settings = Settings {
                data_dir: dir.clone(),
                jani_bin: "/bin/sh".into(),
                self_bin: "/bin/sh".into(),
                jani_args: vec![],
                passthrough_env: vec![],
                template: None,
                settings_file: None,
                max_active: 1,
                max_waiting: 0,
                idle_ttl: Duration::from_secs(60),
                sandbox: Sandbox::Off,
                uid_base: None,
                net: NetMode::Auto,
                egress_allow: vec![],
                limits: Limits::default(),
                quotas: cgroup::Mode::Auto,
                disk_check: Duration::from_secs(10),
            };
            let manager = Manager::new(
                settings,
                Plan {
                    sandbox: Sandbox::Off,
                    bwrap_path: None,
                    isolated_net: false,
                    egress: Arc::new(egress::Allow::default()),
                    cgroups: None,
                    notes: vec![],
                },
            );
            let config = Config::new(
                ISS,
                "jani",
                "https://jani.example.test/auth/callback",
                ifinsta_auth::ClientAuth::ClientSecretBasic("x".repeat(40)),
            )
            .unwrap();
            let auth = Arc::new(AccountsClient::new(config, Arc::new(MemoryStore::new())).unwrap());
            let app = Arc::new(App {
                manager,
                origin: "https://jani.example.test".into(),
                tenant: "org-a".into(),
                organisation: Some(scope),
                scim_token_sha256: scim_hash,
                allow_consent_proxy: false,
                inbox_dir: None,
                approvers: approvals::Approvers::from_env(),
                profiles: approvals::Profiles::new(&dir),
                data_dir: dir.clone(),
                self_bin: "/bin/sh".into(),
                uid_isolation: false,
            });
            let state = AppState {
                auth: auth.clone(),
                app,
            };
            (managed_routes(auth).with_state(state), dir)
        }

        fn req(method: &str, uri: &str, token: Option<&str>, body: &str) -> Request {
            let mut b = axum::http::Request::builder().method(method).uri(uri);
            if let Some(t) = token {
                b = b.header("authorization", format!("Bearer {t}"));
            }
            if !body.is_empty() {
                b = b.header("content-type", "application/scim+json");
            }
            b.body(axum::body::Body::from(body.to_string())).unwrap()
        }

        async fn status(router: &Router, r: Request) -> (StatusCode, serde_json::Value) {
            let resp = router.clone().oneshot(r).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
            )
        }

        #[tokio::test]
        async fn the_tab_icon_needs_no_sign_in() {
            let (router, dir) = app(None);
            let resp = router
                .oneshot(req("GET", "/favicon.svg", None, ""))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers()[header::CONTENT_TYPE], "image/svg+xml");
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            assert_eq!(body, FAVICON.as_bytes());
            std::fs::remove_dir_all(dir).unwrap();
        }

        #[tokio::test]
        async fn scim_is_bearer_only_and_off_unless_configured() {
            let hash = format!("{:x}", Sha256::digest(b"directory-token"));
            let group = r#"{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"eng","displayName":"Engineering","members":[]}"#;
            // Not configured: indistinguishable from an absent route.
            let (off, dir_off) = app(None);
            let (st, _) = status(
                &off,
                req("POST", "/scim/v2/Groups", Some("directory-token"), group),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);
            let (on, dir) = app(Some(hash));
            for token in [None, Some("wrong")] {
                let (st, _) = status(&on, req("POST", "/scim/v2/Groups", token, group)).await;
                assert_eq!(st, StatusCode::UNAUTHORIZED);
            }
            let (st, body) = status(
                &on,
                req("POST", "/scim/v2/Groups", Some("directory-token"), group),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            assert_eq!(body["displayName"], "Engineering");
            let (st, body) = status(
                &on,
                req("GET", "/scim/v2/Groups/eng", Some("directory-token"), ""),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(body["id"], "eng");
            // A bad id never reaches the store; a wrong method is refused; bad content type too.
            let (st, _) = status(
                &on,
                req("GET", "/scim/v2/Groups/a%2Fb", Some("directory-token"), ""),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);
            let (st, _) = status(
                &on,
                req(
                    "GET",
                    "/scim/v2/Users/not-a-principal",
                    Some("directory-token"),
                    "",
                ),
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);
            let (st, _) = status(
                &on,
                req("DELETE", "/scim/v2/Groups", Some("directory-token"), ""),
            )
            .await;
            assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
            let mut r = req("POST", "/scim/v2/Groups", Some("directory-token"), group);
            r.headers_mut()
                .insert("content-type", "text/plain".parse().unwrap());
            let (st, _) = status(&on, r).await;
            assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);
            let (st, _) = status(
                &on,
                req(
                    "GET",
                    "/scim/v2/ServiceProviderConfig",
                    Some("directory-token"),
                    "",
                ),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let (st, _) = status(&on, req("GET", "/scim/v2/ServiceProviderConfig", None, "")).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED);
            std::fs::remove_dir_all(dir).unwrap();
            std::fs::remove_dir_all(dir_off).unwrap();
        }

        #[tokio::test]
        async fn control_routes_need_a_session_and_legacy_routes_stay_closed() {
            let (router, dir) = app(Some(format!("{:x}", Sha256::digest(b"t"))));
            // No cookie: every session route refuses before touching the store. The SCIM token is
            // not a session and does not open them.
            for (method, uri) in [
                ("GET", "/cloud/organisation/groups"),
                ("POST", "/cloud/organisation/groupAdmin"),
                ("GET", "/cloud/organisation/entitlements?mission=m"),
                ("POST", "/cloud/organisation/entitlements"),
                ("GET", "/cloud/organisation/audit"),
                ("POST", "/cloud/organisation/auditExport"),
                ("GET", "/cloud/organisation/auditControls"),
                ("POST", "/cloud/organisation/holds"),
                ("GET", "/cloud/organisation/usage"),
                ("GET", "/cloud/organisation/settings"),
                ("POST", "/cloud/organisation/settings"),
            ] {
                let (st, _) = status(&router, req(method, uri, Some("t"), "")).await;
                assert_eq!(st, StatusCode::UNAUTHORIZED, "{method} {uri}");
            }
            // Legacy execution and mutation routes remain denied in the managed profile.
            for (method, uri) in [
                ("POST", "/cloud/stop"),
                ("POST", "/cloud/reset"),
                ("GET", "/cloud/approvals"),
                ("POST", "/cloud/approvals/decide"),
                ("GET", "/cloud/storage"),
                ("POST", "/scim/v2/Bulk"),
            ] {
                let (st, _) = status(&router, req(method, uri, None, "")).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "{method} {uri}");
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
