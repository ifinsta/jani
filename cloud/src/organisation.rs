//! Fixed-scope enterprise management gateway. No legacy workspace
//! or flat-approver authority is reachable from this router.
use crate::{
    auth::{MaybePerson, Person},
    headers, login_page, App,
};
use anyhow::{bail, Context, Result};
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    Json,
};
use ifinsta_auth::AccountsClient;
use jani_store::dispatch::{principal_ref, DispatchStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    tenant: String,
    department: String,
    issuer: String,
    client_id: String,
}

#[derive(Clone)]
pub struct Scope {
    binding: Binding,
    db: PathBuf,
}

pub(crate) fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Scope {
    /// A dedicated data root is permanently bound to one tenant, department
    /// and exact RP. Do not migrate a legacy workspace into this profile.
    pub fn configure(
        data: &Path,
        tenant: &str,
        department: &str,
        issuer: &str,
        client_id: &str,
    ) -> Result<Self> {
        if !valid_id(tenant) || !valid_id(department) {
            bail!("invalid organisation scope");
        }
        principal_ref(issuer, client_id, "scope-validation").map_err(anyhow::Error::msg)?;
        let binding = Binding {
            tenant: tenant.into(),
            department: department.into(),
            issuer: issuer.into(),
            client_id: client_id.into(),
        };
        let dir = data.join("management");
        crate::secure_fs::control_dir(&dir, true)?;
        let root = crate::secure_fs::open_dir(&dir)?;
        let uid = unsafe { libc::geteuid() };
        let db = dir.join("dispatch.sqlite3");
        match crate::secure_fs::read_owned(&root, Path::new("scope.json"), uid, 8192) {
            Ok(bytes) => {
                let saved: Binding = serde_json::from_slice(&bytes)?;
                if saved != binding {
                    bail!("management data root is bound to a different scope or RP");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Refuse to adopt a previously populated or partially initialized store.
                if fs::read_dir(&dir)?.next().is_some() {
                    bail!("unbound management directory requires operator reconciliation");
                }
                for name in ["users", "run", "uids", "profiles", "audit", "receipt-inbox"] {
                    let path = data.join(name);
                    match fs::read_dir(&path) {
                        Ok(mut entries) => {
                            if entries.next().is_some() {
                                bail!("legacy state requires a fresh management data root");
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                let mut file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join("scope.json"))?;
                file.write_all(&serde_json::to_vec(&binding)?)?;
                file.sync_all()?;
                root.sync_all()?;
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&db)?
                    .sync_all()?;
                root.sync_all()?;
            }
            Err(e) => return Err(e.into()),
        }
        let scope = Self { binding, db };
        scope.open()?;
        Ok(scope)
    }

    pub(crate) fn open(&self) -> Result<DispatchStore> {
        let owner = unsafe { libc::geteuid() };
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let path = self.db.with_file_name(format!("dispatch.sqlite3{suffix}"));
            match fs::symlink_metadata(path) {
                Ok(m)
                    if m.is_file()
                        && m.uid() == owner
                        && m.nlink() == 1
                        && m.mode() & 0o077 == 0 => {}
                Err(e) if !suffix.is_empty() && e.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    bail!("management database missing or has unexpected ownership or permissions")
                }
            }
        }
        DispatchStore::open(&self.db).map_err(anyhow::Error::msg)
    }

    pub(crate) fn principal(&self, person: &Person) -> Result<String> {
        if person.degraded {
            bail!("live identity required");
        }
        principal_ref(&self.binding.issuer, &self.binding.client_id, &person.sub)
            .map_err(anyhow::Error::msg)
    }

    pub(crate) fn tenant(&self) -> &str {
        &self.binding.tenant
    }

    pub(crate) fn department(&self) -> &str {
        &self.binding.department
    }

    /// The exact RP this data root is bound to, for deriving principal references.
    pub(crate) fn rp(&self) -> (&str, &str) {
        (&self.binding.issuer, &self.binding.client_id)
    }

    pub(crate) fn summary(&self, person: &Person) -> Result<Option<Value>> {
        let principal = self.principal(person)?;
        let role = self
            .open()?
            .membership_role(&principal, &self.binding.tenant, &self.binding.department)
            .map_err(anyhow::Error::msg)?;
        Ok(role.map(|role| {
            json!({
                "tenant":self.binding.tenant, "department":self.binding.department,
                "role":role, "executionEnabled":false, "mode":"organisation_management_preview"
            })
        }))
    }

    fn missions(&self, person: &Person, after: &str, limit: u32) -> Result<Option<Value>> {
        let principal = self.principal(person)?;
        let rows = self
            .open()?
            .scope_missions(
                &principal,
                &self.binding.tenant,
                &self.binding.department,
                after,
                limit,
            )
            .map_err(anyhow::Error::msg)?;
        Ok(rows.map(|rows| {
            json!({
                "tenant":self.binding.tenant, "department":self.binding.department,
                "missions":rows, "executionEnabled":false
            })
        }))
    }

    fn mission_admin_list(
        &self,
        person: &Person,
        after: &str,
        limit: u32,
    ) -> Result<Option<Value>> {
        let principal = self.principal(person)?;
        let rows = self
            .open()?
            .mission_admin_list(
                &principal,
                &self.binding.tenant,
                &self.binding.department,
                after,
                limit,
            )
            .map_err(anyhow::Error::msg)?;
        Ok(rows.map(|rows|json!({"tenant":self.binding.tenant,"department":self.binding.department,"missionAdmin":rows,"executionEnabled":false})))
    }

    fn mission_change(&self, person: &Person, body: &MissionChange) -> Result<()> {
        let principal = self.principal(person)?;
        let draft = jani_store::dispatch::MissionDraft {
            tenant: &self.binding.tenant,
            department: &self.binding.department,
            mission: &body.mission,
            revision: body.revision,
            contract_digest: &body.contract_digest,
        };
        let mut db = self.open()?;
        match body.action {
            MissionAction::Draft => db.draft_mission(&principal, &draft),
            MissionAction::Publish => db.publish_mission(&principal, &draft),
            MissionAction::Retire => db.retire_mission(&principal, &draft),
        }
        .map_err(anyhow::Error::msg)
    }

    fn mission_history(&self, person: &Person, after: u64, limit: u32) -> Result<Option<Value>> {
        let principal = self.principal(person)?;
        let rows = self
            .open()?
            .mission_history(
                &principal,
                &self.binding.tenant,
                &self.binding.department,
                after,
                limit,
            )
            .map_err(anyhow::Error::msg)?;
        Ok(rows.map(|rows|json!({"tenant":self.binding.tenant,"department":self.binding.department,"missionHistory":rows,"executionEnabled":false})))
    }

    fn members(&self, person: &Person, after: &str, limit: u32) -> Result<Option<Value>> {
        let principal = self.principal(person)?;
        let rows = self
            .open()?
            .scope_members(
                &principal,
                &self.binding.tenant,
                &self.binding.department,
                after,
                limit,
            )
            .map_err(anyhow::Error::msg)?;
        Ok(rows.map(|rows| {
            json!({
                "tenant":self.binding.tenant, "department":self.binding.department,
                "members":rows, "executionEnabled":false
            })
        }))
    }

    fn events(&self, person: &Person, query: &AuditQuery) -> Result<Option<Value>> {
        let principal = self.principal(person)?;
        let rows = self
            .open()?
            .scope_events_filtered(
                &principal,
                &self.binding.tenant,
                &self.binding.department,
                jani_store::dispatch::ScopedEventQuery {
                    after: query.after,
                    limit: query.limit,
                    task: &query.task,
                    action: &query.action,
                },
            )
            .map_err(anyhow::Error::msg)?;
        Ok(rows.map(|rows| {
            json!({
                "tenant":self.binding.tenant, "department":self.binding.department,
                "events":rows, "executionEnabled":false,
                "filter":{"after":query.after,"limit":query.limit,"task":query.task,"action":query.action},
                "scope":"dispatch_metadata_page","signed":false
            })
        }))
    }

    fn tasks(&self, person: &Person, after: &str, limit: u32) -> Result<Option<Value>> {
        let principal = self.principal(person)?;
        let mut db = self.open()?;
        if db
            .membership_role(&principal, &self.binding.tenant, &self.binding.department)
            .map_err(anyhow::Error::msg)?
            .is_none()
        {
            return Ok(None);
        }
        // Re-checks membership and role within the transaction that reads tasks.
        let tasks = db
            .scope_tasks(
                &principal,
                &self.binding.tenant,
                &self.binding.department,
                after,
                limit,
            )
            .map_err(anyhow::Error::msg)?;
        Ok(Some(
            json!({"tenant":self.binding.tenant,"department":self.binding.department,"tasks":tasks,"executionEnabled":false}),
        ))
    }
}

pub(crate) fn reply(status: StatusCode, body: Value) -> Response {
    headers((status, Json(body)).into_response(), None)
}

pub(crate) fn result(result: Result<Option<Value>>) -> Response {
    match result {
        Ok(Some(value)) => reply(StatusCode::OK, value),
        Ok(None) => reply(
            StatusCode::FORBIDDEN,
            json!({"error":"organisation_scope_denied"}),
        ),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"organisation_authority_unavailable"}),
        ),
    }
}

/// Self-only RP identity for out-of-band onboarding. No membership, role or
/// permission is granted by obtaining this reference.
pub async fn identity(State(app): State<Arc<App>>, person: Person) -> Response {
    let Some(scope) = app.organisation.as_ref() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    reply(
        StatusCode::OK,
        json!({"issuer":scope.binding.issuer,"clientId":scope.binding.client_id,"subject":person.sub,"executionEnabled":false}),
    )
}

pub async fn summary(State(app): State<Arc<App>>, person: Person) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    match tokio::task::spawn_blocking(move || scope.summary(&person)).await {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQuery {
    #[serde(default)]
    after: String,
    #[serde(default = "default_limit")]
    limit: u32,
}
pub(crate) fn default_limit() -> u32 {
    50
}

pub async fn tasks(
    State(app): State<Arc<App>>,
    person: Person,
    Query(query): Query<TaskQuery>,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    if !(1..=100).contains(&query.limit) || (!query.after.is_empty() && !valid_id(&query.after)) {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_page"}));
    }
    match tokio::task::spawn_blocking(move || scope.tasks(&person, &query.after, query.limit)).await
    {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

pub async fn missions(
    State(app): State<Arc<App>>,
    person: Person,
    Query(query): Query<TaskQuery>,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    if !(1..=100).contains(&query.limit) || (!query.after.is_empty() && !valid_id(&query.after)) {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_page"}));
    }
    match tokio::task::spawn_blocking(move || scope.missions(&person, &query.after, query.limit))
        .await
    {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MissionAction {
    Draft,
    Publish,
    Retire,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MissionChange {
    mission: String,
    revision: u32,
    contract_digest: String,
    action: MissionAction,
}

pub async fn mission_admin_list(
    State(app): State<Arc<App>>,
    person: Person,
    Query(query): Query<TaskQuery>,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    if !(1..=100).contains(&query.limit) || (!query.after.is_empty() && !valid_id(&query.after)) {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_page"}));
    }
    match tokio::task::spawn_blocking(move || {
        scope.mission_admin_list(&person, &query.after, query.limit)
    })
    .await
    {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

pub async fn mission_change(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: ifinsta_auth_axum::SensitiveAuthUser,
    req: axum::extract::Request,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded || sensitive.user().sub != person.sub {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    if crate::proxy::same_origin(&app, req.headers()).is_err()
        || req
            .headers()
            .get("x-ifinsta-auth")
            .and_then(|v| v.to_str().ok())
            != Some("1")
    {
        return reply(StatusCode::FORBIDDEN, json!({"error":"origin_denied"}));
    }
    if req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        != Some("application/json")
    {
        return reply(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({"error":"json_required"}),
        );
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 4096).await else {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_body"}));
    };
    let Ok(body) = serde_json::from_slice::<MissionChange>(&bytes) else {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({"error":"invalid_mission_change"}),
        );
    };
    match tokio::task::spawn_blocking(move || scope.mission_change(&person, &body)).await {
        Ok(Ok(())) => reply(
            StatusCode::OK,
            json!({"changed":true,"executionEnabled":false}),
        ),
        Ok(Err(_)) => reply(
            StatusCode::CONFLICT,
            json!({"error":"mission_change_refused_or_reconciliation_required"}),
        ),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"authority_worker_unavailable"}),
        ),
    }
}

pub async fn mission_history(
    State(app): State<Arc<App>>,
    person: Person,
    Query(query): Query<EventQuery>,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    if !(1..=100).contains(&query.limit) || query.after > i64::MAX as u64 {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_page"}));
    }
    match tokio::task::spawn_blocking(move || {
        scope.mission_history(&person, query.after, query.limit)
    })
    .await
    {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

pub async fn members(
    State(app): State<Arc<App>>,
    person: Person,
    Query(query): Query<TaskQuery>,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    if !(1..=100).contains(&query.limit)
        || (!query.after.is_empty()
            && (query.after.len() != 64 || !query.after.bytes().all(|b| b.is_ascii_hexdigit())))
    {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_page"}));
    }
    match tokio::task::spawn_blocking(move || scope.members(&person, &query.after, query.limit))
        .await
    {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventQuery {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQuery {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    task: String,
    #[serde(default)]
    action: String,
}

pub async fn events(
    State(app): State<Arc<App>>,
    person: Person,
    Query(query): Query<AuditQuery>,
) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    if !(1..=100).contains(&query.limit)
        || query.after > i64::MAX as u64
        || (!query.task.is_empty() && !valid_id(&query.task))
        || (!query.action.is_empty() && !valid_id(&query.action))
    {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_page"}));
    }
    match tokio::task::spawn_blocking(move || scope.events(&person, &query)).await {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

pub async fn dashboard(State(app): State<Arc<App>>, person: Person) -> Response {
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    }
    match tokio::task::spawn_blocking(move || scope.summary(&person)).await {
        Ok(Ok(Some(_))) => headers(
            Html(include_str!("organisation_dashboard.html")).into_response(),
            None,
        ),
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow::anyhow!("authority worker unavailable"))),
    }
}

pub async fn dashboard_script() -> Response {
    crate::asset(
        include_str!("organisation_dashboard.js"),
        "text/javascript; charset=utf-8",
    )
    .await
}

pub async fn root(
    State(app): State<Arc<App>>,
    State(auth): State<Arc<AccountsClient>>,
    MaybePerson(person): MaybePerson,
) -> Response {
    match person {
        Some(person) => dashboard(State(app), person).await,
        None => login_page(&auth).await,
    }
}

pub async fn unavailable() -> Response {
    reply(
        StatusCode::FORBIDDEN,
        json!({"error":"legacy_execution_disabled_in_managed_scope","executionEnabled":false}),
    )
}

/// Hold this lock before configuring or mutating a managed data root.
pub fn instance_lock(data: &Path) -> Result<fs::File> {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(data.join(".lock"))?;
    if !lock.metadata()?.is_file() {
        bail!("invalid instance lock");
    }
    lock.try_lock()
        .context("stop the gateway before offline administration")?;
    Ok(lock)
}

/// Offline OS administrator only. The caller must hold the instance lock
/// before scope configuration and throughout this operation.
pub fn administer(scope: &Scope, operation: &str, input: &[u8]) -> Result<Value> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("organisation administration requires root");
    }
    if input.len() > 16 * 1024 {
        bail!("administration request too large");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // Operator-level operations that are about the store, not a person.
    match operation {
        "attest-region" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Region {
                region: String,
            }
            let req: Region = serde_json::from_slice(input)?;
            scope
                .open()?
                .attest_store_region(&req.region, now)
                .map_err(anyhow::Error::msg)?;
            return Ok(json!({"attested":req.region,"verified":false}));
        }
        "purge" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Purge {
                #[serde(default = "purge_batch")]
                batch: u32,
            }
            fn purge_batch() -> u32 {
                1000
            }
            let req: Purge = serde_json::from_slice(input)?;
            let mut db = scope.open()?;
            let (mut deleted, mut rounds) = (0u64, 0u32);
            // Each round deletes at most `batch`; stop when a round deletes nothing.
            let last = loop {
                let report = db
                    .retention_purge(&scope.binding.tenant, now, req.batch)
                    .map_err(anyhow::Error::msg)?;
                deleted += report.deleted;
                rounds += 1;
                if report.deleted == 0 || rounds >= 1000 {
                    break report;
                }
            };
            return Ok(
                json!({"deleted":deleted,"heldSkipped":last.held_skipped,"cutoff":last.cutoff,"rounds":rounds}),
            );
        }
        _ => {}
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        subject: String,
        role: Option<jani_store::dispatch::Role>,
    }
    let req: Request = serde_json::from_slice(input)?;
    let b = &scope.binding;
    let identity = (
        b.issuer.as_str(),
        b.client_id.as_str(),
        req.subject.as_str(),
    );
    let mut db = scope.open()?;
    match operation {
        "enroll" => {
            let role = req.role.context("enrollment requires role")?;
            let principal = db
                .enroll_identity(&b.tenant, &b.department, identity, role)
                .map_err(anyhow::Error::msg)?;
            Ok(
                json!({"principal":principal,"role":role,"tenant":b.tenant,"department":b.department}),
            )
        }
        "disable" if req.role.is_none() => {
            let principal =
                principal_ref(identity.0, identity.1, identity.2).map_err(anyhow::Error::msg)?;
            db.disable(&b.tenant, &b.department, &principal)
                .map_err(anyhow::Error::msg)?;
            Ok(json!({"disabled":true}))
        }
        "offboard" if req.role.is_none() => {
            let count = db
                .offboard_identity(&b.tenant, identity)
                .map_err(anyhow::Error::msg)?;
            Ok(json!({"disabledMemberships":count}))
        }
        _ => bail!("invalid organisation administration command"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bound_scope_denies_foreign_members_and_rebinding() {
        use jani_store::dispatch::Role;
        use std::time::{SystemTime, UNIX_EPOCH};
        let dir = std::env::temp_dir().join(format!(
            "jani-org-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let scope = Scope::configure(&dir, "org-a", "risk", "https://issuer.test", "jani").unwrap();
        let mut db = scope.open().unwrap();
        let identity = ("https://issuer.test", "jani", "alice");
        let alice = db
            .enroll_identity("org-a", "risk", identity, Role::Operator)
            .unwrap();
        db.enroll_identity(
            "org-a",
            "sales",
            ("https://issuer.test", "jani", "bob"),
            Role::Supervisor,
        )
        .unwrap();
        db.enroll_identity(
            "org-b",
            "risk",
            ("https://issuer.test", "jani", "carol"),
            Role::Supervisor,
        )
        .unwrap();
        db.enroll_identity(
            "org-a",
            "risk",
            ("https://issuer.test", "other-rp", "dave"),
            Role::Supervisor,
        )
        .unwrap();
        let person = |sub: &str| Person {
            sub: sub.into(),
            email: Some("same@example.test".into()),
            email_verified: true,
            name: None,
            degraded: false,
        };
        assert_eq!(
            scope.summary(&person("alice")).unwrap().unwrap()["role"],
            "operator"
        );
        assert!(scope.tasks(&person("alice"), "", 50).unwrap().is_some());
        for sub in ["bob", "carol", "dave", "unknown"] {
            assert!(scope.summary(&person(sub)).unwrap().is_none());
            assert!(scope.tasks(&person(sub), "", 50).unwrap().is_none());
        }
        let mut degraded = person("alice");
        degraded.degraded = true;
        assert!(scope.summary(&degraded).is_err());
        db.disable("org-a", "risk", &alice).unwrap();
        assert!(scope.summary(&person("alice")).unwrap().is_none());
        assert!(scope.tasks(&person("alice"), "", 50).unwrap().is_none());
        for (tenant, department, rp) in [
            ("org-b", "risk", "jani"),
            ("org-a", "sales", "jani"),
            ("org-a", "risk", "other-rp"),
        ] {
            assert!(Scope::configure(&dir, tenant, department, "https://issuer.test", rp).is_err());
        }
        drop(db);
        fs::remove_file(dir.join("management/dispatch.sqlite3")).unwrap();
        assert!(Scope::configure(&dir, "org-a", "risk", "https://issuer.test", "jani").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mission_management_and_audit_use_live_bound_principal() {
        use jani_store::dispatch::Role;
        use std::time::{SystemTime, UNIX_EPOCH};
        let dir = std::env::temp_dir().join(format!(
            "jani-org-mission-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let scope = Scope::configure(&dir, "org-a", "risk", "https://issuer.test", "jani").unwrap();
        let mut db = scope.open().unwrap();
        for (subject, role) in [
            ("manager", Role::Manager),
            ("reviewer", Role::Reviewer),
            ("auditor", Role::Auditor),
            ("operator", Role::Operator),
        ] {
            db.enroll_identity(
                "org-a",
                "risk",
                ("https://issuer.test", "jani", subject),
                role,
            )
            .unwrap();
        }
        db.enroll_identity(
            "org-a",
            "sales",
            ("https://issuer.test", "jani", "foreign"),
            Role::Reviewer,
        )
        .unwrap();
        let person = |sub: &str| Person {
            sub: sub.into(),
            email: Some("shared@example.test".into()),
            email_verified: true,
            name: None,
            degraded: false,
        };
        let mut change = MissionChange {
            mission: "verify".into(),
            revision: 1,
            contract_digest: "a".repeat(64),
            action: MissionAction::Draft,
        };
        assert!(scope.mission_change(&person("operator"), &change).is_err());
        scope.mission_change(&person("manager"), &change).unwrap();
        assert_eq!(
            scope
                .mission_admin_list(&person("reviewer"), "", 50)
                .unwrap()
                .unwrap()["missionAdmin"][0]["state"],
            "draft"
        );
        assert!(scope
            .mission_admin_list(&person("operator"), "", 50)
            .unwrap()
            .is_none());
        change.action = MissionAction::Publish;
        assert!(scope.mission_change(&person("manager"), &change).is_err());
        assert!(scope.mission_change(&person("foreign"), &change).is_err());
        let mut degraded = person("reviewer");
        degraded.degraded = true;
        assert!(scope.mission_change(&degraded, &change).is_err());
        scope.mission_change(&person("reviewer"), &change).unwrap();
        assert_eq!(
            scope
                .missions(&person("operator"), "", 50)
                .unwrap()
                .unwrap()["missions"][0]["state"],
            "published"
        );
        assert_eq!(
            scope
                .mission_history(&person("auditor"), 0, 50)
                .unwrap()
                .unwrap()["missionHistory"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(scope
            .mission_history(&person("manager"), 0, 50)
            .unwrap()
            .is_none());
        let auditor = principal_ref("https://issuer.test", "jani", "auditor").unwrap();
        db.disable("org-a", "risk", &auditor).unwrap();
        assert!(scope
            .mission_history(&person("auditor"), 0, 50)
            .unwrap()
            .is_none());
        change.action = MissionAction::Retire;
        scope.mission_change(&person("manager"), &change).unwrap();
        assert!(scope
            .missions(&person("operator"), "", 50)
            .unwrap()
            .unwrap()["missions"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(serde_json::from_value::<MissionChange>(json!({"mission":"verify","revision":1,"contractDigest":"a".repeat(64),"action":"draft","tenant":"other"})).is_err());
        assert!(serde_json::from_value::<AuditQuery>(json!({"tenant":"other"})).is_err());
        drop(db);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_unknown_scope_in_task_query() {
        assert!(serde_json::from_value::<TaskQuery>(json!({"tenant":"other","limit":50})).is_err());
        assert!(serde_json::from_value::<TaskQuery>(json!({"department":"other"})).is_err());
    }
}
