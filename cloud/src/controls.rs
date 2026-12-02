//! Organisation controls for the fixed-scope management gateway: groups and role bindings, mission
//! entitlement, central audit search and export, legal holds, usage by team, and residency and
//! retention settings.
//!
//! Every handler derives the actor from the verified session and the tenant and department from the
//! bound `Scope`; a request can name neither. Reads need a live (non-degraded) session. Writes also
//! need a fresh sensitive session for the same subject, the exact same origin, the `x-ifinsta-auth`
//! header and a JSON body of at most 4 KiB. Authority is decided by the store, never here.
//!
//! The fleet scheduler (`fleet_*`) is deliberately not reachable from this gateway: it has no actor
//! model, and nothing in the cloud profile registers hosts.
use crate::{
    auth::Person,
    organisation::{default_limit, reply, result, unavailable, Scope},
    App,
};
use anyhow::{anyhow, Result};
use axum::{
    extract::{Query, Request, State},
    http::{header, StatusCode},
    response::Response,
};
use ifinsta_auth_axum::SensitiveAuthUser;
use jani_store::dispatch::{
    audit::{AuditQuery, HoldScope},
    Role,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

const BODY_LIMIT: usize = 4096;
const THIRTY_DAYS: u64 = 30 * 86_400;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn plain_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn opt_id(s: &str) -> bool {
    s.is_empty() || plain_id(s)
}

fn principal_ref_shape(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn invalid(what: &str) -> Response {
    reply(StatusCode::BAD_REQUEST, json!({"error": what}))
}

fn fresh_session_required() -> Response {
    reply(
        StatusCode::UNAUTHORIZED,
        json!({"error":"fresh_session_required"}),
    )
}

/// Store errors are stable symbolic codes (`GROUP_MANAGER_ROLE_DENIED`). Anything else is an
/// infrastructure fault and is reported as the authority being unavailable, without detail.
fn refused(e: &anyhow::Error) -> Response {
    let code = e.to_string();
    let symbolic = code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !symbolic {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"organisation_authority_unavailable"}),
        );
    }
    let status = if code.ends_with("_DENIED") || code.ends_with("NOT_INDEPENDENT") {
        StatusCode::FORBIDDEN
    } else if code.ends_with("NOT_FOUND") || code.ends_with("_MISSING") {
        StatusCode::NOT_FOUND
    } else if code.ends_with("_INVALID") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::CONFLICT
    };
    reply(status, json!({"error":"change_refused","code":code}))
}

async fn read<F>(app: &Arc<App>, person: Person, f: F) -> Response
where
    F: FnOnce(&Scope, &Person) -> Result<Option<Value>> + Send + 'static,
{
    let Some(scope) = app.organisation.clone() else {
        return unavailable().await;
    };
    if person.degraded {
        return fresh_session_required();
    }
    match tokio::task::spawn_blocking(move || f(&scope, &person)).await {
        Ok(value) => result(value),
        Err(_) => result(Err(anyhow!("authority worker unavailable"))),
    }
}

/// The checks every mutation shares: a configured scope, a fresh sensitive session for the same
/// subject, same origin, the auth header, a JSON content type and a bounded body.
async fn guarded(
    app: &Arc<App>,
    person: &Person,
    sensitive: &SensitiveAuthUser,
    req: Request,
) -> Result<(Scope, axum::body::Bytes), Response> {
    let Some(scope) = app.organisation.clone() else {
        return Err(unavailable().await);
    };
    if person.degraded || sensitive.user().sub != person.sub {
        return Err(fresh_session_required());
    }
    if crate::proxy::same_origin(app, req.headers()).is_err()
        || req
            .headers()
            .get("x-ifinsta-auth")
            .and_then(|v| v.to_str().ok())
            != Some("1")
    {
        return Err(reply(
            StatusCode::FORBIDDEN,
            json!({"error":"origin_denied"}),
        ));
    }
    if req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        != Some("application/json")
    {
        return Err(reply(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({"error":"json_required"}),
        ));
    }
    match axum::body::to_bytes(req.into_body(), BODY_LIMIT).await {
        Ok(bytes) => Ok((scope, bytes)),
        Err(_) => Err(invalid("invalid_body")),
    }
}

async fn write<B, F>(
    app: &Arc<App>,
    person: Person,
    sensitive: SensitiveAuthUser,
    req: Request,
    f: F,
) -> Response
where
    B: DeserializeOwned + Send + 'static,
    F: FnOnce(&Scope, &Person, B) -> Result<Value> + Send + 'static,
{
    let (scope, bytes) = match guarded(app, &person, &sensitive, req).await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Ok(body) = serde_json::from_slice::<B>(&bytes) else {
        return invalid("invalid_change");
    };
    match tokio::task::spawn_blocking(move || f(&scope, &person, body)).await {
        Ok(Ok(mut value)) => {
            if let Some(o) = value.as_object_mut() {
                o.insert("changed".into(), json!(true));
                o.insert("executionEnabled".into(), json!(false));
            }
            reply(StatusCode::OK, value)
        }
        Ok(Err(e)) => refused(&e),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"authority_worker_unavailable"}),
        ),
    }
}

fn msg(e: String) -> anyhow::Error {
    anyhow::Error::msg(e)
}

// ---------------------------------------------------------------------------------------------
// Groups and role bindings
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(
    tag = "action",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum GroupChange {
    Upsert {
        group: String,
        display_name: String,
    },
    Member {
        group: String,
        principal: String,
        present: bool,
    },
    Bind {
        group: String,
        department: String,
        role: Role,
    },
    Unbind {
        group: String,
        department: String,
    },
}

impl Scope {
    pub(crate) fn groups(&self, person: &Person) -> Result<Option<Value>> {
        let actor = self.principal(person)?;
        let rows = self
            .open()?
            .list_groups(&actor, self.tenant())
            .map_err(msg)?;
        Ok(rows.map(|g| {
            json!({"tenant":self.tenant(),"department":self.department(),"groups":g,"executionEnabled":false})
        }))
    }

    pub(crate) fn group_change(&self, person: &Person, change: GroupChange) -> Result<Value> {
        let actor = self.principal(person)?;
        let tenant = self.tenant();
        // A bound gateway administers its own department only.
        let in_scope = |department: &str| {
            if department == self.department() {
                Ok(())
            } else {
                Err(anyhow!("GROUP_SCOPE_DENIED"))
            }
        };
        let mut db = self.open()?;
        let reconciled = match change {
            GroupChange::Upsert {
                group,
                display_name,
            } => {
                db.upsert_group(&actor, tenant, &group, &display_name)
                    .map_err(msg)?;
                None
            }
            GroupChange::Member {
                group,
                principal,
                present,
            } => Some(
                db.set_group_member(&actor, tenant, &group, &principal, present)
                    .map_err(msg)?,
            ),
            GroupChange::Bind {
                group,
                department,
                role,
            } => {
                in_scope(&department)?;
                Some(
                    db.bind_group(&actor, tenant, &group, &department, role)
                        .map_err(msg)?,
                )
            }
            GroupChange::Unbind { group, department } => {
                in_scope(&department)?;
                Some(
                    db.unbind_group(&actor, tenant, &group, &department)
                        .map_err(msg)?,
                )
            }
        };
        Ok(json!({ "reconciled": reconciled }))
    }

    pub(crate) fn entitlements(&self, person: &Person, mission: &str) -> Result<Option<Value>> {
        let actor = self.principal(person)?;
        let rows = self
            .open()?
            .mission_entitlements(&actor, self.tenant(), self.department(), mission)
            .map_err(msg)?;
        Ok(rows.map(|groups| {
            json!({"tenant":self.tenant(),"department":self.department(),"mission":mission,"groups":groups,"executionEnabled":false})
        }))
    }

    pub(crate) fn entitlement_change(
        &self,
        person: &Person,
        change: &EntitlementChange,
    ) -> Result<Value> {
        let actor = self.principal(person)?;
        self.open()?
            .entitle_mission(
                &actor,
                self.tenant(),
                self.department(),
                &change.mission,
                &change.group,
                change.allow,
            )
            .map_err(msg)?;
        Ok(json!({}))
    }
}

pub async fn groups(State(app): State<Arc<App>>, person: Person) -> Response {
    read(&app, person, |s, p| s.groups(p)).await
}

pub async fn group_admin(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: SensitiveAuthUser,
    req: Request,
) -> Response {
    write(&app, person, sensitive, req, |s, p, b: GroupChange| {
        s.group_change(p, b)
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionQuery {
    mission: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitlementChange {
    mission: String,
    group: String,
    allow: bool,
}

pub async fn entitlements(
    State(app): State<Arc<App>>,
    person: Person,
    Query(q): Query<MissionQuery>,
) -> Response {
    if !plain_id(&q.mission) {
        return invalid("invalid_mission");
    }
    read(&app, person, move |s, p| s.entitlements(p, &q.mission)).await
}

pub async fn entitlement_admin(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: SensitiveAuthUser,
    req: Request,
) -> Response {
    write(
        &app,
        person,
        sensitive,
        req,
        |s, p, b: EntitlementChange| s.entitlement_change(p, &b),
    )
    .await
}

// ---------------------------------------------------------------------------------------------
// Central audit, export and legal holds
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditParams {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    department: String,
    #[serde(default)]
    task: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    actor: String,
    #[serde(default)]
    from: Option<u64>,
    #[serde(default)]
    to: Option<u64>,
}

impl AuditParams {
    fn valid(&self, max_limit: u32) -> bool {
        (1..=max_limit).contains(&self.limit)
            && self.after <= i64::MAX as u64
            && opt_id(&self.department)
            && opt_id(&self.task)
            && opt_id(&self.action)
            && (self.actor.is_empty() || principal_ref_shape(&self.actor))
            && self.from.is_none_or(|v| v <= i64::MAX as u64)
            && self.to.is_none_or(|v| v <= i64::MAX as u64)
            && self.from.zip(self.to).is_none_or(|(a, b)| a < b)
    }

    fn query(&self) -> AuditQuery<'_> {
        AuditQuery {
            after: self.after,
            limit: self.limit,
            department: &self.department,
            task: &self.task,
            action: &self.action,
            actor: &self.actor,
            from_at: self.from,
            to_at: self.to,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldKind {
    Tenant,
    Department,
    Task,
}

#[derive(Deserialize)]
#[serde(
    tag = "action",
    rename_all = "snake_case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum HoldChange {
    Place {
        scope: HoldKind,
        #[serde(default)]
        target: String,
        reason: String,
    },
    Release {
        hold_id: u64,
    },
}

impl Scope {
    pub(crate) fn audit(&self, person: &Person, q: &AuditParams) -> Result<Option<Value>> {
        let actor = self.principal(person)?;
        let rows = self
            .open()?
            .audit_search(&actor, self.tenant(), &q.query())
            .map_err(msg)?;
        Ok(rows.map(|events| {
            json!({"tenant":self.tenant(),"events":events,"signed":false,"scope":"audit_search_page","executionEnabled":false})
        }))
    }

    /// Recorded in the export log with the caller as the exporter.
    pub(crate) fn audit_export(&self, person: &Person, q: &AuditParams) -> Result<Option<Value>> {
        let actor = self.principal(person)?;
        let page = self
            .open()?
            .audit_export(&actor, self.tenant(), &q.query(), now())
            .map_err(msg)?;
        page.map(|p| serde_json::to_value(p).map_err(anyhow::Error::from))
            .transpose()
    }

    pub(crate) fn audit_controls(&self, person: &Person) -> Result<Option<Value>> {
        let actor = self.principal(person)?;
        let db = self.open()?;
        let tenant = self.tenant();
        let exports = db.audit_export_history(&actor, tenant).map_err(msg)?;
        let holds = db.list_holds(&actor, tenant, false).map_err(msg)?;
        let purges = db.purge_history(&actor, tenant).map_err(msg)?;
        if exports.is_none() && holds.is_none() && purges.is_none() {
            return Ok(None);
        }
        Ok(Some(
            json!({"tenant":tenant,"exports":exports,"holds":holds,"purges":purges,"executionEnabled":false}),
        ))
    }

    pub(crate) fn hold_change(&self, person: &Person, change: HoldChange) -> Result<Value> {
        let actor = self.principal(person)?;
        let tenant = self.tenant();
        let mut db = self.open()?;
        match change {
            HoldChange::Place {
                scope,
                target,
                reason,
            } => {
                let hold = match &scope {
                    HoldKind::Tenant if target.is_empty() => HoldScope::Tenant,
                    HoldKind::Department => HoldScope::Department(&target),
                    HoldKind::Task => HoldScope::Task(&target),
                    HoldKind::Tenant => return Err(anyhow!("HOLD_REQUEST_INVALID")),
                };
                let id = db
                    .place_hold(&actor, tenant, hold, &reason, now())
                    .map_err(msg)?;
                Ok(json!({"holdId": id}))
            }
            HoldChange::Release { hold_id } => {
                db.release_hold(&actor, tenant, hold_id, now())
                    .map_err(msg)?;
                Ok(json!({"holdId": hold_id}))
            }
        }
    }
}

pub async fn audit(
    State(app): State<Arc<App>>,
    person: Person,
    Query(q): Query<AuditParams>,
) -> Response {
    if !q.valid(100) {
        return invalid("invalid_query");
    }
    read(&app, person, move |s, p| s.audit(p, &q)).await
}

/// A POST because exporting writes to the export log; a GET must not have that side effect.
pub async fn audit_export(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: SensitiveAuthUser,
    req: Request,
) -> Response {
    // The export page is the response body, so it cannot use `write`'s `changed` envelope.
    let (scope, bytes) = match guarded(&app, &person, &sensitive, req).await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    let Ok(q) = serde_json::from_slice::<AuditParams>(&bytes) else {
        return invalid("invalid_query");
    };
    if !q.valid(500) {
        return invalid("invalid_query");
    }
    match tokio::task::spawn_blocking(move || scope.audit_export(&person, &q)).await {
        Ok(Ok(Some(page))) => reply(StatusCode::OK, page),
        Ok(Ok(None)) => result(Ok(None)),
        Ok(Err(e)) => refused(&e),
        Err(_) => result(Err(anyhow!("authority worker unavailable"))),
    }
}

pub async fn audit_controls(State(app): State<Arc<App>>, person: Person) -> Response {
    read(&app, person, |s, p| s.audit_controls(p)).await
}

pub async fn holds(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: SensitiveAuthUser,
    req: Request,
) -> Response {
    write(&app, person, sensitive, req, |s, p, b: HoldChange| {
        s.hold_change(p, b)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Usage and cost by team
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageParams {
    #[serde(default)]
    from: Option<u64>,
    #[serde(default)]
    to: Option<u64>,
    #[serde(default)]
    department: String,
}

impl Scope {
    pub(crate) fn usage(
        &self,
        person: &Person,
        from: u64,
        to: u64,
        department: &str,
    ) -> Result<Option<Value>> {
        let actor = self.principal(person)?;
        let db = self.open()?;
        let tenant = self.tenant();
        let Some(by_department) = db
            .usage_by_department(&actor, tenant, from, to)
            .map_err(msg)?
        else {
            return Ok(None);
        };
        let total = db
            .usage_organisation_total(&actor, tenant, from, to)
            .map_err(msg)?;
        let by_principal = if department.is_empty() {
            None
        } else {
            db.usage_by_principal(&actor, tenant, department, from, to)
                .map_err(msg)?
        };
        Ok(Some(json!({
            "tenant":tenant,"from":from,"to":to,"unit":"micro_usd",
            "byDepartment":by_department,"organisationTotal":total,"byPrincipal":by_principal,
            "executionEnabled":false
        })))
    }
}

pub async fn usage(
    State(app): State<Arc<App>>,
    person: Person,
    Query(q): Query<UsageParams>,
) -> Response {
    let to = q.to.unwrap_or_else(now);
    let from = q.from.unwrap_or_else(|| to.saturating_sub(THIRTY_DAYS));
    if from >= to || to > i64::MAX as u64 || !opt_id(&q.department) {
        return invalid("invalid_query");
    }
    read(&app, person, move |s, p| {
        s.usage(p, from, to, &q.department)
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Residency and retention
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(tag = "field", rename_all = "camelCase", deny_unknown_fields)]
pub enum SettingsChange {
    /// `value` is required, so omitting it is an error rather than a silent clear. `null` clears.
    Region {
        value: Value,
    },
    RetentionDays {
        value: Value,
    },
}

impl Scope {
    pub(crate) fn settings(&self, person: &Person) -> Result<Option<Value>> {
        let actor = self.principal(person)?;
        let db = self.open()?;
        let tenant = self.tenant();
        let Some(s) = db.tenant_settings(&actor, tenant).map_err(msg)? else {
            return Ok(None);
        };
        let admin = db.is_org_admin(&actor, tenant).map_err(msg)?;
        let history = if admin {
            db.tenant_policy_history(&actor, tenant).map_err(msg)?
        } else {
            None
        };
        Ok(Some(json!({
            "tenant":tenant,"region":s.region,"retentionDays":s.retention_days,
            "storeRegion":s.store_region,"residencyMismatch":s.residency_mismatch,
            "regionIsOperatorAttestedLabel":true,"isOrgAdmin":admin,"history":history,
            "executionEnabled":false
        })))
    }

    pub(crate) fn settings_change(&self, person: &Person, change: SettingsChange) -> Result<Value> {
        let actor = self.principal(person)?;
        let tenant = self.tenant();
        let mut db = self.open()?;
        match change {
            SettingsChange::Region { value } => {
                let region = match &value {
                    Value::Null => None,
                    Value::String(s) => Some(s.as_str()),
                    _ => return Err(anyhow!("RESIDENCY_REQUEST_INVALID")),
                };
                db.set_tenant_region(&actor, tenant, region, now())
                    .map_err(msg)?;
            }
            SettingsChange::RetentionDays { value } => {
                let days = match &value {
                    Value::Null => None,
                    Value::Number(n) => Some(
                        n.as_u64()
                            .and_then(|v| u32::try_from(v).ok())
                            .ok_or_else(|| anyhow!("RESIDENCY_REQUEST_INVALID"))?,
                    ),
                    _ => return Err(anyhow!("RESIDENCY_REQUEST_INVALID")),
                };
                db.set_tenant_retention(&actor, tenant, days, now())
                    .map_err(msg)?;
            }
        }
        Ok(json!({}))
    }
}

pub async fn settings(State(app): State<Arc<App>>, person: Person) -> Response {
    read(&app, person, |s, p| s.settings(p)).await
}

pub async fn settings_admin(
    State(app): State<Arc<App>>,
    person: Person,
    sensitive: SensitiveAuthUser,
    req: Request,
) -> Response {
    write(&app, person, sensitive, req, |s, p, b: SettingsChange| {
        s.settings_change(p, b)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use jani_store::dispatch::principal_ref;
    use std::fs;

    const ISS: &str = "https://issuer.test";

    fn person(sub: &str) -> Person {
        Person {
            sub: sub.into(),
            email: Some("shared@example.test".into()),
            email_verified: true,
            name: None,
            degraded: false,
        }
    }

    fn scope(tag: &str) -> (Scope, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("jani-ctl-{tag}-{}-{}", std::process::id(), now()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        (
            Scope::configure(&dir, "org-a", "risk", ISS, "jani").unwrap(),
            dir,
        )
    }

    fn enrol(scope: &Scope, sub: &str, role: Role) -> String {
        scope
            .open()
            .unwrap()
            .enroll_identity("org-a", "risk", (ISS, "jani", sub), role)
            .unwrap()
    }

    fn code(r: Result<Value>) -> String {
        r.unwrap_err().to_string()
    }

    #[test]
    fn groups_bind_roles_and_only_managers_may_administer() {
        let (scope, dir) = scope("groups");
        enrol(&scope, "boss", Role::Manager);
        enrol(&scope, "op", Role::Operator);
        let member = principal_ref(ISS, "jani", "newbie").unwrap();
        let change = |v: Value| serde_json::from_value::<GroupChange>(v).unwrap();
        assert_eq!(
            code(scope.group_change(
                &person("op"),
                change(json!({"action":"upsert","group":"eng","displayName":"Eng"}))
            )),
            "GROUP_MANAGER_ROLE_DENIED"
        );
        assert!(scope.groups(&person("op")).unwrap().is_none());
        scope
            .group_change(
                &person("boss"),
                change(json!({"action":"upsert","group":"eng","displayName":"Eng"})),
            )
            .unwrap();
        scope
            .group_change(
                &person("boss"),
                change(
                    json!({"action":"bind","group":"eng","department":"risk","role":"operator"}),
                ),
            )
            .unwrap();
        let r = scope
            .group_change(
                &person("boss"),
                change(json!({"action":"member","group":"eng","principal":member,"present":true})),
            )
            .unwrap();
        assert_eq!(r["reconciled"]["added"], 1);
        // The group-provided role is real authority: the new member now has a live role.
        assert_eq!(
            scope.summary(&person("newbie")).unwrap().unwrap()["role"],
            "operator"
        );
        // A bound gateway cannot bind another department, even for a manager of the tenant.
        assert_eq!(
            code(scope.group_change(
                &person("boss"),
                change(
                    json!({"action":"bind","group":"eng","department":"sales","role":"operator"})
                )
            )),
            "GROUP_SCOPE_DENIED"
        );
        let r = scope
            .group_change(
                &person("boss"),
                change(json!({"action":"unbind","group":"eng","department":"risk"})),
            )
            .unwrap();
        assert_eq!(r["reconciled"]["removed"], 1);
        assert!(scope.summary(&person("newbie")).unwrap().is_none());
        let mut degraded = person("boss");
        degraded.degraded = true;
        assert!(scope.groups(&degraded).is_err());
        // Unknown fields, including a request-supplied tenant, are refused.
        assert!(serde_json::from_value::<GroupChange>(
            json!({"action":"upsert","group":"x","displayName":"X","tenant":"other"})
        )
        .is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_usage_and_holds_follow_roles_with_independent_release() {
        let (scope, dir) = scope("audit");
        enrol(&scope, "boss", Role::Manager);
        enrol(&scope, "aud1", Role::Auditor);
        enrol(&scope, "aud2", Role::Auditor);
        enrol(&scope, "op", Role::Operator);
        let q = |v: Value| serde_json::from_value::<AuditParams>(v).unwrap();
        assert!(scope.audit(&person("op"), &q(json!({}))).unwrap().is_none());
        assert!(scope
            .audit(&person("aud1"), &q(json!({})))
            .unwrap()
            .is_some());
        assert!(scope
            .audit_export(&person("op"), &q(json!({})))
            .unwrap()
            .is_none());
        let page = scope
            .audit_export(&person("aud1"), &q(json!({"limit":500})))
            .unwrap()
            .unwrap();
        assert_eq!(page["signed"], false);
        assert_eq!(
            scope.audit_controls(&person("aud1")).unwrap().unwrap()["exports"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(scope.audit_controls(&person("op")).unwrap().is_none());
        // Query validation happens before the store is reached.
        assert!(!q(json!({"limit":0})).valid(100));
        assert!(!q(json!({"limit":101})).valid(100));
        assert!(q(json!({"limit":101})).valid(500));
        assert!(!q(json!({"task":"a/b"})).valid(100));
        assert!(!q(json!({"actor":"nothex"})).valid(100));
        assert!(!q(json!({"from":5,"to":5})).valid(100));
        assert!(serde_json::from_value::<AuditParams>(json!({"tenant":"other"})).is_err());
        // Holds: placing needs an auditor, releasing needs a different auditor.
        let hold = |v: Value| serde_json::from_value::<HoldChange>(v).unwrap();
        assert_eq!(
            code(scope.hold_change(
                &person("op"),
                hold(json!({"action":"place","scope":"tenant","reason":"case 1"}))
            )),
            "HOLD_AUDITOR_ROLE_DENIED"
        );
        let id = scope
            .hold_change(
                &person("aud1"),
                hold(json!({"action":"place","scope":"tenant","reason":"case 1"})),
            )
            .unwrap()["holdId"]
            .as_u64()
            .unwrap();
        assert_eq!(
            code(scope.hold_change(
                &person("aud1"),
                hold(json!({"action":"release","holdId":id}))
            )),
            "HOLD_RELEASE_NOT_INDEPENDENT"
        );
        scope
            .hold_change(
                &person("aud2"),
                hold(json!({"action":"release","holdId":id})),
            )
            .unwrap();
        assert_eq!(
            code(scope.hold_change(
                &person("aud1"),
                hold(json!({"action":"place","scope":"tenant","target":"x","reason":"r"}))
            )),
            "HOLD_REQUEST_INVALID"
        );
        // Usage: a manager sees their department's rollup; an operator sees nothing.
        assert!(scope.usage(&person("op"), 0, 10, "").unwrap().is_none());
        let u = scope
            .usage(&person("boss"), 0, 10, "risk")
            .unwrap()
            .unwrap();
        assert_eq!(u["unit"], "micro_usd");
        assert_eq!(u["byDepartment"][0]["subject"], "risk");
        assert!(scope.usage(&person("boss"), 10, 10, "").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn residency_and_retention_are_admin_only_and_never_clear_silently() {
        let (scope, dir) = scope("settings");
        enrol(&scope, "boss", Role::Manager);
        enrol(&scope, "op", Role::Operator);
        let ch = |v: Value| serde_json::from_value::<SettingsChange>(v).unwrap();
        assert_eq!(
            code(scope.settings_change(
                &person("op"),
                ch(json!({"field":"region","value":"eu-west-1"}))
            )),
            "RESIDENCY_ADMIN_ROLE_DENIED"
        );
        scope
            .settings_change(
                &person("boss"),
                ch(json!({"field":"region","value":"eu-west-1"})),
            )
            .unwrap();
        scope
            .settings_change(
                &person("boss"),
                ch(json!({"field":"retentionDays","value":90})),
            )
            .unwrap();
        let s = scope.settings(&person("boss")).unwrap().unwrap();
        assert_eq!(s["region"], "eu-west-1");
        assert_eq!(s["retentionDays"], 90);
        // No store region was attested, so the mismatch is surfaced, not hidden.
        assert_eq!(s["residencyMismatch"], true);
        assert_eq!(s["regionIsOperatorAttestedLabel"], true);
        assert_eq!(s["history"].as_array().unwrap().len(), 2);
        let s = scope.settings(&person("op")).unwrap().unwrap();
        assert_eq!(s["isOrgAdmin"], false);
        assert!(s["history"].is_null());
        // Omitting `value` is an error, not a clear; wrong types are refused.
        assert!(serde_json::from_value::<SettingsChange>(json!({"field":"region"})).is_err());
        assert_eq!(
            code(scope.settings_change(
                &person("boss"),
                ch(json!({"field":"retentionDays","value":"30"}))
            )),
            "RESIDENCY_REQUEST_INVALID"
        );
        scope
            .settings_change(&person("boss"), ch(json!({"field":"region","value":null})))
            .unwrap();
        assert!(scope.settings(&person("boss")).unwrap().unwrap()["region"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mission_entitlement_is_manager_only_and_bound_to_the_department() {
        let (scope, dir) = scope("entitle");
        enrol(&scope, "boss", Role::Manager);
        enrol(&scope, "op", Role::Operator);
        let change = EntitlementChange {
            mission: "verify".into(),
            group: "eng".into(),
            allow: true,
        };
        {
            let boss = principal_ref(ISS, "jani", "boss").unwrap();
            let mut db = scope.open().unwrap();
            db.upsert_group(&boss, "org-a", "eng", "Engineering")
                .unwrap();
            db.draft_mission(
                &boss,
                &jani_store::dispatch::MissionDraft {
                    tenant: "org-a",
                    department: "risk",
                    mission: "verify",
                    revision: 1,
                    contract_digest: &"a".repeat(64),
                },
            )
            .unwrap();
        }
        assert_eq!(
            code(scope.entitlement_change(&person("op"), &change)),
            "ENTITLEMENT_MANAGER_ROLE_DENIED"
        );
        scope.entitlement_change(&person("boss"), &change).unwrap();
        assert_eq!(
            scope
                .entitlements(&person("boss"), "verify")
                .unwrap()
                .unwrap()["groups"][0],
            "eng"
        );
        assert!(scope
            .entitlements(&person("op"), "verify")
            .unwrap()
            .is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refusals_map_to_status_without_leaking_internals() {
        let status = |m: &str| refused(&anyhow!(m.to_string())).status();
        assert_eq!(status("GROUP_MANAGER_ROLE_DENIED"), StatusCode::FORBIDDEN);
        assert_eq!(
            status("HOLD_RELEASE_NOT_INDEPENDENT"),
            StatusCode::FORBIDDEN
        );
        assert_eq!(status("GROUP_NOT_FOUND"), StatusCode::NOT_FOUND);
        assert_eq!(status("AUDIT_QUERY_INVALID"), StatusCode::BAD_REQUEST);
        assert_eq!(status("HOLD_ALREADY_RELEASED"), StatusCode::CONFLICT);
        assert_eq!(
            status("database disk image is malformed at /var/lib/x"),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
