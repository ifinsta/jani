//! Single-host dispatch state machine for a trusted manager service.
//! Callers must authenticate principals outside this library. The state directory
//! must be inaccessible to workers; possession of a database handle is privileged.
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

mod admission;
pub mod audit;
mod entitlement;
pub mod fleet;
mod groups;
mod missions;
pub mod residency;
pub mod scim;
mod session_intent;
pub mod usage;
pub use admission::{Admission, AdmissionRequest, DrainReport, OutboxItem};
pub use groups::{GroupSummary, Reconciled};
pub use missions::{MissionDraft, MissionRevision};
pub use session_intent::{IssueSession, SessionIntent};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Manager,
    Supervisor,
    Operator,
    Reviewer,
    Auditor,
}
impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Manager => "manager",
            Self::Supervisor => "supervisor",
            Self::Operator => "operator",
            Self::Reviewer => "reviewer",
            Self::Auditor => "auditor",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Offer {
    pub tenant: String,
    pub department: String,
    pub task: String,
    pub operator: String,
    pub agent: String,
    pub epoch: u64,
    pub expires: u64,
    // Exact serialized, independently derived assignment context.
    pub context: String,
}
#[derive(Clone, Debug)]
pub struct Lease {
    pub offer: Offer,
    pub state: String,
    pub maker: String,
    pub approver: Option<String>,
    pub evidence: Option<String>,
}
pub struct Promotion {
    pub offer: Offer,
    pub nonce: String,
    pub expires: u64,
}
pub struct Review<'a> {
    pub expected: &'a str,
    pub review_digest: &'a str,
    pub accept: bool,
}
/// Reserved non-executable planning context.
pub const PLANNING_CONTEXT: &str = "PLANNING_ONLY_NOT_EXECUTABLE";

/// An authenticated RP identity, supplied only by a trusted application.
/// Tuple boundaries are provided by JSON serialization. This is a stable
/// reference, not a secret, signature, or bearer credential.
pub fn principal_ref(issuer: &str, client: &str, subject: &str) -> Result<String> {
    if ![issuer, client, subject]
        .iter()
        .all(|v| !v.is_empty() && v.len() <= 2048 && !v.chars().any(char::is_control))
    {
        return Err("invalid relying-party identity".into());
    }
    let bytes = serde_json::to_vec(&(issuer, client, subject)).map_err(|e| e.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MembershipSummary {
    pub tenant: String,
    pub department: String,
    pub role: Role,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TaskSummary {
    pub task: String,
    pub epoch: u64,
    pub expires: u64,
    pub state: String,
    pub agent: String,
}

impl Role {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "manager" => Ok(Self::Manager),
            "supervisor" => Ok(Self::Supervisor),
            "operator" => Ok(Self::Operator),
            "reviewer" => Ok(Self::Reviewer),
            "auditor" => Ok(Self::Auditor),
            _ => Err("invalid stored role".into()),
        }
    }
}
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScopedMember {
    pub principal: String,
    pub role: Role,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScopedEvent {
    pub sequence: u64,
    pub task: String,
    pub epoch: u64,
    pub actor: String,
    pub action: String,
    pub at: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct ScopedEventQuery<'a> {
    pub after: u64,
    pub limit: u32,
    pub task: &'a str,
    pub action: &'a str,
}

pub struct DispatchStore {
    db: Connection,
}
type Result<T> = std::result::Result<T, String>;

/// Disables one enabled membership and cancels sessions for plans on which that principal was the
/// maker or independent checker, in the caller's transaction. Returns whether a membership changed.
/// The next transaction cannot claim their stale authorizations.
fn revoke_member(
    tx: &Transaction<'_>,
    tenant: &str,
    department: &str,
    principal: &str,
) -> Result<bool> {
    let changed = tx
        .execute(
            "UPDATE member SET enabled=0
             WHERE tenant=?1 AND department=?2 AND principal=?3 AND enabled=1",
            params![tenant, department, principal],
        )
        .map_err(sql)?;
    if changed != 1 {
        return Ok(false);
    }
    tx.execute(
        "UPDATE session_intent SET state='revoked'
         WHERE tenant=?1 AND department=?2 AND state='issued'
         AND (principal=?3 OR EXISTS (
              SELECT 1 FROM lease
              WHERE lease.tenant=session_intent.tenant
                AND lease.task=session_intent.task
                AND (lease.maker=?3 OR lease.approver=?3)))",
        params![tenant, department, principal],
    )
    .map_err(sql)?;
    Ok(true)
}
fn sql(e: rusqlite::Error) -> String {
    e.to_string()
}
fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
impl DispatchStore {
    pub fn open(path: &Path) -> Result<Self> {
        // SQLite's in-memory database is not a file; on Windows `:memory:` is not even a valid
        // file name, so the symlink check must not be asked about it.
        if path != Path::new(":memory:") {
            super::safe(path)?;
        }
        let db = Connection::open(path).map_err(sql)?;
        super::harden(&db)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS member(
            tenant TEXT NOT NULL, department TEXT NOT NULL, principal TEXT NOT NULL,
            role TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
            PRIMARY KEY(tenant,department,principal));
        CREATE TABLE IF NOT EXISTS tenant_offboarding(
            tenant TEXT NOT NULL, principal TEXT NOT NULL,
            PRIMARY KEY(tenant,principal));
        CREATE TABLE IF NOT EXISTS lease(
            tenant TEXT NOT NULL,task TEXT NOT NULL,body TEXT NOT NULL,state TEXT NOT NULL,
            maker TEXT NOT NULL,approver TEXT,evidence TEXT,PRIMARY KEY(tenant,task));
        CREATE TABLE IF NOT EXISTS nonce(
            tenant TEXT NOT NULL,nonce TEXT NOT NULL,PRIMARY KEY(tenant,nonce));
        CREATE TABLE IF NOT EXISTS event(
            seq INTEGER PRIMARY KEY AUTOINCREMENT,tenant TEXT NOT NULL,task TEXT NOT NULL,
            epoch INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,
            evidence TEXT,at INTEGER NOT NULL);",
        )
        .map_err(sql)?;
        session_intent::setup(&db)?;
        missions::setup(&db)?;
        admission::setup(&db)?;
        groups::setup(&db)?;
        entitlement::setup(&db)?;
        usage::setup(&db)?;
        fleet::setup(&db)?;
        residency::setup(&db)?;
        audit::setup(&db)?;
        Ok(Self { db })
    }
    // Administrative bootstrap only; intentionally not an agent-facing operation.
    pub fn provision(
        &mut self,
        tenant: &str,
        department: &str,
        principal: &str,
        role: Role,
    ) -> Result<()> {
        if ![tenant, department, principal].iter().all(|v| id(v)) {
            return Err("invalid member".into());
        }
        let tx = self.tx()?;
        let offboarded: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tenant_offboarding WHERE tenant=?1 AND principal=?2)",
                params![tenant, principal],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if offboarded {
            return Err("principal offboarded from tenant".into());
        }
        tx.execute(
            "INSERT INTO member(tenant,department,principal,role) VALUES(?1,?2,?3,?4)",
            params![tenant, department, principal, role.name()],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }
    /// Offline privileged enrollment. No email, display name, or role claim
    /// is used. A disabled membership cannot be silently re-enrolled.
    pub fn enroll_identity(
        &mut self,
        tenant: &str,
        department: &str,
        identity: (&str, &str, &str),
        role: Role,
    ) -> Result<String> {
        let principal = principal_ref(identity.0, identity.1, identity.2)?;
        self.provision(tenant, department, &principal, role)?;
        Ok(principal)
    }

    /// Only live memberships of the independently authenticated caller.
    /// The caller must not expose an arbitrary principal lookup to browsers.
    pub fn memberships(&self, principal: &str) -> Result<Vec<MembershipSummary>> {
        if !id(principal) {
            return Err("invalid principal".into());
        }
        let mut stmt = self
            .db
            .prepare(
                "SELECT tenant,department,role FROM member
            WHERE principal=?1 AND enabled=1 ORDER BY tenant,department LIMIT 101",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map([principal], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(sql)?;
        let mut result = Vec::new();
        for row in rows {
            let (tenant, department, role) = row.map_err(sql)?;
            result.push(MembershipSummary {
                tenant,
                department,
                role: Role::parse(&role)?,
            });
        }
        if result.len() > 100 {
            return Err("membership listing limit exceeded".into());
        }
        Ok(result)
    }

    /// Exact enabled membership lookup for a fixed deployment scope. No
    /// email, client-provided role or membership in a different scope qualifies.
    pub fn membership_role(
        &self,
        principal: &str,
        tenant: &str,
        department: &str,
    ) -> Result<Option<Role>> {
        if !digest(principal) || !id(tenant) || !id(department) {
            return Err("invalid membership scope".into());
        }
        let role: Option<String> = self
            .db
            .query_row(
                "SELECT role FROM member WHERE principal=?1 AND tenant=?2
             AND department=?3 AND enabled=1",
                params![principal, tenant, department],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql)?;
        role.as_deref().map(Role::parse).transpose()
    }

    /// Manager-only directory projection; stable RP references, never email or tokens.
    /// The role and data are checked in the same read transaction.
    pub fn scope_members(
        &mut self,
        principal: &str,
        tenant: &str,
        department: &str,
        after: &str,
        limit: u32,
    ) -> Result<Option<Vec<ScopedMember>>> {
        if !digest(principal)
            || !id(tenant)
            || !id(department)
            || (!after.is_empty() && !digest(after))
            || !(1..=100).contains(&limit)
        {
            return Err("invalid directory query".into());
        }
        let tx = self.db.transaction().map_err(sql)?;
        let role: Option<String> = tx.query_row(
            "SELECT role FROM member WHERE tenant=?1 AND department=?2 AND principal=?3 AND enabled=1",
            params![tenant, department, principal], |r| r.get(0),
        ).optional().map_err(sql)?;
        if role.as_deref() != Some(Role::Manager.name()) {
            return Ok(None);
        }
        let rows = {
            let mut stmt = tx
                .prepare(
                    "SELECT principal,role FROM member WHERE tenant=?1 AND department=?2
                 AND enabled=1 AND principal>?3 ORDER BY principal LIMIT ?4",
                )
                .map_err(sql)?;
            let mapped = stmt
                .query_map(params![tenant, department, after, limit], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(sql)?;
            let mut rows = Vec::new();
            for row in mapped {
                let (principal, role) = row.map_err(sql)?;
                rows.push(ScopedMember {
                    principal,
                    role: Role::parse(&role)?,
                });
            }
            rows
        };
        tx.commit().map_err(sql)?;
        Ok(Some(rows))
    }

    /// Auditor-only dispatch history. This is not a global journal or legal-hold export.
    /// Current lease department is invariant across all reoffers of a task.
    pub fn scope_events(
        &mut self,
        principal: &str,
        tenant: &str,
        department: &str,
        after: u64,
        limit: u32,
    ) -> Result<Option<Vec<ScopedEvent>>> {
        self.scope_events_filtered(
            principal,
            tenant,
            department,
            ScopedEventQuery {
                after,
                limit,
                task: "",
                action: "",
            },
        )
    }

    /// Exact-match filters keep the search bound to the same authorised scope.
    pub fn scope_events_filtered(
        &mut self,
        principal: &str,
        tenant: &str,
        department: &str,
        query: ScopedEventQuery<'_>,
    ) -> Result<Option<Vec<ScopedEvent>>> {
        let ScopedEventQuery {
            after,
            limit,
            task,
            action,
        } = query;
        if (!task.is_empty() && !id(task))
            || (!action.is_empty() && !id(action))
            || !digest(principal)
            || !id(tenant)
            || !id(department)
            || after > i64::MAX as u64
            || !(1..=100).contains(&limit)
        {
            return Err("invalid audit query".into());
        }
        let tx = self.db.transaction().map_err(sql)?;
        let role: Option<String> = tx.query_row(
            "SELECT role FROM member WHERE tenant=?1 AND department=?2 AND principal=?3 AND enabled=1",
            params![tenant, department, principal], |r| r.get(0),
        ).optional().map_err(sql)?;
        if role.as_deref() != Some(Role::Auditor.name()) {
            return Ok(None);
        }
        let rows = {
            let mut stmt = tx
                .prepare(
                    "SELECT e.seq,e.task,e.epoch,e.actor,e.action,e.at FROM event e
                 JOIN lease l ON l.tenant=e.tenant AND l.task=e.task
                 WHERE e.tenant=?1 AND json_extract(l.body,'$.department')=?2
                 AND e.seq>?3 AND (?5='' OR e.task=?5) AND (?6='' OR e.action=?6)
                 ORDER BY e.seq LIMIT ?4",
                )
                .map_err(sql)?;
            let mapped = stmt
                .query_map(
                    params![tenant, department, after, limit, task, action],
                    |r| {
                        Ok(ScopedEvent {
                            sequence: r.get(0)?,
                            task: r.get(1)?,
                            epoch: r.get(2)?,
                            actor: r.get(3)?,
                            action: r.get(4)?,
                            at: r.get(5)?,
                        })
                    },
                )
                .map_err(sql)?;
            mapped.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?
        };
        tx.commit().map_err(sql)?;
        Ok(Some(rows))
    }

    /// Read-only redacted dashboard. Membership and records are evaluated in
    /// one SQLite read transaction; no contract, evidence, or user identifiers
    /// are disclosed. Operators see only their own assignments.
    pub fn scope_tasks(
        &mut self,
        principal: &str,
        tenant: &str,
        department: &str,
        after: &str,
        limit: u32,
    ) -> Result<Vec<TaskSummary>> {
        self.list_tasks(principal, tenant, department, after, limit, false)
    }
    pub fn planning_tasks(
        &mut self,
        principal: &str,
        tenant: &str,
        department: &str,
        after: &str,
        limit: u32,
    ) -> Result<Vec<TaskSummary>> {
        self.list_tasks(principal, tenant, department, after, limit, true)
    }
    fn list_tasks(
        &mut self,
        principal: &str,
        tenant: &str,
        department: &str,
        after: &str,
        limit: u32,
        planning_only: bool,
    ) -> Result<Vec<TaskSummary>> {
        if ![principal, tenant, department].iter().all(|v| id(v))
            || (!after.is_empty() && !id(after))
            || !(1..=100).contains(&limit)
        {
            return Err("invalid dashboard query".into());
        }
        let tx = self.db.transaction().map_err(sql)?;
        let role: String = tx
            .query_row(
                "SELECT role FROM member WHERE tenant=?1 AND department=?2
            AND principal=?3 AND enabled=1",
                params![tenant, department, principal],
                |r| r.get(0),
            )
            .map_err(sql)?;
        let role = Role::parse(&role)?;
        let rows = {
            let mut stmt = tx
                .prepare(
                    "SELECT body,state FROM lease WHERE tenant=?1
                AND json_extract(body,'$.department')=?2 AND task>?3
                AND (?4=0 OR json_extract(body,'$.operator')=?5)
                AND (?7=0 OR json_extract(body,'$.context')=?8)
                ORDER BY task LIMIT ?6",
                )
                .map_err(sql)?;
            let values = stmt
                .query_map(
                    params![
                        tenant,
                        department,
                        after,
                        role == Role::Operator,
                        principal,
                        limit,
                        planning_only,
                        PLANNING_CONTEXT
                    ],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .map_err(sql)?;
            let mut result = Vec::new();
            for row in values {
                let (body, state) = row.map_err(sql)?;
                let offer: Offer = serde_json::from_str(&body).map_err(|e| e.to_string())?;
                result.push(TaskSummary {
                    task: offer.task,
                    epoch: offer.epoch,
                    expires: offer.expires,
                    state,
                    agent: offer.agent,
                });
            }
            result
        };
        tx.commit().map_err(sql)?;
        Ok(rows)
    }

    // Administrative revocation and intent invalidation happen in one
    // IMMEDIATE transaction, not in a preflight read and subsequent write.
    pub fn disable(&mut self, tenant: &str, department: &str, principal: &str) -> Result<()> {
        let tx = self.tx()?;
        if !revoke_member(&tx, tenant, department, principal)? {
            return Err("unknown or already disabled member".into());
        }
        tx.commit().map_err(sql)
    }
    /// Privileged organisation offboarding; never exposed to an agent or browser.
    /// The durable tombstone also blocks enrollment into a new department.
    /// Repeating a completed offboarding is safe and returns zero changed rows.
    /// Claimed intents and running work are not cancelled by this method.
    pub fn offboard_identity(
        &mut self,
        tenant: &str,
        identity: (&str, &str, &str),
    ) -> Result<usize> {
        if !id(tenant) {
            return Err("invalid tenant".into());
        }
        let principal = principal_ref(identity.0, identity.1, identity.2)?;
        let tx = self.tx()?;
        let known: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM member WHERE tenant=?1 AND principal=?2)",
                params![tenant, principal],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if !known {
            return Err("unknown tenant member".into());
        }
        tx.execute(
            "INSERT OR IGNORE INTO tenant_offboarding(tenant,principal) VALUES(?1,?2)",
            params![tenant, principal],
        )
        .map_err(sql)?;
        let changed = tx
            .execute(
                "UPDATE member SET enabled=0 WHERE tenant=?1 AND principal=?2 AND enabled=1",
                params![tenant, principal],
            )
            .map_err(sql)?;
        tx.execute(
            "UPDATE session_intent SET state='revoked'
             WHERE tenant=?1 AND state='issued'
             AND (principal=?2 OR EXISTS (
                  SELECT 1 FROM lease
                  WHERE lease.tenant=session_intent.tenant
                    AND lease.task=session_intent.task
                    AND (lease.maker=?2 OR lease.approver=?2)))",
            params![tenant, principal],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(changed)
    }

    fn tx(&mut self) -> Result<Transaction<'_>> {
        self.db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)
    }
    fn role(db: &Connection, o: &Offer, actor: &str, role: Role) -> Result<()> {
        let found:Option<String>=db.query_row("SELECT role FROM member WHERE tenant=?1 AND department=?2 AND principal=?3 AND enabled=1",
            params![o.tenant,o.department,actor],|r|r.get(0)).optional().map_err(sql)?;
        if found.as_deref() != Some(role.name()) {
            return Err("role or scope denied".into());
        }
        Ok(())
    }
    fn get(db: &Connection, tenant: &str, task: &str) -> Result<Lease> {
        let (body, state, maker, approver, evidence): (
            String,
            String,
            String,
            Option<String>,
            Option<String>,
        ) = db
            .query_row(
                "SELECT body,state,maker,approver,evidence FROM lease WHERE tenant=?1 AND task=?2",
                params![tenant, task],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(sql)?;
        Ok(Lease {
            offer: serde_json::from_str(&body).map_err(|e| e.to_string())?,
            state,
            maker,
            approver,
            evidence,
        })
    }
    fn event(
        db: &Connection,
        o: &Offer,
        actor: &str,
        action: &str,
        evidence: Option<&str>,
        now: u64,
    ) -> Result<()> {
        db.execute("INSERT INTO event(tenant,task,epoch,actor,action,evidence,at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![o.tenant,o.task,o.epoch,actor,action,evidence,now]).map_err(sql)?;
        Ok(())
    }
    fn live(l: &Lease, epoch: u64, now: u64, state: &str) -> Result<()> {
        if l.state != state || l.offer.epoch != epoch || l.offer.expires <= now {
            return Err("stale or invalid lease".into());
        }
        Ok(())
    }
    pub fn propose(&mut self, actor: &str, o: &Offer, now: u64) -> Result<()> {
        if ![&o.tenant, &o.department, &o.task, &o.operator, &o.agent]
            .iter()
            .all(|v| id(v))
            || o.epoch == 0
            || o.epoch > i64::MAX as u64
            || o.expires <= now
            || o.expires - now > 900
            || o.context.is_empty()
            || o.context.len() > 16384
        {
            return Err("invalid offer".into());
        }
        let tx = self.tx()?;
        residency::require_resident(&tx, &o.tenant)?;
        Self::role(&tx, o, actor, Role::Manager)?;
        Self::role(&tx, o, &o.operator, Role::Operator)?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT state FROM lease WHERE tenant=?1 AND task=?2",
                params![o.tenant, o.task],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        if previous.is_some() {
            let old = Self::get(&tx, &o.tenant, &o.task)?;
            // No automatic retry of running/uncertain or submitted work.
            if !matches!(old.state.as_str(), "revoked" | "rejected")
                || old.offer.department != o.department
                || old.offer.epoch.checked_add(1) != Some(o.epoch)
            {
                return Err("reoffer requires resolved prior epoch".into());
            }
        } else if o.epoch != 1 {
            return Err("first epoch must be one".into());
        }
        let body = serde_json::to_string(o).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO lease(tenant,task,body,state,maker) VALUES(?1,?2,?3,'proposed',?4)
            ON CONFLICT(tenant,task) DO UPDATE SET body=excluded.body,state='proposed',maker=excluded.maker,approver=NULL,evidence=NULL",
            params![o.tenant,o.task,body,actor]).map_err(sql)?;
        Self::event(&tx, o, actor, "propose", None, now)?;
        tx.commit().map_err(sql)
    }
    pub fn approve(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
    ) -> Result<()> {
        self.approve_checked(tenant, task, epoch, actor, now, None)
    }
    /// Application boundary: require the exact requested department inside
    /// the state-changing transaction, not via a separate preflight read.
    pub fn approve_scoped(
        &mut self,
        scope: (&str, &str),
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
    ) -> Result<()> {
        self.approve_checked(scope.0, task, epoch, actor, now, Some((scope.1, false)))
    }
    /// Preview-only decision. The marker check is inside the write transaction.
    pub fn approve_planning(
        &mut self,
        scope: (&str, &str),
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
    ) -> Result<()> {
        self.approve_checked(scope.0, task, epoch, actor, now, Some((scope.1, true)))
    }
    fn approve_checked(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
        boundary: Option<(&str, bool)>,
    ) -> Result<()> {
        let tx = self.tx()?;
        let l = Self::get(&tx, tenant, task)?;
        if boundary.is_some_and(|(d, planning)| {
            d != l.offer.department || (planning && l.offer.context != PLANNING_CONTEXT)
        }) {
            return Err("scope denied".into());
        }
        Self::role(&tx, &l.offer, actor, Role::Supervisor)?;
        Self::role(&tx, &l.offer, &l.maker, Role::Manager)?;
        Self::role(&tx, &l.offer, &l.offer.operator, Role::Operator)?;
        Self::live(&l, epoch, now, "proposed")?;
        if actor == l.maker || actor == l.offer.operator {
            return Err("independent approval required".into());
        }
        tx.execute(
            "UPDATE lease SET state='approved',approver=?3 WHERE tenant=?1 AND task=?2",
            params![tenant, task, actor],
        )
        .map_err(sql)?;
        Self::event(&tx, &l.offer, actor, "approve", None, now)?;
        tx.commit().map_err(sql)
    }
    // The trusted host supplies the real signature verifier. It receives the
    // stored offer, not a worker-provided expected context. Nonce and state
    // commit together; verification failure commits neither.
    pub fn admit<F>(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
        verify: F,
    ) -> Result<()>
    where
        F: FnOnce(&Offer) -> Result<(String, u64)>,
    {
        let tx = self.tx()?;
        let l = Self::get(&tx, tenant, task)?;
        Self::role(&tx, &l.offer, actor, Role::Operator)?;
        Self::live(&l, epoch, now, "approved")?;
        if l.offer.context == PLANNING_CONTEXT {
            return Err("planning-only assignment cannot be admitted".into());
        }
        if actor != l.offer.operator {
            return Err("wrong operator".into());
        }
        Self::role(&tx, &l.offer, &l.maker, Role::Manager)?;
        Self::role(
            &tx,
            &l.offer,
            l.approver.as_deref().ok_or("missing approval")?,
            Role::Supervisor,
        )?;
        let (nonce, signed_expiry) = verify(&l.offer)?;
        if !id(&nonce) || signed_expiry <= now || signed_expiry > l.offer.expires {
            return Err("invalid nonce or signed expiry".into());
        }
        let mut admitted = l.offer.clone();
        admitted.expires = signed_expiry;
        let body = serde_json::to_string(&admitted).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO nonce(tenant,nonce) VALUES(?1,?2)",
            params![tenant, nonce],
        )
        .map_err(sql)?;
        tx.execute(
            "UPDATE lease SET state='running',body=?3 WHERE tenant=?1 AND task=?2",
            params![tenant, task, body],
        )
        .map_err(sql)?;
        Self::event(&tx, &l.offer, actor, "admit", None, now)?;
        tx.commit().map_err(sql)
    }
    /// Promote a *separately approved* planning assignment to one running
    /// signed execution, with atomic nonce consumption and lease fencing.
    /// The trusted host must obtain a current Hivewire ownership snapshot and
    /// independently verify Jani's signed assignment, human identity, contract,
    /// policy and workspace before returning a promotion. Workers must never
    /// access this API, the database or trust roots.
    pub fn promote_planning<F>(
        &mut self,
        scope: (&str, &str),
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
        verify: F,
    ) -> Result<()>
    where
        F: FnOnce(&Offer) -> Result<Promotion>,
    {
        let tx = self.tx()?;
        let previous = Self::get(&tx, scope.0, task)?;
        if previous.offer.department != scope.1
            || previous.offer.context != PLANNING_CONTEXT
            || previous.offer.operator != actor
        {
            return Err("execution promotion is not a scoped planning offer".into());
        }
        Self::live(&previous, epoch, now, "approved")?;
        Self::role(&tx, &previous.offer, actor, Role::Operator)?;
        Self::role(&tx, &previous.offer, &previous.maker, Role::Manager)?;
        let checker = previous
            .approver
            .as_deref()
            .ok_or("missing independent approval")?;
        Self::role(&tx, &previous.offer, checker, Role::Supervisor)?;
        if actor == checker || actor == previous.maker || checker == previous.maker {
            return Err("independent maker checker and operator required".into());
        }
        let proposal = verify(&previous.offer)?;
        let promoted = &proposal.offer;
        if promoted.tenant != previous.offer.tenant
            || promoted.department != previous.offer.department
            || promoted.task != previous.offer.task
            || promoted.operator != previous.offer.operator
            || promoted.epoch != epoch
            || !id(&promoted.agent)
            || promoted.agent == "planning-only"
            || promoted.context == PLANNING_CONTEXT
            || promoted.context.len() > 16384
            || !id(&proposal.nonce)
            || proposal.expires <= now
            || proposal.expires > previous.offer.expires
            || proposal.expires != promoted.expires
        {
            return Err("signed promotion context or expiry mismatch".into());
        }
        let context: serde_json::Value =
            serde_json::from_str(&promoted.context).map_err(|_| "invalid promoted context")?;
        if context["tenant"] != promoted.tenant
            || context["principal"] != promoted.operator
            || context["taskId"] != promoted.task
            || context["agent"] != promoted.agent
            || context["epoch"] != epoch
        {
            return Err("promoted assignment context differs from stored authority".into());
        }
        let body = serde_json::to_string(promoted).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO nonce(tenant,nonce) VALUES(?1,?2)",
            params![scope.0, proposal.nonce],
        )
        .map_err(sql)?;
        tx.execute(
            "UPDATE lease SET body=?3,state='running' WHERE tenant=?1 AND task=?2",
            params![scope.0, task, body],
        )
        .map_err(sql)?;
        Self::event(&tx, promoted, actor, "signed-promote", None, now)?;
        tx.commit().map_err(sql)
    }
    // Revocation fences further local result commits; it is not OS termination.
    // Running assignments become uncertain, never automatically eligible for retry.
    pub fn revoke(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
    ) -> Result<()> {
        let tx = self.tx()?;
        let l = Self::get(&tx, tenant, task)?;
        Self::role(&tx, &l.offer, actor, Role::Supervisor)?;
        if l.offer.epoch != epoch
            || !matches!(l.state.as_str(), "proposed" | "approved" | "running")
        {
            return Err("cannot revoke lease".into());
        }
        let state = if l.state == "running" {
            "uncertain"
        } else {
            "revoked"
        };
        tx.execute(
            "UPDATE lease SET state=?3 WHERE tenant=?1 AND task=?2",
            params![tenant, task, state],
        )
        .map_err(sql)?;
        Self::event(&tx, &l.offer, actor, state, None, now)?;
        tx.commit().map_err(sql)
    }
    /// Planning cancellation has no authority to terminate a running task or
    /// affect any non-preview assignment, even if the wrong DB was configured.
    pub fn revoke_planning(
        &mut self,
        scope: (&str, &str),
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
    ) -> Result<()> {
        let tx = self.tx()?;
        let l = Self::get(&tx, scope.0, task)?;
        Self::role(&tx, &l.offer, actor, Role::Supervisor)?;
        if l.offer.department != scope.1
            || l.offer.context != PLANNING_CONTEXT
            || l.offer.epoch != epoch
            || !matches!(l.state.as_str(), "proposed" | "approved")
        {
            return Err("planning cancellation denied".into());
        }
        tx.execute(
            "UPDATE lease SET state='revoked' WHERE tenant=?1 AND task=?2",
            params![scope.0, task],
        )
        .map_err(sql)?;
        tx.execute(
            "UPDATE session_intent SET state='revoked'
             WHERE tenant=?1 AND task=?2 AND epoch=?3 AND state='issued'",
            params![scope.0, task, epoch],
        )
        .map_err(sql)?;
        Self::event(&tx, &l.offer, actor, "revoked", None, now)?;
        tx.commit().map_err(sql)
    }
    /// Trusted coordinator only: quarantine an expired running lease without
    /// granting a successor permission to execute. A timeout is not evidence
    /// that effects did not occur. The same epoch may never be readmitted.
    pub fn quarantine_expired(
        &mut self,
        scope: (&str, &str),
        task: &str,
        epoch: u64,
        actor: &str,
        now: u64,
    ) -> Result<()> {
        let tx = self.tx()?;
        let l = Self::get(&tx, scope.0, task)?;
        Self::role(&tx, &l.offer, actor, Role::Supervisor)?;
        if l.offer.department != scope.1
            || l.offer.epoch != epoch
            || l.state != "running"
            || l.offer.expires > now
        {
            return Err("expired running lease required".into());
        }
        tx.execute(
            "UPDATE lease SET state='uncertain' WHERE tenant=?1 AND task=?2",
            params![scope.0, task],
        )
        .map_err(sql)?;
        Self::event(&tx, &l.offer, actor, "uncertain", None, now)?;
        tx.commit().map_err(sql)
    }

    pub fn submit(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        actor: &str,
        evidence: &str,
        now: u64,
    ) -> Result<()> {
        let tx = self.tx()?;
        let l = Self::get(&tx, tenant, task)?;
        Self::role(&tx, &l.offer, actor, Role::Operator)?;
        Self::live(&l, epoch, now, "running")?;
        if actor != l.offer.operator || !digest(evidence) {
            return Err("invalid submission".into());
        }
        Self::role(&tx, &l.offer, &l.maker, Role::Manager)?;
        Self::role(
            &tx,
            &l.offer,
            l.approver.as_deref().ok_or("missing approval")?,
            Role::Supervisor,
        )?;
        tx.execute(
            "UPDATE lease SET state='submitted',evidence=?3 WHERE tenant=?1 AND task=?2",
            params![tenant, task, evidence],
        )
        .map_err(sql)?;
        Self::event(&tx, &l.offer, actor, "submit", Some(evidence), now)?;
        tx.commit().map_err(sql)
    }
    // Reviewer must provide independent evidence digest; host must independently
    // verify its semantics before calling accept. A digest is not proof of truth.
    pub fn review(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        actor: &str,
        review: Review<'_>,
        now: u64,
    ) -> Result<()> {
        let Review {
            expected,
            review_digest,
            accept,
        } = review;
        let tx = self.tx()?;
        let l = Self::get(&tx, tenant, task)?;
        Self::role(&tx, &l.offer, actor, Role::Reviewer)?;
        if l.state != "submitted"
            || l.offer.epoch != epoch
            || l.evidence.as_deref() != Some(expected)
            || !digest(review_digest)
            || expected == review_digest
            || actor == l.offer.operator
            || actor == l.maker
            || l.approver.as_deref() == Some(actor)
        {
            return Err("independent review required".into());
        }
        if accept {
            Self::role(&tx, &l.offer, &l.offer.operator, Role::Operator)?;
            Self::role(&tx, &l.offer, &l.maker, Role::Manager)?;
            Self::role(
                &tx,
                &l.offer,
                l.approver.as_deref().ok_or("missing approval")?,
                Role::Supervisor,
            )?;
        }
        let state = if accept { "accepted" } else { "rejected" };
        tx.execute(
            "UPDATE lease SET state=?3 WHERE tenant=?1 AND task=?2",
            params![tenant, task, state],
        )
        .map_err(sql)?;
        Self::event(&tx, &l.offer, actor, state, Some(review_digest), now)?;
        tx.commit().map_err(sql)
    }
    pub fn audit(&self, tenant: &str, task: &str, actor: &str) -> Result<(Lease, u64)> {
        let l = Self::get(&self.db, tenant, task)?;
        Self::role(&self.db, &l.offer, actor, Role::Auditor)?;
        let n = self
            .db
            .query_row(
                "SELECT COUNT(*) FROM event WHERE tenant=?1 AND task=?2",
                params![tenant, task],
                |r| r.get(0),
            )
            .map_err(sql)?;
        Ok((l, n))
    }
}

#[cfg(test)]
mod dashboard_tests {
    use super::*;
    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            Self(crate::test_temp_dir("jani-dispatch-dashboard"))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    const ISS: &str = "https://accounts.example.test/oidc";
    const RP: &str = "jani-control";
    fn enroll(db: &mut DispatchStore, tenant: &str, dept: &str, sub: &str, role: Role) -> String {
        db.enroll_identity(tenant, dept, (ISS, RP, sub), role)
            .unwrap()
    }
    fn offer(tenant: &str, dept: &str, task: &str, operator: &str) -> Offer {
        Offer {
            tenant: tenant.into(),
            department: dept.into(),
            task: task.into(),
            operator: operator.into(),
            agent: "jani-review".into(),
            epoch: 1,
            expires: 200,
            context: "PRIVATE_CONTRACT".into(),
        }
    }
    #[test]
    fn exact_scope_role_denies_foreign_department_and_revocation() {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let p = db
            .enroll_identity("org-a", "risk", (ISS, RP, "alice"), Role::Supervisor)
            .unwrap();
        assert_eq!(
            db.membership_role(&p, "org-a", "risk").unwrap(),
            Some(Role::Supervisor)
        );
        assert_eq!(db.membership_role(&p, "org-a", "sales").unwrap(), None);
        assert_eq!(db.membership_role(&p, "org-b", "risk").unwrap(), None);
        let foreign = principal_ref(ISS, "foreign-rp", "alice").unwrap();
        assert_eq!(db.membership_role(&foreign, "org-a", "risk").unwrap(), None);
        db.disable("org-a", "risk", &p).unwrap();
        assert_eq!(db.membership_role(&p, "org-a", "risk").unwrap(), None);
    }

    #[test]
    fn exact_rp_identity_and_persistent_memberships() {
        let temp = Temp::new();
        let path = temp.0.join("dispatch.sqlite");
        let mut db = DispatchStore::open(&path).unwrap();
        let a = enroll(&mut db, "bank-a", "risk", "subject", Role::Manager);
        assert_eq!(a, principal_ref(ISS, RP, "subject").unwrap());
        for other in [
            principal_ref("https://other.example.test", RP, "subject").unwrap(),
            principal_ref(ISS, "other-rp", "subject").unwrap(),
            principal_ref(ISS, RP, "other").unwrap(),
        ] {
            assert_ne!(a, other);
            assert!(db.memberships(&other).unwrap().is_empty());
        }
        assert!(db
            .enroll_identity("bank-a", "risk", (ISS, RP, "subject"), Role::Supervisor)
            .is_err());
        assert!(principal_ref(ISS, RP, "").is_err());
        drop(db);
        let mut db = DispatchStore::open(&path).unwrap();
        assert_eq!(
            db.memberships(&a).unwrap(),
            vec![MembershipSummary {
                tenant: "bank-a".into(),
                department: "risk".into(),
                role: Role::Manager
            }]
        );
        db.disable("bank-a", "risk", &a).unwrap();
        assert!(db.memberships(&a).unwrap().is_empty());
        assert!(db
            .enroll_identity("bank-a", "risk", (ISS, RP, "subject"), Role::Manager)
            .is_err());
    }
    #[test]
    fn organisation_offboarding_is_durable_idempotent_and_tenant_scoped() {
        let temp = Temp::new();
        let path = temp.0.join("dispatch.sqlite");
        let mut db = DispatchStore::open(&path).unwrap();
        let identity = (ISS, RP, "subject");
        let p = enroll(&mut db, "bank-a", "risk", "subject", Role::Manager);
        enroll(&mut db, "bank-a", "sales", "subject", Role::Auditor);
        enroll(&mut db, "bank-b", "risk", "subject", Role::Operator);
        let other = enroll(&mut db, "bank-a", "risk", "other", Role::Operator);
        assert!(db
            .offboard_identity("bank-a", (ISS, "other-rp", "subject"))
            .is_err());
        assert!(db.offboard_identity("../bank-a", identity).is_err());
        assert_eq!(db.offboard_identity("bank-a", identity).unwrap(), 2);
        assert_eq!(db.offboard_identity("bank-a", identity).unwrap(), 0);
        drop(db);
        let mut db = DispatchStore::open(&path).unwrap();
        assert_eq!(
            db.memberships(&p).unwrap(),
            vec![MembershipSummary {
                tenant: "bank-b".into(),
                department: "risk".into(),
                role: Role::Operator
            }]
        );
        assert_eq!(db.memberships(&other).unwrap().len(), 1);
        assert!(db
            .enroll_identity("bank-a", "new", identity, Role::Manager)
            .is_err());
        assert!(db.provision("bank-a", "new", &p, Role::Manager).is_err());
        assert!(db
            .enroll_identity("bank-b", "new", identity, Role::Manager)
            .is_ok());
    }

    #[test]
    fn directory_and_audit_projections_are_role_and_scope_bound() {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let manager = enroll(&mut db, "bank-a", "risk", "m", Role::Manager);
        let auditor = enroll(&mut db, "bank-a", "risk", "a", Role::Auditor);
        let operator = enroll(&mut db, "bank-a", "risk", "o", Role::Operator);
        let foreign_manager = enroll(&mut db, "bank-a", "sales", "foreign", Role::Manager);
        let foreign_operator = enroll(&mut db, "bank-a", "sales", "foreign-o", Role::Operator);
        db.propose(&manager, &offer("bank-a", "risk", "A", &operator), 100)
            .unwrap();
        db.propose(
            &foreign_manager,
            &offer("bank-a", "sales", "B", &foreign_operator),
            100,
        )
        .unwrap();
        let first = db
            .scope_members(&manager, "bank-a", "risk", "", 1)
            .unwrap()
            .unwrap();
        let remaining = db
            .scope_members(&manager, "bank-a", "risk", &first[0].principal, 100)
            .unwrap()
            .unwrap();
        assert_eq!(first.len() + remaining.len(), 3);
        assert!(!remaining
            .iter()
            .chain(first.iter())
            .any(|row| row.principal == foreign_operator));
        assert!(db
            .scope_members(&operator, "bank-a", "risk", "", 100)
            .unwrap()
            .is_none());
        assert!(db
            .scope_members(&manager, "bank-a", "sales", "", 100)
            .unwrap()
            .is_none());
        let events = db
            .scope_events(&auditor, "bank-a", "risk", 0, 100)
            .unwrap()
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].task, "A");
        let q = ScopedEventQuery {
            after: 0,
            limit: 100,
            task: "A",
            action: "propose",
        };
        assert_eq!(
            db.scope_events_filtered(&auditor, "bank-a", "risk", q)
                .unwrap()
                .unwrap(),
            events
        );
        assert!(db
            .scope_events_filtered(
                &auditor,
                "bank-a",
                "risk",
                ScopedEventQuery { task: "B", ..q }
            )
            .unwrap()
            .unwrap()
            .is_empty());
        assert!(db
            .scope_events_filtered(
                &auditor,
                "bank-a",
                "risk",
                ScopedEventQuery {
                    action: "review",
                    ..q
                }
            )
            .unwrap()
            .unwrap()
            .is_empty());
        assert!(db
            .scope_events_filtered(&manager, "bank-a", "risk", q)
            .unwrap()
            .is_none());
        assert!(db
            .scope_events_filtered(
                &auditor,
                "bank-a",
                "risk",
                ScopedEventQuery {
                    task: "A' OR 1=1",
                    ..q
                }
            )
            .is_err());
        assert!(db
            .scope_events(&auditor, "bank-a", "risk", events[0].sequence, 100)
            .unwrap()
            .unwrap()
            .is_empty());
        assert!(db
            .scope_events(&manager, "bank-a", "risk", 0, 100)
            .unwrap()
            .is_none());
        assert!(db
            .scope_events(&auditor, "bank-a", "sales", 0, 100)
            .unwrap()
            .is_none());
        assert!(db
            .scope_events(&auditor, "bank-a", "risk", u64::MAX, 100)
            .is_err());
        db.disable("bank-a", "risk", &auditor).unwrap();
        assert!(db
            .scope_events(&auditor, "bank-a", "risk", 0, 100)
            .unwrap()
            .is_none());
        db.disable("bank-a", "risk", &manager).unwrap();
        assert!(db
            .scope_members(&manager, "bank-a", "risk", "", 100)
            .unwrap()
            .is_none());
    }

    #[test]
    fn dashboard_scope_owner_redaction_and_paging() {
        let temp = Temp::new();
        let mut db = DispatchStore::open(&temp.0.join("d.db")).unwrap();
        let m = enroll(&mut db, "bank-a", "risk", "m", Role::Manager);
        let op = enroll(&mut db, "bank-a", "risk", "o", Role::Operator);
        let other = enroll(&mut db, "bank-a", "risk", "o2", Role::Operator);
        let a = enroll(&mut db, "bank-a", "risk", "a", Role::Auditor);
        let m2 = enroll(&mut db, "bank-a", "sales", "m", Role::Manager);
        enroll(&mut db, "bank-a", "sales", "o", Role::Operator);
        db.propose(&m, &offer("bank-a", "risk", "T1", &op), 100)
            .unwrap();
        db.propose(&m, &offer("bank-a", "risk", "T2", &other), 100)
            .unwrap();
        db.propose(&m2, &offer("bank-a", "sales", "T3", &op), 100)
            .unwrap();
        let rows = db.scope_tasks(&a, "bank-a", "risk", "", 100).unwrap();
        assert_eq!(
            rows.iter().map(|v| v.task.as_str()).collect::<Vec<_>>(),
            ["T1", "T2"]
        );
        assert_eq!(
            db.scope_tasks(&a, "bank-a", "risk", "T1", 1).unwrap()[0].task,
            "T2"
        );
        assert_eq!(
            db.scope_tasks(&op, "bank-a", "risk", "", 100)
                .unwrap()
                .len(),
            1
        );
        assert!(!serde_json::to_string(&rows)
            .unwrap()
            .contains("PRIVATE_CONTRACT"));
        assert!(!serde_json::to_string(&rows).unwrap().contains(&op));
        for (tenant, dept) in [("bank-b", "risk"), ("bank-a", "sales")] {
            assert!(db.scope_tasks(&a, tenant, dept, "", 100).is_err());
        }
        assert!(db.scope_tasks(&a, "bank-a", "risk", "", 101).is_err());
        db.disable("bank-a", "risk", &a).unwrap();
        assert!(db.scope_tasks(&a, "bank-a", "risk", "", 100).is_err());
    }
    #[test]
    fn approval_is_transactionally_scoped_and_rechecks_revocation() {
        let temp = Temp::new();
        let mut db = DispatchStore::open(&temp.0.join("d.db")).unwrap();
        let m = enroll(&mut db, "bank-a", "risk", "m", Role::Manager);
        let op = enroll(&mut db, "bank-a", "risk", "o", Role::Operator);
        let s = enroll(&mut db, "bank-a", "risk", "s", Role::Supervisor);
        enroll(&mut db, "bank-a", "sales", "s", Role::Supervisor);
        let a = enroll(&mut db, "bank-a", "risk", "a", Role::Auditor);
        db.propose(&m, &offer("bank-a", "risk", "T1", &op), 100)
            .unwrap();
        assert!(db
            .approve_scoped(("bank-a", "sales"), "T1", 1, &s, 101)
            .is_err());
        assert!(db
            .approve_scoped(("bank-a", "risk"), "T1", 2, &s, 101)
            .is_err());
        assert!(db
            .approve_scoped(("bank-a", "risk"), "T1", 1, &m, 101)
            .is_err());
        assert_eq!(db.audit("bank-a", "T1", &a).unwrap().1, 1);
        db.approve_scoped(("bank-a", "risk"), "T1", 1, &s, 101)
            .unwrap();
        assert!(db
            .approve_scoped(("bank-a", "risk"), "T1", 1, &s, 101)
            .is_err());
        db.propose(&m, &offer("bank-a", "risk", "T2", &op), 100)
            .unwrap();
        db.disable("bank-a", "risk", &m).unwrap();
        assert!(db
            .approve_scoped(("bank-a", "risk"), "T2", 1, &s, 101)
            .is_err());
        assert_eq!(db.audit("bank-a", "T2", &a).unwrap().0.state, "proposed");
    }
    fn promoted(previous: &Offer, nonce: &str) -> Promotion {
        let mut offer = previous.clone();
        offer.agent = "jani-observer".into();
        offer.context = serde_json::json!({
            "tenant":offer.tenant,"principal":offer.operator,"taskId":offer.task,
            "agent":offer.agent,"epoch":offer.epoch
        })
        .to_string();
        offer.expires = 150;
        Promotion {
            offer,
            nonce: nonce.into(),
            expires: 150,
        }
    }

    #[test]
    fn signed_promotion_is_atomic_fenced_and_requires_independent_approval() {
        let nonce_x = crate::fresh_nonce();
        let temp = Temp::new();
        let path = temp.0.join("p.db");
        let mut db = DispatchStore::open(&path).unwrap();
        let m = enroll(&mut db, "bank-a", "risk", "m", Role::Manager);
        let s = enroll(&mut db, "bank-a", "risk", "s", Role::Supervisor);
        let o = enroll(&mut db, "bank-a", "risk", "o", Role::Operator);
        let reviewer = enroll(&mut db, "bank-a", "risk", "r", Role::Reviewer);
        let audit = enroll(&mut db, "bank-a", "risk", "a", Role::Auditor);
        let mut plan = offer("bank-a", "risk", "T1", &o);
        plan.context = PLANNING_CONTEXT.into();
        db.propose(&m, &plan, 100).unwrap();
        assert!(db
            .promote_planning(("bank-a", "risk"), "T1", 1, &o, 101, |p| Ok(promoted(
                p, &nonce_x
            )))
            .is_err());
        db.approve_planning(("bank-a", "risk"), "T1", 1, &s, 101)
            .unwrap();
        for i in 0..8 {
            let result = db.promote_planning(
                (
                    if i == 0 { "bank-b" } else { "bank-a" },
                    if i == 1 { "sales" } else { "risk" },
                ),
                "T1",
                if i == 2 { 2 } else { 1 },
                if i == 3 { &m } else { &o },
                102,
                |p| {
                    if i == 4 {
                        return Err("invalid signature".into());
                    }
                    let mut v = promoted(p, &nonce_x);
                    if i == 5 {
                        v.offer.agent = "forged".into();
                    }
                    if i == 6 {
                        v.expires = 201;
                        v.offer.expires = 201;
                    }
                    if i == 7 {
                        v.offer.context = serde_json::json!({"tenant":"other"}).to_string();
                    }
                    Ok(v)
                },
            );
            assert!(result.is_err(), "bad promotion variant {i} accepted");
        }
        assert_eq!(
            db.audit("bank-a", "T1", &audit).unwrap().0.state,
            "approved"
        );
        db.promote_planning(("bank-a", "risk"), "T1", 1, &o, 102, |p| {
            Ok(promoted(p, &nonce_x))
        })
        .unwrap();
        assert!(db
            .promote_planning(("bank-a", "risk"), "T1", 1, &o, 103, |p| Ok(promoted(
                p, &nonce_x
            )))
            .is_err());
        assert!(db
            .submit("bank-a", "T1", 1, &o, &"a".repeat(64), 150)
            .is_err());
        db.submit("bank-a", "T1", 1, &o, &"a".repeat(64), 120)
            .unwrap();
        assert!(db
            .review(
                "bank-a",
                "T1",
                1,
                &o,
                Review {
                    expected: &"a".repeat(64),
                    review_digest: &"b".repeat(64),
                    accept: true
                },
                121
            )
            .is_err());
        db.review(
            "bank-a",
            "T1",
            1,
            &reviewer,
            Review {
                expected: &"a".repeat(64),
                review_digest: &"b".repeat(64),
                accept: true,
            },
            121,
        )
        .unwrap();
        let (l, n) = db.audit("bank-a", "T1", &audit).unwrap();
        assert_eq!(l.state, "accepted");
        assert_eq!(n, 5);
        drop(db);
        let db = DispatchStore::open(&path).unwrap();
        assert_eq!(
            db.audit("bank-a", "T1", &audit).unwrap().0.state,
            "accepted"
        );
    }

    #[test]
    fn expired_dispatch_is_quarantined_across_connections_without_readmission() {
        let nonce_quarantine = crate::fresh_nonce();
        let temp = Temp::new();
        let path = temp.0.join("quarantine.db");
        let mut db = DispatchStore::open(&path).unwrap();
        let m = enroll(&mut db, "bank-a", "risk", "m", Role::Manager);
        let s = enroll(&mut db, "bank-a", "risk", "s", Role::Supervisor);
        let o = enroll(&mut db, "bank-a", "risk", "o", Role::Operator);
        let a = enroll(&mut db, "bank-a", "risk", "a", Role::Auditor);
        let mut plan = offer("bank-a", "risk", "T1", &o);
        plan.context = PLANNING_CONTEXT.into();
        db.propose(&m, &plan, 100).unwrap();
        db.approve_planning(("bank-a", "risk"), "T1", 1, &s, 101)
            .unwrap();
        db.promote_planning(("bank-a", "risk"), "T1", 1, &o, 102, |p| {
            Ok(promoted(p, &nonce_quarantine))
        })
        .unwrap();
        let mut peer = DispatchStore::open(&path).unwrap();
        assert!(peer
            .quarantine_expired(("bank-a", "risk"), "T1", 1, &s, 103)
            .is_err());
        assert!(peer
            .quarantine_expired(("bank-a", "sales"), "T1", 1, &s, 201)
            .is_err());
        assert!(peer
            .quarantine_expired(("bank-a", "risk"), "T1", 2, &s, 201)
            .is_err());
        assert!(peer
            .quarantine_expired(("bank-a", "risk"), "T1", 1, &o, 201)
            .is_err());
        peer.quarantine_expired(("bank-a", "risk"), "T1", 1, &s, 201)
            .unwrap();
        assert_eq!(db.audit("bank-a", "T1", &a).unwrap().0.state, "uncertain");
        assert!(db
            .submit("bank-a", "T1", 1, &o, &"a".repeat(64), 202)
            .is_err());
        let mut replacement = offer("bank-a", "risk", "T1", &o);
        replacement.epoch = 2;
        replacement.expires = 300;
        assert!(db.propose(&m, &replacement, 202).is_err());
        assert!(db
            .quarantine_expired(("bank-a", "risk"), "T1", 1, &s, 202)
            .is_err());
    }

    #[test]
    fn promotion_fails_closed_after_revocation_and_never_resurrects_uncertain() {
        let nonce_y = crate::fresh_nonce();
        let temp = Temp::new();
        let mut db = DispatchStore::open(&temp.0.join("p.db")).unwrap();
        let m = enroll(&mut db, "bank-a", "risk", "m", Role::Manager);
        let s = enroll(&mut db, "bank-a", "risk", "s", Role::Supervisor);
        let o = enroll(&mut db, "bank-a", "risk", "o", Role::Operator);
        let mut plan = offer("bank-a", "risk", "T1", &o);
        plan.context = PLANNING_CONTEXT.into();
        db.propose(&m, &plan, 100).unwrap();
        db.approve_planning(("bank-a", "risk"), "T1", 1, &s, 101)
            .unwrap();
        db.disable("bank-a", "risk", &s).unwrap();
        assert!(db
            .promote_planning(("bank-a", "risk"), "T1", 1, &o, 102, |p| Ok(promoted(
                p, &nonce_y
            )))
            .is_err());
        assert!(db
            .enroll_identity("bank-a", "risk", (ISS, RP, "s"), Role::Supervisor)
            .is_err());
        db.disable("bank-a", "risk", &o).unwrap();
        assert!(db
            .promote_planning(("bank-a", "risk"), "T1", 1, &o, 102, |p| Ok(promoted(
                p, &nonce_y
            )))
            .is_err());
    }

    #[test]
    fn planning_marker_is_never_executable_and_cannot_touch_live_offers() {
        let temp = Temp::new();
        let mut db = DispatchStore::open(&temp.0.join("d.db")).unwrap();
        let m = enroll(&mut db, "bank-a", "risk", "m", Role::Manager);
        let op = enroll(&mut db, "bank-a", "risk", "o", Role::Operator);
        let s = enroll(&mut db, "bank-a", "risk", "s", Role::Supervisor);
        let a = enroll(&mut db, "bank-a", "risk", "a", Role::Auditor);
        db.propose(&m, &offer("bank-a", "risk", "T1", &op), 100)
            .unwrap();
        let mut plan = offer("bank-a", "risk", "T2", &op);
        plan.context = PLANNING_CONTEXT.into();
        db.propose(&m, &plan, 100).unwrap();
        assert_eq!(
            db.planning_tasks(&a, "bank-a", "risk", "", 100)
                .unwrap()
                .iter()
                .map(|r| r.task.as_str())
                .collect::<Vec<_>>(),
            ["T2"]
        );
        assert!(db
            .approve_planning(("bank-a", "risk"), "T1", 1, &s, 101)
            .is_err());
        assert!(db
            .revoke_planning(("bank-a", "risk"), "T1", 1, &s, 101)
            .is_err());
        db.approve_planning(("bank-a", "risk"), "T2", 1, &s, 101)
            .unwrap();
        assert!(db
            .admit("bank-a", "T2", 1, &op, 102, |_| panic!(
                "must never call verifier"
            ))
            .is_err());
        db.revoke_planning(("bank-a", "risk"), "T2", 1, &s, 103)
            .unwrap();
        assert_eq!(db.audit("bank-a", "T2", &a).unwrap().0.state, "revoked");
    }
}
