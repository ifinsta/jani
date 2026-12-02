//! Central audit: search across departments, accountable export, legal holds, retention purge.
//!
//! * **Search** returns dispatch events from every department where the caller is an enabled auditor
//!   and from no other, in one query, so an auditor of several departments sees one ordered record. A
//!   department filter naming a department the caller does not audit is refused like any other lack
//!   of access; it never reveals whether the department exists.
//! * **Export** returns a bounded page plus a SHA-256 over its exact content, and writes an
//!   append-only entry saying who exported which range, so reading the audit record is itself audited.
//!   The page is unsigned: signing stays with the offline `jani-issuer` tool, which keeps its key off
//!   this system.
//! * **Legal holds** freeze deletion. A hold covers a tenant, a department or one task. Placing one
//!   needs an auditor of that scope (of *every* department for a tenant hold). Releasing needs a
//!   different auditor of the scope, so one person cannot quietly place and lift a hold.
//! * **Purge** deletes dispatch events older than the tenant's retention period, never touching an
//!   event under an active hold, in bounded batches, and records what class of data was erased (a
//!   digest and counts, never content). With no retention period set nothing is deleted.
//!
//! Limits: this covers the dispatch `event` table only. The per-person journals, task store, usage
//! ledger and backups are not purged here, and a purge cannot prove a copy elsewhere is gone.
use super::{digest, id, residency, sql, DispatchStore, Result};
use rusqlite::{params, Connection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS legal_hold(
           hold_id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL,
           kind TEXT NOT NULL CHECK(kind IN ('tenant','department','task')), scope TEXT NOT NULL,
           reason TEXT NOT NULL CHECK(length(reason) BETWEEN 1 AND 500),
           placed_by TEXT NOT NULL, placed_at INTEGER NOT NULL,
           released_by TEXT, released_at INTEGER);
         CREATE INDEX IF NOT EXISTS legal_hold_active ON legal_hold(tenant,released_at);
         CREATE TRIGGER IF NOT EXISTS legal_hold_no_delete BEFORE DELETE ON legal_hold
           BEGIN SELECT RAISE(ABORT,'legal holds are append-only'); END;
         CREATE TRIGGER IF NOT EXISTS legal_hold_frozen BEFORE UPDATE ON legal_hold
           WHEN OLD.released_at IS NOT NULL OR NEW.released_at IS NULL OR NEW.released_by IS NULL
             OR NEW.hold_id IS NOT OLD.hold_id OR NEW.tenant IS NOT OLD.tenant
             OR NEW.kind IS NOT OLD.kind OR NEW.scope IS NOT OLD.scope OR NEW.reason IS NOT OLD.reason
             OR NEW.placed_by IS NOT OLD.placed_by OR NEW.placed_at IS NOT OLD.placed_at
           BEGIN SELECT RAISE(ABORT,'legal hold change refused'); END;
         CREATE TABLE IF NOT EXISTS audit_export_log(
           seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT NOT NULL,
           tenant TEXT NOT NULL, departments TEXT NOT NULL, from_seq INTEGER NOT NULL,
           to_seq INTEGER NOT NULL, count INTEGER NOT NULL, digest TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS purge_log(
           seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, at INTEGER NOT NULL,
           cutoff INTEGER NOT NULL, upto_seq INTEGER NOT NULL, deleted INTEGER NOT NULL,
           held_skipped INTEGER NOT NULL, digest TEXT NOT NULL);
         CREATE TRIGGER IF NOT EXISTS audit_export_log_no_update BEFORE UPDATE ON audit_export_log
           BEGIN SELECT RAISE(ABORT,'export log is append-only'); END;
         CREATE TRIGGER IF NOT EXISTS audit_export_log_no_delete BEFORE DELETE ON audit_export_log
           BEGIN SELECT RAISE(ABORT,'export log is append-only'); END;
         CREATE TRIGGER IF NOT EXISTS purge_log_no_update BEFORE UPDATE ON purge_log
           BEGIN SELECT RAISE(ABORT,'purge log is append-only'); END;
         CREATE TRIGGER IF NOT EXISTS purge_log_no_delete BEFORE DELETE ON purge_log
           BEGIN SELECT RAISE(ABORT,'purge log is append-only'); END;",
    )
    .map_err(sql)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub sequence: u64,
    pub department: String,
    pub task: String,
    pub epoch: u64,
    pub actor: String,
    pub action: String,
    pub at: u64,
}

/// Exact-match filters. Empty strings and `None` mean "no filter".
#[derive(Clone, Copy, Debug, Default)]
pub struct AuditQuery<'a> {
    pub after: u64,
    pub limit: u32,
    pub department: &'a str,
    pub task: &'a str,
    pub action: &'a str,
    pub actor: &'a str,
    pub from_at: Option<u64>,
    pub to_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditExport {
    pub tenant: String,
    pub departments: Vec<String>,
    pub events: Vec<AuditRecord>,
    /// Pass as `after` to read the next page; zero when this page was the last.
    pub next_after: u64,
    /// SHA-256 over the tenant, departments and events of this page.
    pub digest: String,
    pub exported_at: u64,
    pub signed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldScope<'a> {
    Tenant,
    Department(&'a str),
    Task(&'a str),
}

impl HoldScope<'_> {
    fn parts(&self) -> (&'static str, String) {
        match self {
            Self::Tenant => ("tenant", String::new()),
            Self::Department(d) => ("department", (*d).to_string()),
            Self::Task(t) => ("task", (*t).to_string()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LegalHold {
    pub hold_id: u64,
    pub kind: String,
    pub scope: String,
    pub reason: String,
    pub placed_by: String,
    pub placed_at: u64,
    pub released_by: Option<String>,
    pub released_at: Option<u64>,
}

/// One line of the export log: who exported how many events, and the digest of that page.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportLogEntry {
    pub at: u64,
    pub actor: String,
    pub count: u64,
    pub digest: String,
}

/// One line of erasure evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeEvidence {
    pub at: u64,
    pub cutoff: u64,
    pub deleted: u64,
    pub held_skipped: u64,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeReport {
    pub cutoff: u64,
    pub deleted: u64,
    pub held_skipped: u64,
    pub upto_seq: u64,
    /// SHA-256 over `seq|task|action|at` of each deleted event: evidence of what class was erased.
    pub erasure_digest: String,
    /// More eligible events remain than this batch could take.
    pub more: bool,
}

fn auditor_departments(db: &Connection, tenant: &str, actor: &str) -> Result<Vec<String>> {
    let mut s = db
        .prepare(
            "SELECT department FROM member WHERE tenant=?1 AND principal=?2 AND role='auditor'
             AND enabled=1 ORDER BY department",
        )
        .map_err(sql)?;
    let rows = s
        .query_map(params![tenant, actor], |r| r.get(0))
        .map_err(sql)?;
    rows.collect::<rusqlite::Result<_>>().map_err(sql)
}

fn all_departments(db: &Connection, tenant: &str) -> Result<Vec<String>> {
    let mut s = db
        .prepare("SELECT DISTINCT department FROM member WHERE tenant=?1 ORDER BY department")
        .map_err(sql)?;
    let rows = s.query_map([tenant], |r| r.get(0)).map_err(sql)?;
    rows.collect::<rusqlite::Result<_>>().map_err(sql)
}

fn task_department(db: &Connection, tenant: &str, task: &str) -> Result<Option<String>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT json_extract(body,'$.department') FROM lease WHERE tenant=?1 AND task=?2",
        params![tenant, task],
        |r| r.get(0),
    )
    .optional()
    .map_err(sql)
}

/// True if `actor` is an auditor with authority over the whole scope.
fn audits(db: &Connection, tenant: &str, actor: &str, scope: &HoldScope<'_>) -> Result<bool> {
    let mine = auditor_departments(db, tenant, actor)?;
    Ok(match scope {
        HoldScope::Tenant => {
            let all = all_departments(db, tenant)?;
            !all.is_empty() && all.iter().all(|d| mine.contains(d))
        }
        HoldScope::Department(d) => mine.iter().any(|m| m == d),
        HoldScope::Task(t) => match task_department(db, tenant, t)? {
            Some(d) => mine.contains(&d),
            None => false,
        },
    })
}

fn search(
    db: &Connection,
    tenant: &str,
    departments: &[String],
    q: &AuditQuery<'_>,
) -> Result<Vec<AuditRecord>> {
    let allowed = serde_json::to_string(departments).map_err(|e| e.to_string())?;
    let mut s = db
        .prepare(
            "SELECT e.seq,json_extract(l.body,'$.department'),e.task,e.epoch,e.actor,e.action,e.at
             FROM event e JOIN lease l ON l.tenant=e.tenant AND l.task=e.task
             WHERE e.tenant=?1
               AND json_extract(l.body,'$.department') IN (SELECT value FROM json_each(?2))
               AND e.seq>?3 AND (?4='' OR e.task=?4) AND (?5='' OR e.action=?5)
               AND (?6='' OR e.actor=?6) AND (?7 IS NULL OR e.at>=?7) AND (?8 IS NULL OR e.at<?8)
               AND (?9='' OR json_extract(l.body,'$.department')=?9)
             ORDER BY e.seq LIMIT ?10",
        )
        .map_err(sql)?;
    let rows = s
        .query_map(
            params![
                tenant,
                allowed,
                q.after as i64,
                q.task,
                q.action,
                q.actor,
                q.from_at.map(|v| v as i64),
                q.to_at.map(|v| v as i64),
                q.department,
                q.limit
            ],
            |r| {
                Ok(AuditRecord {
                    sequence: r.get::<_, i64>(0)? as u64,
                    department: r.get(1)?,
                    task: r.get(2)?,
                    epoch: r.get::<_, i64>(3)? as u64,
                    actor: r.get(4)?,
                    action: r.get(5)?,
                    at: r.get::<_, i64>(6)? as u64,
                })
            },
        )
        .map_err(sql)?;
    rows.collect::<rusqlite::Result<_>>().map_err(sql)
}

fn valid_query(q: &AuditQuery<'_>, max_limit: u32) -> bool {
    let ok = |s: &str| s.is_empty() || id(s);
    ok(q.department)
        && ok(q.task)
        && ok(q.action)
        && (q.actor.is_empty() || digest(q.actor))
        && (1..=max_limit).contains(&q.limit)
        && q.after <= i64::MAX as u64
        && q.from_at.zip(q.to_at).is_none_or(|(a, b)| a < b)
}

fn hold_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LegalHold> {
    Ok(LegalHold {
        hold_id: r.get::<_, i64>(0)? as u64,
        kind: r.get(1)?,
        scope: r.get(2)?,
        reason: r.get(3)?,
        placed_by: r.get(4)?,
        placed_at: r.get::<_, i64>(5)? as u64,
        released_by: r.get(6)?,
        released_at: r.get::<_, Option<i64>>(7)?.map(|v| v as u64),
    })
}

const HOLD_COLS: &str = "hold_id,kind,scope,reason,placed_by,placed_at,released_by,released_at";

impl DispatchStore {
    /// Events from every department the caller audits, in sequence order. `None` means the caller
    /// audits nothing in this tenant, or named a department they do not audit.
    pub fn audit_search(
        &self,
        actor: &str,
        tenant: &str,
        q: &AuditQuery<'_>,
    ) -> Result<Option<Vec<AuditRecord>>> {
        if !digest(actor) || !id(tenant) || !valid_query(q, 100) {
            return Err("AUDIT_QUERY_INVALID".into());
        }
        let depts = auditor_departments(&self.db, tenant, actor)?;
        if depts.is_empty()
            || (!q.department.is_empty() && !depts.iter().any(|d| d == q.department))
        {
            return Ok(None);
        }
        search(&self.db, tenant, &depts, q).map(Some)
    }

    /// A bounded page with a content digest, recorded in the export log. Up to 500 events a page.
    pub fn audit_export(
        &mut self,
        actor: &str,
        tenant: &str,
        q: &AuditQuery<'_>,
        now: u64,
    ) -> Result<Option<AuditExport>> {
        if !digest(actor) || !id(tenant) || !valid_query(q, 500) {
            return Err("AUDIT_QUERY_INVALID".into());
        }
        let tx = self.tx()?;
        let depts = auditor_departments(&tx, tenant, actor)?;
        if depts.is_empty()
            || (!q.department.is_empty() && !depts.iter().any(|d| d == q.department))
        {
            return Ok(None);
        }
        let events = search(&tx, tenant, &depts, q)?;
        let next_after = if events.len() as u32 == q.limit {
            events.last().map_or(0, |e| e.sequence)
        } else {
            0
        };
        let bytes = serde_json::to_vec(&(tenant, &depts, &events)).map_err(|e| e.to_string())?;
        let hash = format!("{:x}", Sha256::digest(bytes));
        tx.execute(
            "INSERT INTO audit_export_log(at,actor,tenant,departments,from_seq,to_seq,count,digest)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                now as i64,
                actor,
                tenant,
                serde_json::to_string(&depts).map_err(|e| e.to_string())?,
                q.after as i64,
                events.last().map_or(q.after, |e| e.sequence) as i64,
                events.len() as i64,
                hash
            ],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(Some(AuditExport {
            tenant: tenant.into(),
            departments: depts,
            events,
            next_after,
            digest: hash,
            exported_at: now,
            signed: false,
        }))
    }

    /// Who exported what, oldest first, for an auditor of at least one department. Bounded.
    pub fn audit_export_history(
        &self,
        actor: &str,
        tenant: &str,
    ) -> Result<Option<Vec<ExportLogEntry>>> {
        if !digest(actor) || !id(tenant) {
            return Err("AUDIT_QUERY_INVALID".into());
        }
        if auditor_departments(&self.db, tenant, actor)?.is_empty() {
            return Ok(None);
        }
        let mut s = self
            .db
            .prepare(
                "SELECT at,actor,count,digest FROM audit_export_log WHERE tenant=?1 ORDER BY seq LIMIT 500",
            )
            .map_err(sql)?;
        let rows = s
            .query_map([tenant], |r| {
                Ok(ExportLogEntry {
                    at: r.get::<_, i64>(0)? as u64,
                    actor: r.get(1)?,
                    count: r.get::<_, i64>(2)? as u64,
                    digest: r.get(3)?,
                })
            })
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map(Some)
            .map_err(sql)
    }

    /// Places a hold. Returns its id. Repeating an identical active hold adds another; that is safe.
    pub fn place_hold(
        &mut self,
        actor: &str,
        tenant: &str,
        scope: HoldScope<'_>,
        reason: &str,
        now: u64,
    ) -> Result<u64> {
        let (kind, key) = scope.parts();
        let scope_ok = match scope {
            HoldScope::Tenant => true,
            HoldScope::Department(d) => id(d),
            HoldScope::Task(t) => id(t),
        };
        if !digest(actor)
            || !id(tenant)
            || !scope_ok
            || reason.trim().is_empty()
            || reason.len() > 500
            || reason.chars().any(char::is_control)
        {
            return Err("HOLD_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if !audits(&tx, tenant, actor, &scope)? {
            return Err("HOLD_AUDITOR_ROLE_DENIED".into());
        }
        tx.execute(
            "INSERT INTO legal_hold(tenant,kind,scope,reason,placed_by,placed_at) VALUES(?1,?2,?3,?4,?5,?6)",
            params![tenant, kind, key, reason, actor, now as i64],
        )
        .map_err(sql)?;
        let hold_id = tx.last_insert_rowid() as u64;
        tx.commit().map_err(sql)?;
        Ok(hold_id)
    }

    /// Releases a hold. The releaser must audit the same scope and must not be the person who placed it.
    pub fn release_hold(
        &mut self,
        actor: &str,
        tenant: &str,
        hold_id: u64,
        now: u64,
    ) -> Result<()> {
        if !digest(actor) || !id(tenant) || hold_id > i64::MAX as u64 {
            return Err("HOLD_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let hold: Option<LegalHold> = {
            use rusqlite::OptionalExtension;
            tx.query_row(
                &format!("SELECT {HOLD_COLS} FROM legal_hold WHERE tenant=?1 AND hold_id=?2"),
                params![tenant, hold_id as i64],
                hold_row,
            )
            .optional()
            .map_err(sql)?
        };
        let hold = hold.ok_or("HOLD_NOT_FOUND")?;
        if hold.released_at.is_some() {
            return Err("HOLD_ALREADY_RELEASED".into());
        }
        if hold.placed_by == actor {
            return Err("HOLD_RELEASE_NOT_INDEPENDENT".into());
        }
        let scope = match hold.kind.as_str() {
            "tenant" => HoldScope::Tenant,
            "department" => HoldScope::Department(&hold.scope),
            _ => HoldScope::Task(&hold.scope),
        };
        if !audits(&tx, tenant, actor, &scope)? {
            return Err("HOLD_AUDITOR_ROLE_DENIED".into());
        }
        tx.execute(
            "UPDATE legal_hold SET released_by=?3,released_at=?4 WHERE tenant=?1 AND hold_id=?2 AND released_at IS NULL",
            params![tenant, hold_id as i64, actor, now as i64],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Holds visible to the caller: tenant-wide holds, and department or task holds in departments
    /// they audit. `None` for someone who audits nothing in the tenant.
    pub fn list_holds(
        &self,
        actor: &str,
        tenant: &str,
        active_only: bool,
    ) -> Result<Option<Vec<LegalHold>>> {
        if !digest(actor) || !id(tenant) {
            return Err("HOLD_REQUEST_INVALID".into());
        }
        let mine = auditor_departments(&self.db, tenant, actor)?;
        if mine.is_empty() {
            return Ok(None);
        }
        let mut s = self
            .db
            .prepare(&format!(
                "SELECT {HOLD_COLS} FROM legal_hold WHERE tenant=?1 AND (?2=0 OR released_at IS NULL)
                 ORDER BY hold_id LIMIT 501"
            ))
            .map_err(sql)?;
        let rows = s
            .query_map(params![tenant, active_only as i64], hold_row)
            .map_err(sql)?;
        let all: Vec<LegalHold> = rows.collect::<rusqlite::Result<_>>().map_err(sql)?;
        if all.len() > 500 {
            return Err("HOLD_LIST_TOO_LARGE".into());
        }
        let mut out = Vec::new();
        for h in all {
            let visible = match h.kind.as_str() {
                "tenant" => true,
                "department" => mine.contains(&h.scope),
                _ => {
                    task_department(&self.db, tenant, &h.scope)?.is_some_and(|d| mine.contains(&d))
                }
            };
            if visible {
                out.push(h);
            }
        }
        Ok(Some(out))
    }

    /// Deletes events older than the tenant's retention period, skipping anything under an active
    /// hold, at most `batch` events at a time (1..=10000). Trusted-call: run by a retention job, not a
    /// person. Refuses to run when no retention period is set.
    pub fn retention_purge(&mut self, tenant: &str, now: u64, batch: u32) -> Result<PurgeReport> {
        if !id(tenant) || !(1..=10_000).contains(&batch) {
            return Err("PURGE_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let days = residency::retention_days(&tx, tenant)?.ok_or("RETENTION_NOT_SET")?;
        let cutoff = now.saturating_sub(u64::from(days) * 86_400);
        let (mut tenant_hold, mut held_depts, mut held_tasks) =
            (false, BTreeSet::new(), BTreeSet::new());
        {
            let mut s = tx
                .prepare(
                    "SELECT kind,scope FROM legal_hold WHERE tenant=?1 AND released_at IS NULL",
                )
                .map_err(sql)?;
            let rows = s
                .query_map([tenant], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(sql)?;
            for row in rows {
                let (kind, scope) = row.map_err(sql)?;
                match kind.as_str() {
                    "tenant" => tenant_hold = true,
                    "department" => {
                        held_depts.insert(scope);
                    }
                    _ => {
                        held_tasks.insert(scope);
                    }
                }
            }
        }
        let rows: Vec<(u64, String, String, u64, Option<String>)> = {
            let mut s = tx
                .prepare(
                    "SELECT e.seq,e.task,e.action,e.at,json_extract(l.body,'$.department')
                     FROM event e LEFT JOIN lease l ON l.tenant=e.tenant AND l.task=e.task
                     WHERE e.tenant=?1 AND e.at<?2 ORDER BY e.seq LIMIT ?3",
                )
                .map_err(sql)?;
            let mapped = s
                .query_map(params![tenant, cutoff as i64, i64::from(batch) + 1], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get(1)?,
                        r.get(2)?,
                        r.get::<_, i64>(3)? as u64,
                        r.get(4)?,
                    ))
                })
                .map_err(sql)?;
            mapped.collect::<rusqlite::Result<_>>().map_err(sql)?
        };
        let more = rows.len() as u32 > batch;
        let (mut deleted, mut held, mut upto) = (0u64, 0u64, 0u64);
        let mut hasher = Sha256::new();
        for (seq, task, action, at, dept) in rows.into_iter().take(batch as usize) {
            upto = seq;
            let frozen = tenant_hold
                || held_tasks.contains(&task)
                || dept.as_ref().is_some_and(|d| held_depts.contains(d));
            if frozen {
                held += 1;
                continue;
            }
            tx.execute(
                "DELETE FROM event WHERE tenant=?1 AND seq=?2",
                params![tenant, seq as i64],
            )
            .map_err(sql)?;
            hasher.update(format!("{seq}|{task}|{action}|{at}\n").as_bytes());
            deleted += 1;
        }
        let erasure_digest = format!("{:x}", hasher.finalize());
        tx.execute(
            "INSERT INTO purge_log(tenant,at,cutoff,upto_seq,deleted,held_skipped,digest)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                tenant,
                now as i64,
                cutoff as i64,
                upto as i64,
                deleted as i64,
                held as i64,
                erasure_digest
            ],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(PurgeReport {
            cutoff,
            deleted,
            held_skipped: held,
            upto_seq: upto,
            erasure_digest,
            more,
        })
    }

    /// Erasure evidence for the tenant, org auditors and managers only: (at, cutoff, deleted,
    /// held_skipped, digest), oldest first, bounded.
    pub fn purge_history(&self, actor: &str, tenant: &str) -> Result<Option<Vec<PurgeEvidence>>> {
        if !digest(actor) || !id(tenant) {
            return Err("PURGE_REQUEST_INVALID".into());
        }
        let allowed = !auditor_departments(&self.db, tenant, actor)?.is_empty()
            || residency::is_org_admin(&self.db, tenant, actor)?;
        if !allowed {
            return Ok(None);
        }
        let mut s = self
            .db
            .prepare(
                "SELECT at,cutoff,deleted,held_skipped,digest FROM purge_log WHERE tenant=?1 ORDER BY seq LIMIT 500",
            )
            .map_err(sql)?;
        let rows = s
            .query_map([tenant], |r| {
                Ok(PurgeEvidence {
                    at: r.get::<_, i64>(0)? as u64,
                    cutoff: r.get::<_, i64>(1)? as u64,
                    deleted: r.get::<_, i64>(2)? as u64,
                    held_skipped: r.get::<_, i64>(3)? as u64,
                    digest: r.get(4)?,
                })
            })
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map(Some)
            .map_err(sql)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Offer, Role};
    use super::*;
    use std::path::Path;

    const T: &str = "org-a";
    fn p(c: char) -> String {
        c.to_string().repeat(64)
    }
    const DAY: u64 = 86_400;

    struct W {
        db: DispatchStore,
        boss: String,
        risk_auditor: String,
        ops_auditor: String,
        both_auditor: String,
    }

    fn seed(
        db: &DispatchStore,
        tenant: &str,
        dept: &str,
        task: &str,
        action: &str,
        actor: &str,
        at: u64,
    ) {
        db.db
            .execute(
                "INSERT OR IGNORE INTO lease(tenant,task,body,state,maker) VALUES(?1,?2,?3,'proposed','m')",
                params![tenant, task, format!(r#"{{"department":"{dept}"}}"#)],
            )
            .unwrap();
        db.db
            .execute(
                "INSERT INTO event(tenant,task,epoch,actor,action,at) VALUES(?1,?2,1,?3,?4,?5)",
                params![tenant, task, actor, action, at as i64],
            )
            .unwrap();
    }

    fn world() -> W {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let (boss, ra, oa, ba) = (p('1'), p('a'), p('b'), p('c'));
        for d in ["risk", "ops"] {
            db.provision(T, d, &boss, Role::Manager).unwrap();
        }
        db.provision(T, "risk", &ra, Role::Auditor).unwrap();
        db.provision(T, "ops", &oa, Role::Auditor).unwrap();
        db.provision(T, "risk", &ba, Role::Auditor).unwrap();
        db.provision(T, "ops", &ba, Role::Auditor).unwrap();
        W {
            db,
            boss,
            risk_auditor: ra,
            ops_auditor: oa,
            both_auditor: ba,
        }
    }

    fn q(limit: u32) -> AuditQuery<'static> {
        AuditQuery {
            limit,
            ..Default::default()
        }
    }

    #[test]
    fn search_spans_every_department_the_caller_audits_and_no_other() {
        let w = world();
        seed(&w.db, T, "risk", "t1", "propose", &p('7'), 10);
        seed(&w.db, T, "ops", "t2", "approve", &p('8'), 20);
        seed(&w.db, T, "risk", "t1", "claim", &p('7'), 30);
        seed(&w.db, "org-b", "risk", "t9", "propose", &p('7'), 15);
        let seen = |who: &str| -> Vec<(String, String)> {
            w.db.audit_search(who, T, &q(100))
                .unwrap()
                .unwrap()
                .into_iter()
                .map(|e| (e.department, e.action))
                .collect()
        };
        assert_eq!(
            seen(&w.both_auditor).len(),
            3,
            "both departments, one ordered record, no foreign tenant"
        );
        assert_eq!(
            seen(&w.risk_auditor),
            vec![
                ("risk".into(), "propose".into()),
                ("risk".into(), "claim".into())
            ]
        );
        assert_eq!(seen(&w.ops_auditor), vec![("ops".into(), "approve".into())]);
        // someone who audits nothing, a manager, and a foreign tenant's auditor see nothing
        assert!(w.db.audit_search(&w.boss, T, &q(10)).unwrap().is_none());
        assert!(w.db.audit_search(&p('9'), T, &q(10)).unwrap().is_none());
    }

    #[test]
    fn naming_an_unaudited_department_is_refused_like_no_access() {
        let w = world();
        seed(&w.db, T, "ops", "t2", "approve", &p('8'), 20);
        let ask = |dept| AuditQuery {
            department: dept,
            limit: 10,
            ..Default::default()
        };
        assert!(w
            .db
            .audit_search(&w.risk_auditor, T, &ask("ops"))
            .unwrap()
            .is_none());
        assert!(w
            .db
            .audit_search(&w.risk_auditor, T, &ask("ghost"))
            .unwrap()
            .is_none());
        assert_eq!(
            w.db.audit_search(&w.both_auditor, T, &ask("ops"))
                .unwrap()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn filters_paging_and_validation() {
        let w = world();
        for i in 0..5u64 {
            seed(
                &w.db,
                T,
                "risk",
                &format!("t{i}"),
                if i % 2 == 0 { "propose" } else { "claim" },
                &p('7'),
                100 + i,
            );
        }
        let all = |f: AuditQuery<'_>| w.db.audit_search(&w.risk_auditor, T, &f).unwrap().unwrap();
        assert_eq!(
            all(AuditQuery {
                action: "claim",
                limit: 10,
                ..Default::default()
            })
            .len(),
            2
        );
        assert_eq!(
            all(AuditQuery {
                task: "t3",
                limit: 10,
                ..Default::default()
            })
            .len(),
            1
        );
        assert_eq!(
            all(AuditQuery {
                actor: &p('7'),
                limit: 10,
                ..Default::default()
            })
            .len(),
            5
        );
        assert_eq!(
            all(AuditQuery {
                actor: &p('6'),
                limit: 10,
                ..Default::default()
            })
            .len(),
            0
        );
        assert_eq!(
            all(AuditQuery {
                from_at: Some(101),
                to_at: Some(103),
                limit: 10,
                ..Default::default()
            })
            .len(),
            2
        );
        let page1 = all(q(2));
        let page2 = all(AuditQuery {
            after: page1[1].sequence,
            limit: 2,
            ..Default::default()
        });
        assert_eq!((page1.len(), page2.len()), (2, 2));
        assert!(page2[0].sequence > page1[1].sequence);
        for bad in [
            AuditQuery {
                limit: 0,
                ..Default::default()
            },
            AuditQuery {
                limit: 101,
                ..Default::default()
            },
            AuditQuery {
                task: "a b",
                limit: 5,
                ..Default::default()
            },
            AuditQuery {
                action: "x';--",
                limit: 5,
                ..Default::default()
            },
            AuditQuery {
                actor: "short",
                limit: 5,
                ..Default::default()
            },
            AuditQuery {
                from_at: Some(5),
                to_at: Some(5),
                limit: 5,
                ..Default::default()
            },
        ] {
            assert!(
                w.db.audit_search(&w.risk_auditor, T, &bad).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn export_is_paged_digested_unsigned_and_logged() {
        let mut w = world();
        for i in 0..3u64 {
            seed(&w.db, T, "risk", "t1", "propose", &p('7'), 10 + i);
        }
        let ra = w.risk_auditor.clone();
        let first = w.db.audit_export(&ra, T, &q(2), 1000).unwrap().unwrap();
        assert_eq!(first.events.len(), 2);
        assert!(first.next_after > 0 && !first.signed);
        let last =
            w.db.audit_export(
                &ra,
                T,
                &AuditQuery {
                    after: first.next_after,
                    limit: 2,
                    ..Default::default()
                },
                1001,
            )
            .unwrap()
            .unwrap();
        assert_eq!((last.events.len(), last.next_after), (1, 0));
        // the same page hashes the same; a different page hashes differently
        let again = w.db.audit_export(&ra, T, &q(2), 2000).unwrap().unwrap();
        assert_eq!(again.digest, first.digest);
        assert_ne!(again.digest, last.digest);
        assert_eq!(first.digest.len(), 64);
        let hist = w.db.audit_export_history(&ra, T).unwrap().unwrap();
        assert_eq!(hist.len(), 3);
        assert_eq!(
            hist[0],
            ExportLogEntry {
                at: 1000,
                actor: ra.clone(),
                count: 2,
                digest: first.digest.clone()
            }
        );
        assert!(w
            .db
            .audit_export(&w.boss.clone(), T, &q(2), 5)
            .unwrap()
            .is_none());
        assert!(w.db.audit_export_history(&w.boss, T).unwrap().is_none());
        assert!(w.db.audit_export(&ra, T, &q(501), 5).is_err());
        assert!(w.db.db.execute("DELETE FROM audit_export_log", []).is_err());
        assert!(w
            .db
            .db
            .execute("UPDATE audit_export_log SET count=0", [])
            .is_err());
    }

    #[test]
    fn search_and_export_see_real_dispatch_events() {
        let mut w = world();
        let op = p('5');
        w.db.provision(T, "risk", &op, Role::Operator).unwrap();
        let offer = Offer {
            tenant: T.into(),
            department: "risk".into(),
            task: "real-1".into(),
            operator: op.clone(),
            agent: "agent-1".into(),
            epoch: 1,
            expires: 700,
            context: "{}".into(),
        };
        w.db.propose(&w.boss.clone(), &offer, 100).unwrap();
        let got =
            w.db.audit_search(&w.risk_auditor, T, &q(10))
                .unwrap()
                .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(
            (
                got[0].action.as_str(),
                got[0].department.as_str(),
                got[0].actor.as_str()
            ),
            ("propose", "risk", w.boss.as_str())
        );
        assert!(w
            .db
            .audit_search(&w.ops_auditor, T, &q(10))
            .unwrap()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn holds_need_the_right_auditor_and_a_second_person_to_release() {
        let mut w = world();
        seed(&w.db, T, "risk", "t1", "propose", &p('7'), 10);
        let (ra, oa, ba, boss) = (
            w.risk_auditor.clone(),
            w.ops_auditor.clone(),
            w.both_auditor.clone(),
            w.boss.clone(),
        );
        // wrong role / wrong scope
        for (who, scope) in [
            (&boss, HoldScope::Department("risk")),
            (&oa, HoldScope::Department("risk")),
            (&ra, HoldScope::Tenant), // audits only one of two departments
            (&oa, HoldScope::Task("t1")),
            (&ba, HoldScope::Task("no-such-task")),
        ] {
            assert_eq!(
                w.db.place_hold(who, T, scope, "case 1", 1).unwrap_err(),
                "HOLD_AUDITOR_ROLE_DENIED",
                "{scope:?}"
            );
        }
        let dept =
            w.db.place_hold(&ra, T, HoldScope::Department("risk"), "case 1", 5)
                .unwrap();
        let tenant =
            w.db.place_hold(&ba, T, HoldScope::Tenant, "regulator inquiry", 6)
                .unwrap();
        assert!(
            w.db.place_hold(&ra, T, HoldScope::Tenant, "", 7).is_err(),
            "reason required"
        );
        // the placer cannot release; an auditor outside the scope cannot release
        assert_eq!(
            w.db.release_hold(&ra, T, dept, 9).unwrap_err(),
            "HOLD_RELEASE_NOT_INDEPENDENT"
        );
        assert_eq!(
            w.db.release_hold(&oa, T, dept, 9).unwrap_err(),
            "HOLD_AUDITOR_ROLE_DENIED"
        );
        assert_eq!(
            w.db.release_hold(&ra, T, tenant, 9).unwrap_err(),
            "HOLD_AUDITOR_ROLE_DENIED"
        );
        w.db.release_hold(&ba, T, dept, 10).unwrap();
        assert_eq!(
            w.db.release_hold(&ba, T, dept, 11).unwrap_err(),
            "HOLD_ALREADY_RELEASED"
        );
        assert_eq!(
            w.db.release_hold(&ba, T, 999, 11).unwrap_err(),
            "HOLD_NOT_FOUND"
        );
        // visibility: the ops auditor sees the tenant hold but not the risk department hold
        let seen = w.db.list_holds(&oa, T, false).unwrap().unwrap();
        assert_eq!(
            seen.iter().map(|h| h.hold_id).collect::<Vec<_>>(),
            vec![tenant]
        );
        assert_eq!(
            w.db.list_holds(&ra, T, true).unwrap().unwrap().len(),
            1,
            "dept hold released, tenant hold active"
        );
        assert!(w.db.list_holds(&boss, T, true).unwrap().is_none());
        // holds cannot be deleted or edited
        assert!(w.db.db.execute("DELETE FROM legal_hold", []).is_err());
        assert!(w
            .db
            .db
            .execute("UPDATE legal_hold SET reason='x'", [])
            .is_err());
        assert!(w
            .db
            .db
            .execute("UPDATE legal_hold SET released_at=NULL", [])
            .is_err());
        let task_hold =
            w.db.place_hold(&ra, T, HoldScope::Task("t1"), "evidence", 12)
                .unwrap();
        assert!(task_hold > tenant);
    }

    fn purge_world() -> W {
        let mut w = world();
        let boss = w.boss.clone();
        w.db.set_tenant_retention(&boss, T, Some(30), 1).unwrap();
        // old events (day 1) and recent events (day 99); "now" in the tests is day 100
        seed(&w.db, T, "risk", "old-risk", "propose", &p('7'), DAY);
        seed(&w.db, T, "ops", "old-ops", "propose", &p('7'), DAY + 1);
        seed(&w.db, T, "risk", "new-risk", "propose", &p('7'), 99 * DAY);
        seed(&w.db, "org-b", "risk", "other", "propose", &p('7'), DAY);
        w
    }

    fn remaining(w: &W) -> Vec<String> {
        let mut s =
            w.db.db
                .prepare("SELECT task FROM event WHERE tenant='org-a' ORDER BY seq")
                .unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    fn purge_deletes_only_expired_events_and_writes_erasure_evidence() {
        let mut w = purge_world();
        let r = w.db.retention_purge(T, 100 * DAY, 100).unwrap();
        assert_eq!((r.deleted, r.held_skipped, r.more), (2, 0, false));
        assert_eq!(remaining(&w), vec!["new-risk"]);
        // another tenant's data is untouched
        let n: i64 =
            w.db.db
                .query_row("SELECT COUNT(*) FROM event WHERE tenant='org-b'", [], |x| {
                    x.get(0)
                })
                .unwrap();
        assert_eq!(n, 1);
        assert_eq!(r.erasure_digest.len(), 64);
        let hist =
            w.db.purge_history(&w.risk_auditor.clone(), T)
                .unwrap()
                .unwrap();
        assert_eq!(
            (hist.len(), hist[0].deleted, hist[0].digest.as_str()),
            (1, 2, r.erasure_digest.as_str())
        );
        assert!(w.db.purge_history(&p('9'), T).unwrap().is_none());
        // a second pass has nothing left to do and says so
        assert_eq!(w.db.retention_purge(T, 100 * DAY, 100).unwrap().deleted, 0);
        assert!(w.db.db.execute("DELETE FROM purge_log", []).is_err());
        assert!(w
            .db
            .db
            .execute("UPDATE purge_log SET deleted=0", [])
            .is_err());
    }

    #[test]
    fn nothing_is_purged_without_a_retention_period_and_events_inside_it_survive() {
        let mut w = world();
        seed(&w.db, T, "risk", "t1", "propose", &p('7'), 1);
        assert_eq!(
            w.db.retention_purge(T, 1000 * DAY, 10).unwrap_err(),
            "RETENTION_NOT_SET"
        );
        let boss = w.boss.clone();
        w.db.set_tenant_retention(&boss, T, Some(30), 1).unwrap();
        assert_eq!(
            w.db.retention_purge(T, 15 * DAY, 10).unwrap().deleted,
            0,
            "event is younger than the cutoff"
        );
        assert!(w.db.retention_purge(T, 15 * DAY, 0).is_err());
        assert!(w.db.retention_purge(T, 15 * DAY, 10_001).is_err());
        assert!(w.db.retention_purge("bad id", 15 * DAY, 10).is_err());
        // clearing retention stops deletion again
        w.db.set_tenant_retention(&boss, T, None, 2).unwrap();
        assert_eq!(
            w.db.retention_purge(T, 1000 * DAY, 10).unwrap_err(),
            "RETENTION_NOT_SET"
        );
    }

    #[test]
    fn active_holds_freeze_deletion_and_releasing_them_unfreezes_it() {
        let mut w = purge_world();
        let (ra, ba) = (w.risk_auditor.clone(), w.both_auditor.clone());
        let dept =
            w.db.place_hold(&ra, T, HoldScope::Department("risk"), "case", 5)
                .unwrap();
        let r = w.db.retention_purge(T, 100 * DAY, 100).unwrap();
        assert_eq!((r.deleted, r.held_skipped), (1, 1));
        assert_eq!(
            remaining(&w),
            vec!["old-risk", "new-risk"],
            "only the ops event went"
        );
        // a task hold, then a tenant hold, on top
        w.db.release_hold(&ba, T, dept, 6).unwrap();
        let task =
            w.db.place_hold(&ra, T, HoldScope::Task("old-risk"), "evidence", 7)
                .unwrap();
        assert_eq!(
            w.db.retention_purge(T, 100 * DAY, 100)
                .unwrap()
                .held_skipped,
            1
        );
        w.db.release_hold(&ba, T, task, 8).unwrap();
        let tenant =
            w.db.place_hold(&ba, T, HoldScope::Tenant, "inquiry", 9)
                .unwrap();
        let r = w.db.retention_purge(T, 100 * DAY, 100).unwrap();
        assert_eq!((r.deleted, r.held_skipped), (0, 1));
        w.db.release_hold(&ra, T, tenant, 10).unwrap_err(); // risk auditor cannot lift a tenant hold
        w.db.place_hold(
            &w.ops_auditor.clone(),
            T,
            HoldScope::Department("ops"),
            "x",
            11,
        )
        .unwrap();
        // the independent both-department auditor is the placer, so the risk auditor cannot, ops cannot;
        // a different both-department auditor can
        w.db.provision(T, "risk", &p('d'), Role::Auditor).unwrap();
        w.db.provision(T, "ops", &p('d'), Role::Auditor).unwrap();
        w.db.release_hold(&p('d'), T, tenant, 12).unwrap();
        assert_eq!(
            w.db.retention_purge(T, 100 * DAY, 100).unwrap().deleted,
            1,
            "old-risk finally expires"
        );
    }

    #[test]
    fn purge_runs_in_bounded_batches_and_reports_when_more_remain() {
        let mut w = world();
        let boss = w.boss.clone();
        w.db.set_tenant_retention(&boss, T, Some(1), 1).unwrap();
        for i in 0..5u64 {
            seed(
                &w.db,
                T,
                "risk",
                &format!("t{i}"),
                "propose",
                &p('7'),
                DAY + i,
            );
        }
        let r1 = w.db.retention_purge(T, 50 * DAY, 2).unwrap();
        assert_eq!((r1.deleted, r1.more), (2, true));
        let r2 = w.db.retention_purge(T, 50 * DAY, 2).unwrap();
        assert_eq!((r2.deleted, r2.more), (2, true));
        let r3 = w.db.retention_purge(T, 50 * DAY, 2).unwrap();
        assert_eq!((r3.deleted, r3.more), (1, false));
        assert_ne!(r1.erasure_digest, r2.erasure_digest);
        assert_eq!(w.db.purge_history(&boss, T).unwrap().unwrap().len(), 3);
    }
}
