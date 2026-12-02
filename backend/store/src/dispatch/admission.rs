//! Mission-run admission, local single-store slice of proposal 08 R1b.
//!
//! A run request is recorded against one *current* published template revision, bound to the digest
//! of the exact materialized run contract. A different, enabled manager approves that exact digest.
//! Everything that makes a decision (membership, publication, budget, idempotency) is read in the same
//! immediate transaction that records it, and the change and its outbox event commit together.
//!
//! This module issues no grant, signs nothing and enqueues no task. Task creation happens in a
//! different store, so the outbox is delivered at least once and a consumer must call
//! [`DispatchStore::admission_ready`] before it enqueues and again before any effect. Entitlement from
//! an external authority service is not modelled here.
use super::{digest, entitlement, id, missions, sql, DispatchStore, Result, Role};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mission_admission(
           tenant TEXT NOT NULL, department TEXT NOT NULL, mission TEXT NOT NULL, revision INTEGER NOT NULL,
           idempotency_key TEXT NOT NULL, request_digest TEXT NOT NULL CHECK(length(request_digest)=64),
           task_id TEXT NOT NULL, initiator TEXT NOT NULL,
           state TEXT NOT NULL CHECK(state IN ('requested','approved','rejected','withdrawn')),
           approver TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
           PRIMARY KEY(tenant,idempotency_key), UNIQUE(tenant,task_id),
           FOREIGN KEY(tenant,department,mission,revision)
             REFERENCES mission_revision(tenant,department,mission,revision));
         CREATE INDEX IF NOT EXISTS mission_admission_open
           ON mission_admission(tenant,department,mission,state);
         CREATE TRIGGER IF NOT EXISTS mission_admission_no_delete BEFORE DELETE ON mission_admission
           BEGIN SELECT RAISE(ABORT,'mission admissions are append-only'); END;
         CREATE TRIGGER IF NOT EXISTS mission_admission_frozen BEFORE UPDATE ON mission_admission
           WHEN NEW.tenant IS NOT OLD.tenant OR NEW.department IS NOT OLD.department
             OR NEW.mission IS NOT OLD.mission OR NEW.revision IS NOT OLD.revision
             OR NEW.idempotency_key IS NOT OLD.idempotency_key
             OR NEW.request_digest IS NOT OLD.request_digest OR NEW.task_id IS NOT OLD.task_id
             OR NEW.initiator IS NOT OLD.initiator OR NEW.created_at IS NOT OLD.created_at
             OR NOT ((OLD.state='requested' AND NEW.state IN ('approved','rejected','withdrawn'))
                  OR (OLD.state='approved' AND NEW.state='withdrawn'))
           BEGIN SELECT RAISE(ABORT,'mission admission transition refused'); END;
         CREATE TABLE IF NOT EXISTS mission_outbox(
           seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, task_id TEXT NOT NULL,
           kind TEXT NOT NULL CHECK(kind IN ('mission.requested','mission.approved','mission.rejected','mission.withdrawn')),
           request_digest TEXT NOT NULL, created_at INTEGER NOT NULL, delivered_at INTEGER);
         CREATE TRIGGER IF NOT EXISTS mission_outbox_no_delete BEFORE DELETE ON mission_outbox
           BEGIN SELECT RAISE(ABORT,'mission outbox is append-only'); END;
         CREATE TRIGGER IF NOT EXISTS mission_outbox_frozen BEFORE UPDATE ON mission_outbox
           WHEN OLD.delivered_at IS NOT NULL OR NEW.delivered_at IS NULL
             OR NEW.seq IS NOT OLD.seq OR NEW.tenant IS NOT OLD.tenant OR NEW.task_id IS NOT OLD.task_id
             OR NEW.kind IS NOT OLD.kind OR NEW.request_digest IS NOT OLD.request_digest
             OR NEW.created_at IS NOT OLD.created_at
           BEGIN SELECT RAISE(ABORT,'mission outbox rows are immutable'); END;
         CREATE TABLE IF NOT EXISTS mission_outbox_result(
           seq INTEGER PRIMARY KEY, outcome TEXT NOT NULL CHECK(outcome IN ('enqueued','refused','not_actionable')),
           detail TEXT NOT NULL, at INTEGER NOT NULL);
         CREATE TRIGGER IF NOT EXISTS mission_outbox_result_no_update BEFORE UPDATE ON mission_outbox_result
           BEGIN SELECT RAISE(ABORT,'outbox results are append-only'); END;
         CREATE TRIGGER IF NOT EXISTS mission_outbox_result_no_delete BEFORE DELETE ON mission_outbox_result
           BEGIN SELECT RAISE(ABORT,'outbox results are append-only'); END;",
    )
    .map_err(sql)
}

/// What is asked for. `request_digest` is the per-run contract digest the caller materialized from the
/// published template; `task_id` is server-assigned, never taken from the browser or an agent.
#[derive(Clone, Debug)]
pub struct AdmissionRequest<'a> {
    pub tenant: &'a str,
    pub department: &'a str,
    pub mission: &'a str,
    pub revision: u32,
    pub idempotency_key: &'a str,
    pub request_digest: &'a str,
    pub task_id: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Admission {
    pub tenant: String,
    pub department: String,
    pub mission: String,
    pub revision: u32,
    pub idempotency_key: String,
    pub request_digest: String,
    pub task_id: String,
    pub initiator: String,
    pub state: String,
    pub approver: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxItem {
    pub seq: u64,
    pub tenant: String,
    pub task_id: String,
    pub kind: String,
    pub request_digest: String,
}

/// Result of one [`DispatchStore::drain_outbox`] pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DrainReport {
    pub enqueued: u32,
    pub refused: u32,
    pub skipped: u32,
    /// Set when `enqueue` failed: the outbox sequence left pending and the error it returned.
    pub stopped_on: Option<(u64, String)>,
}

const COLS: &str = "tenant,department,mission,revision,idempotency_key,request_digest,task_id,initiator,state,approver";

fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<Admission> {
    Ok(Admission {
        tenant: r.get(0)?,
        department: r.get(1)?,
        mission: r.get(2)?,
        revision: r.get(3)?,
        idempotency_key: r.get(4)?,
        request_digest: r.get(5)?,
        task_id: r.get(6)?,
        initiator: r.get(7)?,
        state: r.get(8)?,
        approver: r.get(9)?,
    })
}

fn load(db: &Connection, tenant: &str, key: &str) -> Result<Option<Admission>> {
    db.query_row(
        &format!("SELECT {COLS} FROM mission_admission WHERE tenant=?1 AND idempotency_key=?2"),
        params![tenant, key],
        read,
    )
    .optional()
    .map_err(sql)
}

fn emit(db: &Connection, a: &Admission, kind: &str) -> Result<()> {
    db.execute(
        "INSERT INTO mission_outbox(tenant,task_id,kind,request_digest,created_at)
         VALUES(?1,?2,?3,?4,unixepoch())",
        params![a.tenant, a.task_id, kind, a.request_digest],
    )
    .map_err(sql)?;
    Ok(())
}

fn requester(db: &Connection, a: &Admission, who: &str) -> Result<()> {
    match missions::role(db, &a.tenant, &a.department, who)?.as_deref() {
        Some(r) if r == Role::Operator.name() || r == Role::Supervisor.name() => Ok(()),
        _ => Err("ADMISSION_REQUESTER_ROLE_DENIED".into()),
    }
}

fn current(db: &Connection, a: &Admission) -> Result<()> {
    match missions::published_in(db, &a.tenant, &a.department, &a.mission, a.revision)? {
        Some(_) => Ok(()),
        None => Err("ADMISSION_REVISION_NOT_CURRENT".into()),
    }
}

fn require_entitled(db: &Connection, a: &Admission, who: &str) -> Result<()> {
    if entitlement::entitled(db, &a.tenant, &a.department, &a.mission, who)? {
        Ok(())
    } else {
        Err("ADMISSION_NOT_ENTITLED".into())
    }
}

fn manager(db: &Connection, a: &Admission, who: &str) -> Result<()> {
    if missions::role(db, &a.tenant, &a.department, who)?.as_deref() == Some(Role::Manager.name()) {
        Ok(())
    } else {
        Err("ADMISSION_MANAGER_ROLE_DENIED".into())
    }
}

impl DispatchStore {
    /// Records a request, or returns the identical earlier one. The same key with any different content
    /// (revision, digest, initiator, scope) is refused. Open admissions of one mission are capped by
    /// `max_open` (1..=1000, from server configuration), which is the budget reserved at admission.
    pub fn admit_mission_run(
        &mut self,
        initiator: &str,
        req: &AdmissionRequest<'_>,
        max_open: u32,
    ) -> Result<(Admission, bool)> {
        if !digest(initiator)
            || !digest(req.request_digest)
            || ![
                req.tenant,
                req.department,
                req.mission,
                req.idempotency_key,
                req.task_id,
            ]
            .iter()
            .all(|v| id(v))
            || req.revision == 0
            || !(1..=1000).contains(&max_open)
        {
            return Err("ADMISSION_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        super::residency::require_resident(&tx, req.tenant)?;
        if let Some(old) = load(&tx, req.tenant, req.idempotency_key)? {
            if old.department == req.department
                && old.mission == req.mission
                && old.revision == req.revision
                && old.request_digest == req.request_digest
                && old.initiator == initiator
            {
                return Ok((old, true));
            }
            return Err("ADMISSION_IDEMPOTENCY_CONFLICT".into());
        }
        let a = Admission {
            tenant: req.tenant.into(),
            department: req.department.into(),
            mission: req.mission.into(),
            revision: req.revision,
            idempotency_key: req.idempotency_key.into(),
            request_digest: req.request_digest.into(),
            task_id: req.task_id.into(),
            initiator: initiator.into(),
            state: "requested".into(),
            approver: None,
        };
        let gone: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM tenant_offboarding WHERE tenant=?1 AND principal=?2)",
                params![a.tenant, initiator],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if gone {
            return Err("ADMISSION_REQUESTER_ROLE_DENIED".into());
        }
        requester(&tx, &a, initiator)?;
        current(&tx, &a)?;
        require_entitled(&tx, &a, initiator)?;
        let open: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM mission_admission
                 WHERE tenant=?1 AND department=?2 AND mission=?3 AND state IN ('requested','approved')",
                params![a.tenant, a.department, a.mission],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if open >= max_open {
            return Err("ADMISSION_BUDGET_EXHAUSTED".into());
        }
        tx.execute(
            "INSERT INTO mission_admission(tenant,department,mission,revision,idempotency_key,
               request_digest,task_id,initiator,state,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'requested',unixepoch(),unixepoch())",
            params![
                a.tenant,
                a.department,
                a.mission,
                a.revision,
                a.idempotency_key,
                a.request_digest,
                a.task_id,
                a.initiator
            ],
        )
        .map_err(|_| "ADMISSION_TASK_ALREADY_ASSIGNED".to_string())?;
        emit(&tx, &a, "mission.requested")?;
        tx.commit().map_err(sql)?;
        Ok((a, false))
    }

    /// An enabled manager other than the initiator approves exactly the digest that was requested,
    /// while the revision is still the published one. This is not a grant; a signer issues that.
    pub fn approve_admission(
        &mut self,
        approver: &str,
        tenant: &str,
        key: &str,
        request_digest: &str,
    ) -> Result<Admission> {
        if !digest(approver) || !digest(request_digest) || !id(tenant) || !id(key) {
            return Err("ADMISSION_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let mut a = load(&tx, tenant, key)?.ok_or("ADMISSION_NOT_FOUND")?;
        if a.state != "requested" {
            return Err("ADMISSION_STATE_CONFLICT".into());
        }
        if a.request_digest != request_digest {
            return Err("ADMISSION_REQUEST_MISMATCH".into());
        }
        if a.initiator == approver {
            return Err("ADMISSION_APPROVER_NOT_INDEPENDENT".into());
        }
        manager(&tx, &a, approver)?;
        requester(&tx, &a, &a.initiator)?;
        current(&tx, &a)?;
        tx.execute(
            "UPDATE mission_admission SET state='approved',approver=?3,updated_at=unixepoch()
             WHERE tenant=?1 AND idempotency_key=?2 AND state='requested'",
            params![tenant, key, approver],
        )
        .map_err(sql)?;
        a.state = "approved".into();
        a.approver = Some(approver.into());
        emit(&tx, &a, "mission.approved")?;
        tx.commit().map_err(sql)?;
        Ok(a)
    }

    /// Independent manager refuses a still-requested admission.
    pub fn reject_admission(
        &mut self,
        approver: &str,
        tenant: &str,
        key: &str,
    ) -> Result<Admission> {
        if !digest(approver) || !id(tenant) || !id(key) {
            return Err("ADMISSION_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let mut a = load(&tx, tenant, key)?.ok_or("ADMISSION_NOT_FOUND")?;
        if a.state != "requested" {
            return Err("ADMISSION_STATE_CONFLICT".into());
        }
        if a.initiator == approver {
            return Err("ADMISSION_APPROVER_NOT_INDEPENDENT".into());
        }
        manager(&tx, &a, approver)?;
        tx.execute(
            "UPDATE mission_admission SET state='rejected',approver=?3,updated_at=unixepoch()
             WHERE tenant=?1 AND idempotency_key=?2 AND state='requested'",
            params![tenant, key, approver],
        )
        .map_err(sql)?;
        a.state = "rejected".into();
        a.approver = Some(approver.into());
        emit(&tx, &a, "mission.rejected")?;
        tx.commit().map_err(sql)?;
        Ok(a)
    }

    /// The initiator or an enabled manager withdraws a requested or approved admission. After this no
    /// new effect may start; an effect already in flight is the caller's reconciliation problem.
    pub fn withdraw_admission(
        &mut self,
        actor: &str,
        tenant: &str,
        key: &str,
    ) -> Result<Admission> {
        if !digest(actor) || !id(tenant) || !id(key) {
            return Err("ADMISSION_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let mut a = load(&tx, tenant, key)?.ok_or("ADMISSION_NOT_FOUND")?;
        if !matches!(a.state.as_str(), "requested" | "approved") {
            return Err("ADMISSION_STATE_CONFLICT".into());
        }
        if a.initiator != actor {
            manager(&tx, &a, actor)?;
        } else if missions::role(&tx, &a.tenant, &a.department, actor)?.is_none() {
            return Err("ADMISSION_REQUESTER_ROLE_DENIED".into());
        }
        tx.execute(
            "UPDATE mission_admission SET state='withdrawn',updated_at=unixepoch()
             WHERE tenant=?1 AND idempotency_key=?2 AND state IN ('requested','approved')",
            params![tenant, key],
        )
        .map_err(sql)?;
        a.state = "withdrawn".into();
        emit(&tx, &a, "mission.withdrawn")?;
        tx.commit().map_err(sql)?;
        Ok(a)
    }

    /// The recheck a consumer makes before enqueue and before every effect. It succeeds only for an
    /// approved admission whose revision is still published and whose initiator and approver are still
    /// enabled with their roles. Any doubt is an error; there is no fallback.
    pub fn admission_ready(&self, tenant: &str, key: &str) -> Result<Admission> {
        if !id(tenant) || !id(key) {
            return Err("ADMISSION_REQUEST_INVALID".into());
        }
        let a = load(&self.db, tenant, key)?.ok_or("ADMISSION_NOT_FOUND")?;
        if a.state != "approved" {
            return Err("ADMISSION_NOT_APPROVED".into());
        }
        current(&self.db, &a)?;
        let approver = a.approver.as_deref().ok_or("ADMISSION_NOT_APPROVED")?;
        manager(&self.db, &a, approver).map_err(|_| "ADMISSION_PRINCIPAL_REVOKED".to_string())?;
        requester(&self.db, &a, &a.initiator)
            .map_err(|_| "ADMISSION_PRINCIPAL_REVOKED".to_string())?;
        require_entitled(&self.db, &a, &a.initiator)
            .map_err(|_| "ADMISSION_ENTITLEMENT_REVOKED".to_string())?;
        Ok(a)
    }

    /// Undelivered outbox events in commit order, for a consumer that delivers at least once.
    pub fn pending_outbox(&self, limit: u32) -> Result<Vec<OutboxItem>> {
        let mut stmt = self
            .db
            .prepare(
                "SELECT seq,tenant,task_id,kind,request_digest FROM mission_outbox
                 WHERE delivered_at IS NULL ORDER BY seq LIMIT ?1",
            )
            .map_err(sql)?;
        let rows = stmt
            .query_map([limit.min(1000)], |r| {
                Ok(OutboxItem {
                    seq: r.get(0)?,
                    tenant: r.get(1)?,
                    task_id: r.get(2)?,
                    kind: r.get(3)?,
                    request_digest: r.get(4)?,
                })
            })
            .map_err(sql)?;
        rows.collect::<std::result::Result<_, _>>().map_err(sql)
    }

    /// Delivers pending outbox events to a task queue, at least once and with a recheck.
    ///
    /// Only `mission.approved` events are actionable. For each one the admission is re-verified with
    /// [`Self::admission_ready`] immediately before `enqueue` runs, so a revoked approver, a retired
    /// revision or a removed entitlement stops the run; that refusal is recorded and the event is
    /// closed, never retried. `enqueue` must be idempotent on `task_id` and must itself fence on the
    /// admission before any effect: if it returns an error the event stays pending and draining stops,
    /// so nothing is skipped or reordered. Every closed event leaves an append-only result row.
    pub fn drain_outbox<F>(&mut self, limit: u32, mut enqueue: F) -> Result<DrainReport>
    where
        F: FnMut(&Admission) -> std::result::Result<(), String>,
    {
        let mut report = DrainReport::default();
        for item in self.pending_outbox(limit)? {
            let (outcome, detail) = if item.kind != "mission.approved" {
                ("not_actionable", item.kind.clone())
            } else {
                let key: Option<String> = self
                    .db
                    .query_row(
                        "SELECT idempotency_key FROM mission_admission WHERE tenant=?1 AND task_id=?2",
                        params![item.tenant, item.task_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(sql)?;
                let ready = match key {
                    Some(k) => self.admission_ready(&item.tenant, &k),
                    None => Err("ADMISSION_NOT_FOUND".to_string()),
                };
                match ready {
                    Ok(a) if a.request_digest == item.request_digest => match enqueue(&a) {
                        Ok(()) => ("enqueued", a.task_id.clone()),
                        Err(e) => {
                            report.stopped_on = Some((item.seq, e));
                            return Ok(report);
                        }
                    },
                    Ok(_) => ("refused", "ADMISSION_DIGEST_MISMATCH".to_string()),
                    Err(code) => ("refused", code),
                }
            };
            let tx = self.tx()?;
            tx.execute(
                "INSERT INTO mission_outbox_result(seq,outcome,detail,at) VALUES(?1,?2,?3,unixepoch())",
                params![item.seq, outcome, detail],
            )
            .map_err(sql)?;
            tx.execute(
                "UPDATE mission_outbox SET delivered_at=unixepoch() WHERE seq=?1 AND delivered_at IS NULL",
                [item.seq],
            )
            .map_err(sql)?;
            tx.commit().map_err(sql)?;
            match outcome {
                "enqueued" => report.enqueued += 1,
                "refused" => report.refused += 1,
                _ => report.skipped += 1,
            }
        }
        Ok(report)
    }

    /// Marks an event delivered once; a repeat is a harmless `false`.
    pub fn mark_outbox_delivered(&mut self, seq: u64) -> Result<bool> {
        let tx = self.tx()?;
        let n = tx
            .execute(
                "UPDATE mission_outbox SET delivered_at=unixepoch() WHERE seq=?1 AND delivered_at IS NULL",
                [seq],
            )
            .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(n == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::super::missions::{template_digest, MissionDraft, TEMPLATE_API_VERSION};
    use super::*;
    use std::path::Path;

    struct World {
        db: DispatchStore,
        manager: String,
        reviewer: String,
        operator: String,
        second_manager: String,
        foreign_manager: String,
        digest: String,
    }

    fn template(owner: &str, revision: u32) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "apiVersion": TEMPLATE_API_VERSION, "kind": "MissionTemplate",
            "metadata": {"tenant":"a","department":"risk","mission":"check","owner":owner,"revision":revision}
        }))
        .unwrap()
    }

    fn world() -> World {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let mut enroll = |tenant, department, subject, role| {
            db.enroll_identity(
                tenant,
                department,
                ("https://issuer.test", "jani", subject),
                role,
            )
            .unwrap()
        };
        let manager = enroll("a", "risk", "owner", Role::Manager);
        let reviewer = enroll("a", "risk", "reviewer", Role::Reviewer);
        let operator = enroll("a", "risk", "operator", Role::Operator);
        let second_manager = enroll("a", "risk", "second-manager", Role::Manager);
        let foreign_manager = enroll("a", "sales", "foreign-manager", Role::Manager);
        let bytes = template(&manager, 1);
        let digest = template_digest(&bytes);
        let draft = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "check",
            revision: 1,
            contract_digest: &digest,
        };
        db.draft_mission_template(&manager, &draft, &bytes).unwrap();
        db.publish_mission(&reviewer, &draft).unwrap();
        World {
            db,
            manager,
            reviewer,
            operator,
            second_manager,
            foreign_manager,
            digest,
        }
    }

    fn req<'a>(key: &'a str, task: &'a str, run: &'a str) -> AdmissionRequest<'a> {
        AdmissionRequest {
            tenant: "a",
            department: "risk",
            mission: "check",
            revision: 1,
            idempotency_key: key,
            request_digest: run,
            task_id: task,
        }
    }

    fn code(r: Result<impl std::fmt::Debug>) -> String {
        r.expect_err("must be refused")
    }

    #[test]
    fn admission_is_idempotent_scoped_budgeted_and_needs_an_independent_manager() {
        let mut w = world();
        let run = "1".repeat(64);
        let other = "2".repeat(64);
        let (first, replay) =
            w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 2)
                .unwrap();
        assert!(!replay);
        assert_eq!(first.state, "requested");
        // The same request is the same task, even if a retry offered a different server task id.
        let (again, replay) =
            w.db.admit_mission_run(&w.operator, &req("k1", "t-retry", &run), 2)
                .unwrap();
        assert!(replay);
        assert_eq!(again.task_id, "t1");
        assert_eq!(w.db.pending_outbox(10).unwrap().len(), 1);
        // Same key with a different body, initiator, revision or scope is refused.
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &req("k1", "t2", &other), 2)),
            "ADMISSION_IDEMPOTENCY_CONFLICT"
        );
        assert_eq!(
            code(w.db.admit_mission_run(&w.second_manager, &req("k1", "t2", &run), 2)),
            "ADMISSION_IDEMPOTENCY_CONFLICT"
        );
        let mut moved = req("k1", "t2", &run);
        moved.revision = 2;
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &moved, 2)),
            "ADMISSION_IDEMPOTENCY_CONFLICT"
        );
        // Roles: a manager, reviewer, outsider or malformed principal cannot request.
        for who in [&w.manager, &w.reviewer, &w.foreign_manager, &"e".repeat(64)] {
            assert_eq!(
                code(w.db.admit_mission_run(who, &req("k9", "t9", &other), 2)),
                "ADMISSION_REQUESTER_ROLE_DENIED"
            );
        }
        // A revision that does not exist or is not published cannot be admitted.
        let mut future = req("k8", "t8", &other);
        future.revision = 2;
        assert!(w.db.admit_mission_run(&w.operator, &future, 2).is_err());
        // Bounds on the reserved budget and on shapes.
        for bad in [0, 1001] {
            assert_eq!(
                code(w.db.admit_mission_run(&w.operator, &req("k7", "t7", &other), bad)),
                "ADMISSION_REQUEST_INVALID"
            );
        }
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &req("k7", "t7", "short"), 2)),
            "ADMISSION_REQUEST_INVALID"
        );
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &req("bad key", "t7", &other), 2)),
            "ADMISSION_REQUEST_INVALID"
        );
        // A server task id is never shared between two requests.
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &req("k2", "t1", &other), 2)),
            "ADMISSION_TASK_ALREADY_ASSIGNED"
        );
        // Budget: the second open admission fits, the third does not, until one is closed.
        w.db.admit_mission_run(&w.operator, &req("k2", "t2", &other), 2)
            .unwrap();
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &req("k3", "t3", &"3".repeat(64)), 2)),
            "ADMISSION_BUDGET_EXHAUSTED"
        );
        w.db.withdraw_admission(&w.operator, "a", "k2").unwrap();
        w.db.admit_mission_run(&w.operator, &req("k3", "t3", &"3".repeat(64)), 2)
            .unwrap();

        // Approval: not the initiator, not an operator, not another department, exact digest only.
        assert_eq!(
            code(w.db.approve_admission(&w.operator, "a", "k1", &run)),
            "ADMISSION_APPROVER_NOT_INDEPENDENT"
        );
        assert_eq!(
            code(w.db.approve_admission(&w.reviewer, "a", "k1", &run)),
            "ADMISSION_MANAGER_ROLE_DENIED"
        );
        assert_eq!(
            code(w.db.approve_admission(&w.foreign_manager, "a", "k1", &run)),
            "ADMISSION_MANAGER_ROLE_DENIED"
        );
        assert_eq!(
            code(w.db.approve_admission(&w.manager, "a", "k1", &other)),
            "ADMISSION_REQUEST_MISMATCH"
        );
        assert_eq!(
            code(w.db.admission_ready("a", "k1")),
            "ADMISSION_NOT_APPROVED"
        );
        let ok = w.db.approve_admission(&w.manager, "a", "k1", &run).unwrap();
        assert_eq!(ok.approver.as_deref(), Some(w.manager.as_str()));
        assert_eq!(w.db.admission_ready("a", "k1").unwrap().task_id, "t1");
        // Approval is single use and cannot be replayed into a second approval or a rejection.
        assert_eq!(
            code(w.db.approve_admission(&w.second_manager, "a", "k1", &run)),
            "ADMISSION_STATE_CONFLICT"
        );
        assert_eq!(
            code(w.db.reject_admission(&w.second_manager, "a", "k1")),
            "ADMISSION_STATE_CONFLICT"
        );
        // A different tenant sees nothing under the same key.
        assert_eq!(code(w.db.admission_ready("b", "k1")), "ADMISSION_NOT_FOUND");
    }

    #[test]
    fn stale_revision_withdrawal_and_revoked_people_block_new_effects() {
        // Retiring the revision after approval stops the run, and no new admission is accepted.
        let mut w = world();
        let run = "1".repeat(64);
        w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 5)
            .unwrap();
        w.db.approve_admission(&w.manager, "a", "k1", &run).unwrap();
        let draft = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "check",
            revision: 1,
            contract_digest: &w.digest,
        };
        w.db.retire_mission(&w.manager, &draft).unwrap();
        assert_eq!(
            code(w.db.admission_ready("a", "k1")),
            "ADMISSION_REVISION_NOT_CURRENT"
        );
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &req("k2", "t2", &run), 5)),
            "ADMISSION_REVISION_NOT_CURRENT"
        );

        // A pending request cannot be approved once its revision is retired.
        let mut w = world();
        w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 5)
            .unwrap();
        let draft = MissionDraft {
            contract_digest: &w.digest,
            tenant: "a",
            department: "risk",
            mission: "check",
            revision: 1,
        };
        w.db.retire_mission(&w.manager, &draft).unwrap();
        assert_eq!(
            code(w.db.approve_admission(&w.manager, "a", "k1", &run)),
            "ADMISSION_REVISION_NOT_CURRENT"
        );

        // Withdrawal after approval blocks readiness; a withdrawn admission cannot come back.
        let mut w = world();
        w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 5)
            .unwrap();
        w.db.approve_admission(&w.manager, "a", "k1", &run).unwrap();
        assert_eq!(
            code(w.db.withdraw_admission(&w.reviewer, "a", "k1")),
            "ADMISSION_MANAGER_ROLE_DENIED"
        );
        w.db.withdraw_admission(&w.second_manager, "a", "k1")
            .unwrap();
        assert_eq!(
            code(w.db.admission_ready("a", "k1")),
            "ADMISSION_NOT_APPROVED"
        );
        assert_eq!(
            code(w.db.approve_admission(&w.manager, "a", "k1", &run)),
            "ADMISSION_STATE_CONFLICT"
        );

        // Disabling the approver or the initiator after approval stops new effects.
        for who in ["approver", "initiator"] {
            let mut w = world();
            w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 5)
                .unwrap();
            w.db.approve_admission(&w.manager, "a", "k1", &run).unwrap();
            let target = if who == "approver" {
                &w.manager
            } else {
                &w.operator
            };
            w.db.disable("a", "risk", target).unwrap();
            assert_eq!(
                code(w.db.admission_ready("a", "k1")),
                "ADMISSION_PRINCIPAL_REVOKED",
                "{who}"
            );
        }

        // A digest-only revision is non-executable and cannot be admitted at all.
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let mut e = |s, r| {
            db.enroll_identity("a", "risk", ("https://issuer.test", "jani", s), r)
                .unwrap()
        };
        let (m, rv, op) = (
            e("owner", Role::Manager),
            e("reviewer", Role::Reviewer),
            e("operator", Role::Operator),
        );
        let d = "a".repeat(64);
        let draft = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "check",
            revision: 1,
            contract_digest: &d,
        };
        db.draft_mission(&m, &draft).unwrap();
        db.publish_mission(&rv, &draft).unwrap();
        assert_eq!(
            code(db.admit_mission_run(&op, &req("k1", "t1", &run), 5)),
            "ADMISSION_REVISION_NOT_CURRENT"
        );
    }

    #[test]
    fn admissions_and_outbox_are_append_only_and_delivered_at_least_once() {
        let mut w = world();
        let run = "1".repeat(64);
        w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 5)
            .unwrap();
        w.db.approve_admission(&w.manager, "a", "k1", &run).unwrap();
        w.db.withdraw_admission(&w.operator, "a", "k1").unwrap();
        let events = w.db.pending_outbox(10).unwrap();
        assert_eq!(
            events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(),
            ["mission.requested", "mission.approved", "mission.withdrawn"]
        );
        assert!(events
            .iter()
            .all(|e| e.request_digest == run && e.task_id == "t1"));
        // Redelivery: an unacknowledged batch is returned again unchanged.
        assert_eq!(w.db.pending_outbox(10).unwrap(), events);
        assert!(w.db.mark_outbox_delivered(events[0].seq).unwrap());
        assert!(!w.db.mark_outbox_delivered(events[0].seq).unwrap());
        assert_eq!(w.db.pending_outbox(10).unwrap().len(), 2);
        // Raw tampering is refused by the database itself.
        let tamper = |sql: &str| w.db.db.execute(sql, []).is_err();
        assert!(tamper(
            "UPDATE mission_admission SET request_digest=hex(zeroblob(32))"
        ));
        assert!(tamper("UPDATE mission_admission SET initiator='x'"));
        assert!(tamper("UPDATE mission_admission SET state='approved'")); // withdrawn is final
        assert!(tamper("DELETE FROM mission_admission"));
        assert!(tamper("DELETE FROM mission_outbox"));
        assert!(tamper(
            "UPDATE mission_outbox SET kind='mission.approved' WHERE seq=1"
        ));
        assert!(tamper(
            "UPDATE mission_outbox SET delivered_at=NULL WHERE seq=1"
        ));
        assert!(tamper(
            "UPDATE mission_outbox SET delivered_at=5 WHERE seq=1"
        ));
        assert_eq!(w.db.pending_outbox(10).unwrap().len(), 2);
    }

    #[test]
    fn entitlement_restricts_who_may_request_and_is_rechecked_before_enqueue() {
        let mut w = world();
        let run = "1".repeat(64);
        // Unrestricted until a group is entitled: the role gate alone applies.
        w.db.upsert_group(&w.manager, "a", "eng", "Engineering")
            .unwrap();
        w.db.entitle_mission(&w.manager, "a", "risk", "check", "eng", true)
            .unwrap();
        assert_eq!(
            code(w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 5)),
            "ADMISSION_NOT_ENTITLED"
        );
        w.db.set_group_member(&w.manager, "a", "eng", &w.operator, true)
            .unwrap();
        w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 5)
            .unwrap();
        w.db.approve_admission(&w.second_manager, "a", "k1", &run)
            .unwrap();
        w.db.admission_ready("a", "k1").unwrap();
        // Removing the person from the group stops the approved run from being ready.
        w.db.set_group_member(&w.manager, "a", "eng", &w.operator, false)
            .unwrap();
        assert_eq!(
            code(w.db.admission_ready("a", "k1")),
            "ADMISSION_ENTITLEMENT_REVOKED"
        );
        // Entitlement never grants a role: a group member without an operator role is still refused.
        w.db.set_group_member(&w.manager, "a", "eng", &w.reviewer, true)
            .unwrap();
        assert_eq!(
            code(w.db.admit_mission_run(&w.reviewer, &req("k2", "t2", &run), 5)),
            "ADMISSION_REQUESTER_ROLE_DENIED"
        );
        // Dropping the last entitlement reopens the mission to the role gate.
        w.db.entitle_mission(&w.manager, "a", "risk", "check", "eng", false)
            .unwrap();
        w.db.admission_ready("a", "k1").unwrap();
    }

    #[test]
    fn only_the_department_manager_may_entitle_a_real_mission_to_a_real_group() {
        let mut w = world();
        w.db.upsert_group(&w.manager, "a", "eng", "E").unwrap();
        for who in [&w.operator, &w.reviewer, &w.foreign_manager] {
            assert_eq!(
                code(w.db.entitle_mission(who, "a", "risk", "check", "eng", true)),
                "ENTITLEMENT_MANAGER_ROLE_DENIED"
            );
        }
        assert_eq!(
            code(w.db.entitle_mission(&w.manager, "a", "risk", "nope", "eng", true)),
            "ENTITLEMENT_MISSION_NOT_FOUND"
        );
        assert_eq!(
            code(w.db.entitle_mission(&w.manager, "a", "risk", "check", "ghost", true)),
            "GROUP_NOT_FOUND"
        );
        w.db.entitle_mission(&w.manager, "a", "risk", "check", "eng", true)
            .unwrap();
        assert_eq!(
            w.db.mission_entitlements(&w.manager, "a", "risk", "check")
                .unwrap(),
            Some(vec!["eng".to_string()])
        );
        assert!(w
            .db
            .mission_entitlements(&w.operator, "a", "risk", "check")
            .unwrap()
            .is_none());
    }

    #[test]
    fn drain_enqueues_only_ready_approvals_exactly_once_and_logs_every_outcome() {
        let mut w = world();
        let (r1, r2, r3) = ("1".repeat(64), "2".repeat(64), "3".repeat(64));
        w.db.admit_mission_run(&w.operator, &req("k1", "t1", &r1), 9)
            .unwrap();
        w.db.approve_admission(&w.second_manager, "a", "k1", &r1)
            .unwrap();
        w.db.admit_mission_run(&w.operator, &req("k2", "t2", &r2), 9)
            .unwrap(); // never approved
        w.db.admit_mission_run(&w.operator, &req("k3", "t3", &r3), 9)
            .unwrap();
        w.db.approve_admission(&w.second_manager, "a", "k3", &r3)
            .unwrap();
        // The initiator is revoked after approval but before delivery: k3 must not run.
        w.db.disable("a", "risk", &w.operator).unwrap();
        let mut queue: Vec<String> = Vec::new();
        let report =
            w.db.drain_outbox(100, |a| {
                queue.push(a.task_id.clone());
                Ok(())
            })
            .unwrap();
        // Both approvals belong to the now-disabled operator, so neither is ready.
        assert!(queue.is_empty());
        assert_eq!(report.refused, 2);
        assert_eq!(report.skipped, 3);
        assert!(report.stopped_on.is_none());
        assert!(w.db.pending_outbox(100).unwrap().is_empty());
        let detail: String =
            w.db.db
                .query_row(
                    "SELECT detail FROM mission_outbox_result r JOIN mission_outbox o USING(seq)
             WHERE o.task_id='t1' AND o.kind='mission.approved'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
        assert_eq!(detail, "ADMISSION_PRINCIPAL_REVOKED");
        // The result log is append-only.
        assert!(w
            .db
            .db
            .execute("DELETE FROM mission_outbox_result", [])
            .is_err());
        assert!(w
            .db
            .db
            .execute("UPDATE mission_outbox_result SET outcome='enqueued'", [])
            .is_err());
        // A second drain has nothing to do.
        let again =
            w.db.drain_outbox(100, |_| Err("must not be called".into()))
                .unwrap();
        assert_eq!(again, DrainReport::default());
    }

    #[test]
    fn drain_hands_a_ready_admission_to_the_queue_once_and_resumes_after_a_failure() {
        let mut w = world();
        let run = "4".repeat(64);
        w.db.admit_mission_run(&w.operator, &req("k1", "t1", &run), 9)
            .unwrap();
        w.db.approve_admission(&w.second_manager, "a", "k1", &run)
            .unwrap();
        // The queue is down: the event stays pending and nothing after it is skipped.
        let report =
            w.db.drain_outbox(100, |_| Err("queue unavailable".into()))
                .unwrap();
        assert_eq!(report.enqueued, 0);
        assert_eq!(
            report.stopped_on.as_ref().map(|s| s.1.as_str()),
            Some("queue unavailable")
        );
        let pending = w.db.pending_outbox(100).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].kind, "mission.approved");
        // The queue recovers: the run is enqueued exactly once and the event is closed.
        let mut seen = Vec::new();
        let report =
            w.db.drain_outbox(100, |a| {
                seen.push((a.task_id.clone(), a.request_digest.clone()));
                Ok(())
            })
            .unwrap();
        assert_eq!(report.enqueued, 1);
        assert_eq!(seen, vec![("t1".to_string(), run.clone())]);
        let again =
            w.db.drain_outbox(100, |_| Err("must not be called".into()))
                .unwrap();
        assert_eq!(again.enqueued, 0);
        // A retired revision blocks a later approval's delivery as well.
        let run2 = "5".repeat(64);
        w.db.admit_mission_run(&w.operator, &req("k2", "t2", &run2), 9)
            .unwrap();
        w.db.approve_admission(&w.second_manager, "a", "k2", &run2)
            .unwrap();
        let draft = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "check",
            revision: 1,
            contract_digest: &w.digest,
        };
        w.db.retire_mission(&w.manager, &draft).unwrap();
        let report =
            w.db.drain_outbox(100, |_| Err("must not be called".into()))
                .unwrap();
        assert_eq!(report.refused, 1);
        let _ = &w.reviewer;
    }
}
