//! Usage and cost by team: shared budgets with atomic reservation, and rollups for chargeback.
//!
//! Money is an integer count of micro-US-dollars, always rounded *up* when converted from a float, so
//! no float ever decides a quota. Budgets exist at three nested levels: the organisation (tenant), a
//! department, and one person inside a department. A request must fit under *every* level that has a
//! limit; the check and the reservation are written in one IMMEDIATE transaction, so two concurrent
//! requests cannot both squeeze under the same limit.
//!
//! Life of a charge: `reserve_usage` holds an estimate; `settle_usage` replaces it with what was
//! actually spent (an overrun beyond the hold is accepted, because the money is already spent, but it
//! is flagged and counts against later requests); `release_usage` returns an unused hold. Each step is
//! idempotent on the caller's key, and a settled or released entry never changes again.
//!
//! This is not an invoice. It has no price list and no link to a provider's bill: the amounts are what
//! the caller reports. Reconciling them against an invoice is a separate step this module cannot do.
use super::{digest, id, sql, DispatchStore, Result, Role};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

/// Largest single amount accepted, so sums can never overflow an i64.
pub const MAX_MICRO: u64 = 1_000_000_000_000;

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS usage_limit(
           tenant TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('tenant','department','principal')),
           scope TEXT NOT NULL, limit_micro INTEGER NOT NULL CHECK(limit_micro>=0),
           PRIMARY KEY(tenant,kind,scope));
         CREATE TABLE IF NOT EXISTS usage_entry(
           tenant TEXT NOT NULL, key TEXT NOT NULL, department TEXT NOT NULL, principal TEXT NOT NULL,
           task TEXT NOT NULL, reserved INTEGER NOT NULL CHECK(reserved>=0),
           state TEXT NOT NULL CHECK(state IN ('held','settled','released')),
           charged INTEGER CHECK(charged IS NULL OR charged>=0), overrun INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL, closed_at INTEGER,
           PRIMARY KEY(tenant,key));
         CREATE INDEX IF NOT EXISTS usage_entry_dept ON usage_entry(tenant,department,created_at);
         CREATE TRIGGER IF NOT EXISTS usage_entry_no_delete BEFORE DELETE ON usage_entry
           BEGIN SELECT RAISE(ABORT,'usage entries are append-only'); END;
         CREATE TRIGGER IF NOT EXISTS usage_entry_frozen BEFORE UPDATE ON usage_entry
           WHEN NEW.tenant IS NOT OLD.tenant OR NEW.key IS NOT OLD.key
             OR NEW.department IS NOT OLD.department OR NEW.principal IS NOT OLD.principal
             OR NEW.task IS NOT OLD.task OR NEW.reserved IS NOT OLD.reserved
             OR NEW.created_at IS NOT OLD.created_at OR OLD.state<>'held'
             OR NEW.state NOT IN ('settled','released')
           BEGIN SELECT RAISE(ABORT,'usage entry transition refused'); END;",
    )
    .map_err(sql)
}

/// Converts dollars to micro-dollars, rounding up. Refuses NaN, infinity, negatives and huge values.
pub fn usd_to_micro(usd: f64) -> Result<u64> {
    if !usd.is_finite() || usd < 0.0 || usd > (MAX_MICRO as f64) / 1_000_000.0 {
        return Err("USAGE_AMOUNT_INVALID".into());
    }
    Ok((usd * 1_000_000.0).ceil() as u64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageScope<'a> {
    Tenant,
    Department(&'a str),
    Principal {
        department: &'a str,
        principal: &'a str,
    },
}

impl UsageScope<'_> {
    fn parts(&self) -> (&'static str, String) {
        match self {
            Self::Tenant => ("tenant", String::new()),
            Self::Department(d) => ("department", (*d).to_string()),
            Self::Principal {
                department,
                principal,
            } => ("principal", format!("{department}/{principal}")),
        }
    }
}

#[derive(Clone, Debug)]
pub struct UsageRequest<'a> {
    pub tenant: &'a str,
    pub department: &'a str,
    pub principal: &'a str,
    pub task: &'a str,
    pub key: &'a str,
    pub amount_micro: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageEntry {
    pub key: String,
    pub department: String,
    pub principal: String,
    pub task: String,
    pub reserved_micro: u64,
    pub state: String,
    pub charged_micro: Option<u64>,
    pub overrun: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageRollup {
    /// A department or a principal reference, depending on the report.
    pub subject: String,
    pub charged_micro: u64,
    pub held_micro: u64,
    pub entries: u64,
    pub overruns: u64,
}

const COLS: &str = "key,department,principal,task,reserved,state,charged,overrun";

fn read(r: &rusqlite::Row<'_>) -> rusqlite::Result<UsageEntry> {
    Ok(UsageEntry {
        key: r.get(0)?,
        department: r.get(1)?,
        principal: r.get(2)?,
        task: r.get(3)?,
        reserved_micro: r.get::<_, i64>(4)? as u64,
        state: r.get(5)?,
        charged_micro: r.get::<_, Option<i64>>(6)?.map(|v| v as u64),
        overrun: r.get::<_, i64>(7)? != 0,
    })
}

fn load(db: &Connection, tenant: &str, key: &str) -> Result<Option<UsageEntry>> {
    db.query_row(
        &format!("SELECT {COLS} FROM usage_entry WHERE tenant=?1 AND key=?2"),
        params![tenant, key],
        read,
    )
    .optional()
    .map_err(sql)
}

/// What counts against a limit: settled charges plus holds that are still open.
const COUNTED: &str =
    "COALESCE(SUM(CASE state WHEN 'held' THEN reserved WHEN 'settled' THEN charged ELSE 0 END),0)";

fn used(
    db: &Connection,
    tenant: &str,
    department: Option<&str>,
    principal: Option<&str>,
) -> Result<i64> {
    db.query_row(
        &format!(
            "SELECT {COUNTED} FROM usage_entry WHERE tenant=?1
             AND (?2 IS NULL OR department=?2) AND (?3 IS NULL OR principal=?3)"
        ),
        params![tenant, department, principal],
        |r| r.get(0),
    )
    .map_err(sql)
}

fn limit_of(db: &Connection, tenant: &str, scope: &UsageScope<'_>) -> Result<Option<i64>> {
    let (kind, key) = scope.parts();
    db.query_row(
        "SELECT limit_micro FROM usage_limit WHERE tenant=?1 AND kind=?2 AND scope=?3",
        params![tenant, kind, key],
        |r| r.get(0),
    )
    .optional()
    .map_err(sql)
}

fn role(db: &Connection, tenant: &str, department: &str, who: &str) -> Result<Option<String>> {
    super::missions::role(db, tenant, department, who)
}

fn may_view(role: &Option<String>) -> bool {
    matches!(role.as_deref(), Some(r) if r == Role::Manager.name() || r == Role::Auditor.name())
}

fn departments(db: &Connection, tenant: &str) -> Result<Vec<String>> {
    let mut s = db
        .prepare("SELECT DISTINCT department FROM member WHERE tenant=?1 ORDER BY department")
        .map_err(sql)?;
    let rows = s.query_map([tenant], |r| r.get(0)).map_err(sql)?;
    rows.collect::<rusqlite::Result<_>>().map_err(sql)
}

impl DispatchStore {
    /// Sets or clears (`None`) a limit. Department and person limits need a manager of that
    /// department; the organisation limit needs a manager of *every* department of the tenant.
    pub fn set_usage_limit(
        &mut self,
        actor: &str,
        tenant: &str,
        scope: UsageScope<'_>,
        limit_micro: Option<u64>,
    ) -> Result<()> {
        let valid_scope = match scope {
            UsageScope::Tenant => true,
            UsageScope::Department(d) => id(d),
            UsageScope::Principal {
                department,
                principal,
            } => id(department) && digest(principal),
        };
        if !digest(actor)
            || !id(tenant)
            || !valid_scope
            || limit_micro.is_some_and(|l| l > MAX_MICRO)
        {
            return Err("USAGE_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let allowed = match scope {
            UsageScope::Tenant => {
                let all = departments(&tx, tenant)?;
                !all.is_empty()
                    && all.iter().all(|d| {
                        role(&tx, tenant, d, actor).ok().flatten().as_deref()
                            == Some(Role::Manager.name())
                    })
            }
            UsageScope::Department(d) | UsageScope::Principal { department: d, .. } => {
                role(&tx, tenant, d, actor)?.as_deref() == Some(Role::Manager.name())
            }
        };
        if !allowed {
            return Err("USAGE_MANAGER_ROLE_DENIED".into());
        }
        let (kind, key) = scope.parts();
        match limit_micro {
            Some(l) => tx.execute(
                "INSERT INTO usage_limit(tenant,kind,scope,limit_micro) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(tenant,kind,scope) DO UPDATE SET limit_micro=excluded.limit_micro",
                params![tenant, kind, key, l as i64],
            ),
            None => tx.execute(
                "DELETE FROM usage_limit WHERE tenant=?1 AND kind=?2 AND scope=?3",
                params![tenant, kind, key],
            ),
        }
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Holds `amount_micro` against every level that has a limit, or refuses and holds nothing. The
    /// principal must be an enabled member of the department. Replaying the same request returns the
    /// original entry; the same key with different content is a conflict.
    pub fn reserve_usage(
        &mut self,
        req: &UsageRequest<'_>,
        now: u64,
    ) -> Result<(UsageEntry, bool)> {
        if ![req.tenant, req.department, req.task, req.key]
            .iter()
            .all(|v| id(v))
            || !digest(req.principal)
            || req.amount_micro > MAX_MICRO
        {
            return Err("USAGE_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if let Some(old) = load(&tx, req.tenant, req.key)? {
            if old.department == req.department
                && old.principal == req.principal
                && old.task == req.task
                && old.reserved_micro == req.amount_micro
            {
                return Ok((old, true));
            }
            return Err("USAGE_IDEMPOTENCY_CONFLICT".into());
        }
        if role(&tx, req.tenant, req.department, req.principal)?.is_none() {
            return Err("USAGE_PRINCIPAL_NOT_A_MEMBER".into());
        }
        let amount = req.amount_micro as i64;
        let levels: [(UsageScope<'_>, i64); 3] = [
            (UsageScope::Tenant, used(&tx, req.tenant, None, None)?),
            (
                UsageScope::Department(req.department),
                used(&tx, req.tenant, Some(req.department), None)?,
            ),
            (
                UsageScope::Principal {
                    department: req.department,
                    principal: req.principal,
                },
                used(&tx, req.tenant, Some(req.department), Some(req.principal))?,
            ),
        ];
        for (scope, now_used) in &levels {
            if let Some(limit) = limit_of(&tx, req.tenant, scope)? {
                if now_used + amount > limit {
                    return Err(format!("USAGE_BUDGET_EXCEEDED:{}", scope.parts().0));
                }
            }
        }
        tx.execute(
            "INSERT INTO usage_entry(tenant,key,department,principal,task,reserved,state,created_at)
             VALUES(?1,?2,?3,?4,?5,?6,'held',?7)",
            params![
                req.tenant,
                req.key,
                req.department,
                req.principal,
                req.task,
                amount,
                now as i64
            ],
        )
        .map_err(sql)?;
        let entry = load(&tx, req.tenant, req.key)?.ok_or("USAGE_ENTRY_MISSING")?;
        tx.commit().map_err(sql)?;
        Ok((entry, false))
    }

    /// Records what was really spent. Spending above the hold is accepted and flagged. Repeating the
    /// same settlement is a no-op; a different amount after settlement is a conflict.
    pub fn settle_usage(
        &mut self,
        tenant: &str,
        key: &str,
        charged_micro: u64,
        now: u64,
    ) -> Result<UsageEntry> {
        if !id(tenant) || !id(key) || charged_micro > MAX_MICRO {
            return Err("USAGE_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let e = load(&tx, tenant, key)?.ok_or("USAGE_NOT_FOUND")?;
        match e.state.as_str() {
            "settled" if e.charged_micro == Some(charged_micro) => return Ok(e),
            "held" => {}
            _ => return Err("USAGE_STATE_CONFLICT".into()),
        }
        tx.execute(
            "UPDATE usage_entry SET state='settled',charged=?3,overrun=?4,closed_at=?5
             WHERE tenant=?1 AND key=?2 AND state='held'",
            params![
                tenant,
                key,
                charged_micro as i64,
                (charged_micro > e.reserved_micro) as i64,
                now as i64
            ],
        )
        .map_err(sql)?;
        let out = load(&tx, tenant, key)?.ok_or("USAGE_ENTRY_MISSING")?;
        tx.commit().map_err(sql)?;
        Ok(out)
    }

    /// Returns a hold that was never used. Releasing twice is a no-op; releasing a settled entry is not.
    pub fn release_usage(&mut self, tenant: &str, key: &str, now: u64) -> Result<UsageEntry> {
        if !id(tenant) || !id(key) {
            return Err("USAGE_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let e = load(&tx, tenant, key)?.ok_or("USAGE_NOT_FOUND")?;
        match e.state.as_str() {
            "released" => return Ok(e),
            "held" => {}
            _ => return Err("USAGE_STATE_CONFLICT".into()),
        }
        tx.execute(
            "UPDATE usage_entry SET state='released',closed_at=?3 WHERE tenant=?1 AND key=?2 AND state='held'",
            params![tenant, key, now as i64],
        )
        .map_err(sql)?;
        let out = load(&tx, tenant, key)?.ok_or("USAGE_ENTRY_MISSING")?;
        tx.commit().map_err(sql)?;
        Ok(out)
    }

    /// Per-department chargeback for entries created in `[from, to)`. A manager or auditor sees only
    /// the departments where they hold that role; a caller with none gets `None`.
    pub fn usage_by_department(
        &self,
        actor: &str,
        tenant: &str,
        from: u64,
        to: u64,
    ) -> Result<Option<Vec<UsageRollup>>> {
        if !digest(actor) || !id(tenant) || from >= to {
            return Err("USAGE_REQUEST_INVALID".into());
        }
        let mut out = Vec::new();
        for d in departments(&self.db, tenant)? {
            if may_view(&role(&self.db, tenant, &d, actor)?) {
                out.push(self.rollup(tenant, &d, None, from, to)?);
            }
        }
        Ok(if out.is_empty() { None } else { Some(out) })
    }

    /// Per-person usage inside one department, for a manager or auditor of that department.
    pub fn usage_by_principal(
        &self,
        actor: &str,
        tenant: &str,
        department: &str,
        from: u64,
        to: u64,
    ) -> Result<Option<Vec<UsageRollup>>> {
        if !digest(actor) || !id(tenant) || !id(department) || from >= to {
            return Err("USAGE_REQUEST_INVALID".into());
        }
        if !may_view(&role(&self.db, tenant, department, actor)?) {
            return Ok(None);
        }
        let mut s = self
            .db
            .prepare(
                "SELECT DISTINCT principal FROM usage_entry
                 WHERE tenant=?1 AND department=?2 AND created_at>=?3 AND created_at<?4
                 ORDER BY principal LIMIT 1001",
            )
            .map_err(sql)?;
        let people: Vec<String> = s
            .query_map(params![tenant, department, from as i64, to as i64], |r| {
                r.get(0)
            })
            .map_err(sql)?
            .collect::<rusqlite::Result<_>>()
            .map_err(sql)?;
        if people.len() > 1000 {
            return Err("USAGE_REPORT_TOO_LARGE".into());
        }
        let mut out = Vec::new();
        for p in people {
            out.push(self.rollup(tenant, department, Some(&p), from, to)?);
        }
        Ok(Some(out))
    }

    /// Organisation total, only for someone who may view every department that has usage.
    pub fn usage_organisation_total(
        &self,
        actor: &str,
        tenant: &str,
        from: u64,
        to: u64,
    ) -> Result<Option<UsageRollup>> {
        if !digest(actor) || !id(tenant) || from >= to {
            return Err("USAGE_REQUEST_INVALID".into());
        }
        let all = departments(&self.db, tenant)?;
        if all.is_empty()
            || !all.iter().all(|d| {
                role(&self.db, tenant, d, actor)
                    .ok()
                    .flatten()
                    .is_some_and(|r| r == Role::Manager.name() || r == Role::Auditor.name())
            })
        {
            return Ok(None);
        }
        let mut total = UsageRollup {
            subject: tenant.to_string(),
            charged_micro: 0,
            held_micro: 0,
            entries: 0,
            overruns: 0,
        };
        for d in all {
            let r = self.rollup(tenant, &d, None, from, to)?;
            total.charged_micro += r.charged_micro;
            total.held_micro += r.held_micro;
            total.entries += r.entries;
            total.overruns += r.overruns;
        }
        Ok(Some(total))
    }

    fn rollup(
        &self,
        tenant: &str,
        department: &str,
        principal: Option<&str>,
        from: u64,
        to: u64,
    ) -> Result<UsageRollup> {
        let (charged, held, entries, overruns): (i64, i64, i64, i64) = self
            .db
            .query_row(
                "SELECT
                   COALESCE(SUM(CASE state WHEN 'settled' THEN charged ELSE 0 END),0),
                   COALESCE(SUM(CASE state WHEN 'held' THEN reserved ELSE 0 END),0),
                   COUNT(*),
                   COALESCE(SUM(overrun),0)
                 FROM usage_entry WHERE tenant=?1 AND department=?2 AND (?3 IS NULL OR principal=?3)
                 AND created_at>=?4 AND created_at<?5",
                params![tenant, department, principal, from as i64, to as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .map_err(sql)?;
        Ok(UsageRollup {
            subject: principal.unwrap_or(department).to_string(),
            charged_micro: charged as u64,
            held_micro: held as u64,
            entries: entries as u64,
            overruns: overruns as u64,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const T: &str = "org-a";
    fn p(c: char) -> String {
        c.to_string().repeat(64)
    }

    struct W {
        db: DispatchStore,
        boss: String,
        alice: String,
        bob: String,
    }

    fn world() -> W {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let (boss, alice, bob) = (p('1'), p('a'), p('b'));
        db.provision(T, "risk", &boss, Role::Manager).unwrap();
        db.provision(T, "ops", &boss, Role::Manager).unwrap();
        db.provision(T, "risk", &alice, Role::Operator).unwrap();
        db.provision(T, "risk", &bob, Role::Operator).unwrap();
        W {
            db,
            boss,
            alice,
            bob,
        }
    }

    fn req<'a>(who: &'a str, key: &'a str, amount: u64) -> UsageRequest<'a> {
        UsageRequest {
            tenant: T,
            department: "risk",
            principal: who,
            task: "task-1",
            key,
            amount_micro: amount,
        }
    }

    #[test]
    fn dollars_round_up_and_junk_is_refused() {
        assert_eq!(usd_to_micro(0.0).unwrap(), 0);
        assert_eq!(usd_to_micro(1.0).unwrap(), 1_000_000);
        assert_eq!(usd_to_micro(0.0000011).unwrap(), 2, "never rounds down");
        for bad in [f64::NAN, f64::INFINITY, -0.01, 1e30] {
            assert!(usd_to_micro(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reservation_must_fit_under_every_level() {
        let mut w = world();
        let (boss, alice, bob) = (w.boss.clone(), w.alice.clone(), w.bob.clone());
        w.db.set_usage_limit(&boss, T, UsageScope::Tenant, Some(1000))
            .unwrap();
        w.db.set_usage_limit(&boss, T, UsageScope::Department("risk"), Some(600))
            .unwrap();
        w.db.set_usage_limit(
            &boss,
            T,
            UsageScope::Principal {
                department: "risk",
                principal: &alice,
            },
            Some(400),
        )
        .unwrap();
        let r = |w: &mut W, who: &str, key: &str, amt| {
            let rq = req(who, key, amt);
            w.db.reserve_usage(&rq, 10)
        };
        assert!(r(&mut w, &alice, "k1", 300).is_ok());
        // person limit: 300 + 200 > 400
        assert_eq!(
            r(&mut w, &alice, "k2", 200).unwrap_err(),
            "USAGE_BUDGET_EXCEEDED:principal"
        );
        // bob has no personal limit but the department's 600 is shared: 300 + 400 > 600
        assert_eq!(
            r(&mut w, &bob, "k3", 400).unwrap_err(),
            "USAGE_BUDGET_EXCEEDED:department"
        );
        assert!(r(&mut w, &bob, "k4", 300).is_ok());
        // a refused request holds nothing
        assert_eq!(
            w.db.usage_organisation_total(&boss, T, 0, 100)
                .unwrap()
                .unwrap()
                .held_micro,
            600
        );
    }

    #[test]
    fn tenant_limit_is_shared_across_departments() {
        let mut w = world();
        let (boss, alice) = (w.boss.clone(), w.alice.clone());
        w.db.provision(T, "ops", &p('c'), Role::Operator).unwrap();
        w.db.set_usage_limit(&boss, T, UsageScope::Tenant, Some(500))
            .unwrap();
        let rq = req(&alice, "k1", 400);
        w.db.reserve_usage(&rq, 1).unwrap();
        let other = UsageRequest {
            department: "ops",
            principal: &p('c'),
            ..req(&alice, "k2", 200)
        };
        assert_eq!(
            w.db.reserve_usage(&other, 1).unwrap_err(),
            "USAGE_BUDGET_EXCEEDED:tenant"
        );
    }

    #[test]
    fn settlement_replaces_the_hold_and_release_returns_it() {
        let mut w = world();
        let (boss, alice) = (w.boss.clone(), w.alice.clone());
        w.db.set_usage_limit(&boss, T, UsageScope::Department("risk"), Some(1000))
            .unwrap();
        let rq = req(&alice, "k1", 800);
        w.db.reserve_usage(&rq, 1).unwrap();
        let rq2 = req(&alice, "k2", 300);
        assert!(
            w.db.reserve_usage(&rq2, 1).is_err(),
            "800 held + 300 > 1000"
        );
        // the real cost was lower, so the headroom comes back
        let e = w.db.settle_usage(T, "k1", 200, 2).unwrap();
        assert_eq!(
            (e.state.as_str(), e.charged_micro, e.overrun),
            ("settled", Some(200), false)
        );
        assert!(w.db.reserve_usage(&rq2, 3).is_ok());
        // an unused hold is released
        w.db.release_usage(T, "k2", 4).unwrap();
        let big = req(&alice, "k3", 800);
        assert!(w.db.reserve_usage(&big, 5).is_ok());
    }

    #[test]
    fn overrun_is_accepted_flagged_and_counted_against_later_requests() {
        let mut w = world();
        let (boss, alice) = (w.boss.clone(), w.alice.clone());
        w.db.set_usage_limit(&boss, T, UsageScope::Department("risk"), Some(500))
            .unwrap();
        let rq = req(&alice, "k1", 100);
        w.db.reserve_usage(&rq, 1).unwrap();
        let e = w.db.settle_usage(T, "k1", 450, 2).unwrap();
        assert!(e.overrun);
        let later = req(&alice, "k2", 100);
        assert_eq!(
            w.db.reserve_usage(&later, 3).unwrap_err(),
            "USAGE_BUDGET_EXCEEDED:department"
        );
        let by_dept = w.db.usage_by_department(&boss, T, 0, 100).unwrap().unwrap();
        let risk = by_dept.iter().find(|r| r.subject == "risk").unwrap();
        assert_eq!((risk.charged_micro, risk.overruns), (450, 1));
    }

    #[test]
    fn every_step_is_idempotent_and_terminal_states_never_change() {
        let mut w = world();
        let alice = w.alice.clone();
        let rq = req(&alice, "k1", 100);
        let (first, replay) = w.db.reserve_usage(&rq, 1).unwrap();
        assert!(!replay);
        let (again, replay) = w.db.reserve_usage(&rq, 99).unwrap();
        assert!(replay);
        assert_eq!(first, again);
        let different = req(&alice, "k1", 101);
        assert_eq!(
            w.db.reserve_usage(&different, 1).unwrap_err(),
            "USAGE_IDEMPOTENCY_CONFLICT"
        );
        w.db.settle_usage(T, "k1", 90, 2).unwrap();
        assert_eq!(
            w.db.settle_usage(T, "k1", 90, 3).unwrap().charged_micro,
            Some(90)
        );
        assert_eq!(
            w.db.settle_usage(T, "k1", 91, 3).unwrap_err(),
            "USAGE_STATE_CONFLICT"
        );
        assert_eq!(
            w.db.release_usage(T, "k1", 3).unwrap_err(),
            "USAGE_STATE_CONFLICT"
        );
        assert_eq!(
            w.db.settle_usage(T, "missing", 1, 1).unwrap_err(),
            "USAGE_NOT_FOUND"
        );
        // raw tampering is refused by the database itself
        let t = |s: &str| w.db.db.execute(s, []).is_err();
        assert!(t("DELETE FROM usage_entry"));
        assert!(t("UPDATE usage_entry SET charged=0"));
        assert!(t("UPDATE usage_entry SET state='held'"));
        assert!(t("UPDATE usage_entry SET reserved=0"));
    }

    #[test]
    fn only_members_may_be_charged_and_only_the_right_managers_set_limits() {
        let mut w = world();
        let (boss, alice) = (w.boss.clone(), w.alice.clone());
        let stranger = UsageRequest {
            principal: &p('9'),
            ..req(&alice, "k1", 1)
        };
        assert_eq!(
            w.db.reserve_usage(&stranger, 1).unwrap_err(),
            "USAGE_PRINCIPAL_NOT_A_MEMBER"
        );
        // a disabled member cannot be charged either
        w.db.disable(T, "risk", &w.bob.clone()).unwrap();
        let gone = UsageRequest {
            principal: &p('b'),
            ..req(&alice, "k2", 1)
        };
        assert!(w.db.reserve_usage(&gone, 1).is_err());
        // an operator cannot set limits; a manager of another department cannot either
        assert_eq!(
            w.db.set_usage_limit(&alice, T, UsageScope::Department("risk"), Some(1))
                .unwrap_err(),
            "USAGE_MANAGER_ROLE_DENIED"
        );
        w.db.provision(T, "sales", &p('5'), Role::Manager).unwrap();
        assert!(w
            .db
            .set_usage_limit(&p('5'), T, UsageScope::Department("risk"), Some(1))
            .is_err());
        // the organisation limit needs a manager of every department (now including sales)
        assert!(w
            .db
            .set_usage_limit(&boss, T, UsageScope::Tenant, Some(1))
            .is_err());
        assert!(w
            .db
            .set_usage_limit(&boss, "other-org", UsageScope::Tenant, Some(1))
            .is_err());
        // clearing a limit works
        w.db.set_usage_limit(&boss, T, UsageScope::Department("risk"), Some(10))
            .unwrap();
        w.db.set_usage_limit(&boss, T, UsageScope::Department("risk"), None)
            .unwrap();
        assert!(w.db.reserve_usage(&req(&alice, "k9", 1_000_000), 1).is_ok());
    }

    #[test]
    fn reports_are_scoped_to_what_the_viewer_may_see_and_respect_the_window() {
        let mut w = world();
        let (boss, alice, bob) = (w.boss.clone(), w.alice.clone(), w.bob.clone());
        w.db.provision(T, "ops", &p('c'), Role::Operator).unwrap();
        for (who, key, at, amt, charge) in [
            (&alice, "a1", 10u64, 100u64, 90u64),
            (&alice, "a2", 20, 50, 50),
            (&bob, "b1", 20, 70, 70),
            (&alice, "late", 500, 5, 5),
        ] {
            let rq = req(who, key, amt);
            w.db.reserve_usage(&rq, at).unwrap();
            w.db.settle_usage(T, key, charge, at).unwrap();
        }
        let ops = UsageRequest {
            department: "ops",
            principal: &p('c'),
            ..req(&alice, "o1", 30)
        };
        w.db.reserve_usage(&ops, 30).unwrap();
        let by = w.db.usage_by_department(&boss, T, 0, 100).unwrap().unwrap();
        let get = |s: &str| by.iter().find(|r| r.subject == s).cloned().unwrap();
        assert_eq!(
            (get("risk").charged_micro, get("risk").entries),
            (210, 3),
            "window excludes 'late'"
        );
        assert_eq!((get("ops").held_micro, get("ops").charged_micro), (30, 0));
        let people =
            w.db.usage_by_principal(&boss, T, "risk", 0, 100)
                .unwrap()
                .unwrap();
        assert_eq!(
            people.iter().map(|r| r.charged_micro).collect::<Vec<_>>(),
            vec![140, 70]
        );
        assert_eq!(
            w.db.usage_organisation_total(&boss, T, 0, 100)
                .unwrap()
                .unwrap()
                .charged_micro,
            210
        );
        // an operator sees nothing; an auditor of risk only sees risk and gets no organisation total
        assert!(w
            .db
            .usage_by_department(&alice, T, 0, 100)
            .unwrap()
            .is_none());
        assert!(w
            .db
            .usage_by_principal(&alice, T, "risk", 0, 100)
            .unwrap()
            .is_none());
        w.db.provision(T, "risk", &p('d'), Role::Auditor).unwrap();
        let seen =
            w.db.usage_by_department(&p('d'), T, 0, 100)
                .unwrap()
                .unwrap();
        assert_eq!(seen.len(), 1);
        assert!(w
            .db
            .usage_organisation_total(&p('d'), T, 0, 100)
            .unwrap()
            .is_none());
        // a foreign tenant's manager sees nothing of this tenant
        w.db.provision("org-b", "risk", &p('9'), Role::Manager)
            .unwrap();
        assert!(w
            .db
            .usage_by_department(&p('9'), T, 0, 100)
            .unwrap()
            .is_none());
        assert!(w.db.usage_by_department(&boss, T, 5, 5).is_err());
    }
}
