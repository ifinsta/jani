//! Data residency and retention settings per organisation.
//!
//! Two small, enforceable facts about a tenant:
//! * **Region** (`eu`, `us-east`, …): where this tenant's work may be stored and processed. It is
//!   enforced in three places: the store itself must be attested to that region before new work is
//!   proposed, admitted or queued for the tenant, and the fleet only hands a tenant's jobs to hosts
//!   registered in that region.
//! * **Retention** (days): how long dispatch audit events are kept. Nothing is ever deleted unless a
//!   retention period is set; deletion itself lives in [`super::audit`], which honours legal holds and
//!   writes erasure evidence.
//!
//! What this does *not* do: verify geography. A region is a label an operator attests when starting the
//! store (`attest_store_region`) and registers on each host. Nothing here proves that a machine is
//! where its label says, and nothing governs backups, replicas or provider-side copies. A tenant with
//! no region set is unconstrained, which is the pre-existing behaviour.
//!
//! Settings are changed only by someone who manages *every* department of the tenant, and every change
//! is written to an append-only log.
use super::{digest, id, sql, DispatchStore, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

pub const MAX_RETENTION_DAYS: u32 = 3650;

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS tenant_policy(
           tenant TEXT PRIMARY KEY, region TEXT, retention_days INTEGER
             CHECK(retention_days IS NULL OR retention_days BETWEEN 1 AND 3650));
         CREATE TABLE IF NOT EXISTS store_region(
           slot INTEGER PRIMARY KEY CHECK(slot=1), region TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS tenant_policy_log(
           seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, actor TEXT NOT NULL,
           tenant TEXT NOT NULL, field TEXT NOT NULL, old TEXT, new TEXT);
         CREATE TRIGGER IF NOT EXISTS tenant_policy_log_no_update BEFORE UPDATE ON tenant_policy_log
           BEGIN SELECT RAISE(ABORT,'policy log is append-only'); END;
         CREATE TRIGGER IF NOT EXISTS tenant_policy_log_no_delete BEFORE DELETE ON tenant_policy_log
           BEGIN SELECT RAISE(ABORT,'policy log is append-only'); END;",
    )
    .map_err(sql)
}

/// One recorded change to a tenant setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyChange {
    pub at: u64,
    pub actor: String,
    pub field: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantSettings {
    pub region: Option<String>,
    pub retention_days: Option<u32>,
    /// What the store itself was attested to, for comparison.
    pub store_region: Option<String>,
    /// True when the tenant has a region and the store is not attested to the same one.
    pub residency_mismatch: bool,
}

pub(super) fn tenant_region(db: &Connection, tenant: &str) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT region FROM tenant_policy WHERE tenant=?1",
            [tenant],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(sql)?
        .flatten())
}

pub(super) fn retention_days(db: &Connection, tenant: &str) -> Result<Option<u32>> {
    Ok(db
        .query_row(
            "SELECT retention_days FROM tenant_policy WHERE tenant=?1",
            [tenant],
            |r| r.get::<_, Option<u32>>(0),
        )
        .optional()
        .map_err(sql)?
        .flatten())
}

fn store_region_of(db: &Connection) -> Result<Option<String>> {
    db.query_row("SELECT region FROM store_region WHERE slot=1", [], |r| {
        r.get(0)
    })
    .optional()
    .map_err(sql)
}

/// Refuses work for a tenant whose region this store is not attested to. No region set: allowed.
pub(super) fn require_resident(db: &Connection, tenant: &str) -> Result<()> {
    match tenant_region(db, tenant)? {
        None => Ok(()),
        Some(region) if store_region_of(db)?.as_deref() == Some(region.as_str()) => Ok(()),
        Some(_) => Err("RESIDENCY_MISMATCH".into()),
    }
}

/// True if `actor` is an enabled manager of every department the tenant has (and at least one).
pub(super) fn is_org_admin(db: &Connection, tenant: &str, actor: &str) -> Result<bool> {
    let (total, mine): (i64, i64) = db
        .query_row(
            "SELECT COUNT(DISTINCT department),
               COUNT(DISTINCT CASE WHEN principal=?2 AND role='manager' AND enabled=1 THEN department END)
             FROM member WHERE tenant=?1",
            params![tenant, actor],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sql)?;
    Ok(total > 0 && total == mine)
}

fn log(
    db: &Connection,
    at: u64,
    actor: &str,
    tenant: &str,
    field: &str,
    old: Option<String>,
    new: Option<String>,
) -> Result<()> {
    db.execute(
        "INSERT INTO tenant_policy_log(at,actor,tenant,field,old,new) VALUES(?1,?2,?3,?4,?5,?6)",
        params![at as i64, actor, tenant, field, old, new],
    )
    .map_err(sql)?;
    Ok(())
}

fn valid_region(r: &str) -> bool {
    id(r) && r.len() <= 64
}

impl DispatchStore {
    /// Operator attestation of where this store runs. It is a label, not a measurement. Changing it
    /// is logged, and tenants bound to another region are refused new work until it matches again.
    pub fn attest_store_region(&mut self, region: &str, now: u64) -> Result<()> {
        if !valid_region(region) {
            return Err("RESIDENCY_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let old = store_region_of(&tx)?;
        tx.execute(
            "INSERT INTO store_region(slot,region) VALUES(1,?1)
             ON CONFLICT(slot) DO UPDATE SET region=excluded.region",
            [region],
        )
        .map_err(sql)?;
        log(
            &tx,
            now,
            "operator",
            "",
            "store_region",
            old,
            Some(region.into()),
        )?;
        tx.commit().map_err(sql)
    }

    /// Sets or clears (`None`) the tenant's region. Org-admin only.
    pub fn set_tenant_region(
        &mut self,
        actor: &str,
        tenant: &str,
        region: Option<&str>,
        now: u64,
    ) -> Result<()> {
        if !digest(actor) || !id(tenant) || region.is_some_and(|r| !valid_region(r)) {
            return Err("RESIDENCY_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if !is_org_admin(&tx, tenant, actor)? {
            return Err("RESIDENCY_ADMIN_ROLE_DENIED".into());
        }
        let old = tenant_region(&tx, tenant)?;
        tx.execute(
            "INSERT INTO tenant_policy(tenant,region) VALUES(?1,?2)
             ON CONFLICT(tenant) DO UPDATE SET region=excluded.region",
            params![tenant, region],
        )
        .map_err(sql)?;
        log(
            &tx,
            now,
            actor,
            tenant,
            "region",
            old,
            region.map(str::to_string),
        )?;
        tx.commit().map_err(sql)
    }

    /// Sets or clears (`None`) how many days audit events are kept. Org-admin only. Clearing it means
    /// nothing is purged.
    pub fn set_tenant_retention(
        &mut self,
        actor: &str,
        tenant: &str,
        days: Option<u32>,
        now: u64,
    ) -> Result<()> {
        if !digest(actor)
            || !id(tenant)
            || days.is_some_and(|d| !(1..=MAX_RETENTION_DAYS).contains(&d))
        {
            return Err("RESIDENCY_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if !is_org_admin(&tx, tenant, actor)? {
            return Err("RESIDENCY_ADMIN_ROLE_DENIED".into());
        }
        let old = retention_days(&tx, tenant)?;
        tx.execute(
            "INSERT INTO tenant_policy(tenant,retention_days) VALUES(?1,?2)
             ON CONFLICT(tenant) DO UPDATE SET retention_days=excluded.retention_days",
            params![tenant, days],
        )
        .map_err(sql)?;
        log(
            &tx,
            now,
            actor,
            tenant,
            "retention_days",
            old.map(|v| v.to_string()),
            days.map(|v| v.to_string()),
        )?;
        tx.commit().map_err(sql)
    }

    /// Settings visible to anyone with an enabled membership in the tenant.
    pub fn tenant_settings(&self, actor: &str, tenant: &str) -> Result<Option<TenantSettings>> {
        if !digest(actor) || !id(tenant) {
            return Err("RESIDENCY_REQUEST_INVALID".into());
        }
        let member: bool = self
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM member WHERE tenant=?1 AND principal=?2 AND enabled=1)",
                params![tenant, actor],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if !member {
            return Ok(None);
        }
        let region = tenant_region(&self.db, tenant)?;
        let store = store_region_of(&self.db)?;
        Ok(Some(TenantSettings {
            residency_mismatch: region.is_some() && region != store,
            region,
            retention_days: retention_days(&self.db, tenant)?,
            store_region: store,
        }))
    }

    /// Change history, org-admin only, oldest first, bounded.
    pub fn tenant_policy_history(
        &self,
        actor: &str,
        tenant: &str,
    ) -> Result<Option<Vec<PolicyChange>>> {
        if !digest(actor) || !id(tenant) {
            return Err("RESIDENCY_REQUEST_INVALID".into());
        }
        if !is_org_admin(&self.db, tenant, actor)? {
            return Ok(None);
        }
        let mut s = self
            .db
            .prepare(
                "SELECT at,actor,field,old,new FROM tenant_policy_log WHERE tenant=?1 ORDER BY seq LIMIT 500",
            )
            .map_err(sql)?;
        let rows = s
            .query_map([tenant], |r| {
                Ok(PolicyChange {
                    at: r.get::<_, i64>(0)? as u64,
                    actor: r.get(1)?,
                    field: r.get(2)?,
                    old: r.get(3)?,
                    new: r.get(4)?,
                })
            })
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map(Some)
            .map_err(sql)
    }

    /// The role check the settings functions rely on, exposed for callers that gate UI on it.
    pub fn is_org_admin(&self, actor: &str, tenant: &str) -> Result<bool> {
        if !digest(actor) || !id(tenant) {
            return Err("RESIDENCY_REQUEST_INVALID".into());
        }
        is_org_admin(&self.db, tenant, actor)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Role;
    use super::*;
    use std::path::Path;

    const T: &str = "org-a";
    fn p(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn world() -> (DispatchStore, String) {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let boss = p('1');
        db.provision(T, "risk", &boss, Role::Manager).unwrap();
        db.provision(T, "ops", &boss, Role::Manager).unwrap();
        db.provision(T, "risk", &p('2'), Role::Operator).unwrap();
        (db, boss)
    }

    #[test]
    fn only_a_manager_of_every_department_may_change_settings() {
        let (mut db, boss) = world();
        // a manager of one department only
        db.provision(T, "sales", &p('5'), Role::Manager).unwrap();
        assert_eq!(
            db.set_tenant_region(&boss, T, Some("eu"), 1).unwrap_err(),
            "RESIDENCY_ADMIN_ROLE_DENIED",
            "sales now exists and boss does not manage it"
        );
        db.provision(T, "sales", &boss, Role::Manager).unwrap();
        db.set_tenant_region(&boss, T, Some("eu"), 1).unwrap();
        for who in [p('2'), p('5'), p('9')] {
            assert!(db.set_tenant_retention(&who, T, Some(30), 1).is_err());
        }
        db.set_tenant_retention(&boss, T, Some(30), 2).unwrap();
        // a foreign tenant's admin has no authority here
        db.provision("org-b", "x", &p('9'), Role::Manager).unwrap();
        assert!(db.set_tenant_region(&p('9'), T, None, 3).is_err());
        assert!(db.is_org_admin(&boss, T).unwrap());
        assert!(!db.is_org_admin(&p('5'), T).unwrap());
        // a disabled manager is not an admin
        db.disable(T, "sales", &boss).unwrap();
        assert!(!db.is_org_admin(&boss, T).unwrap());
    }

    #[test]
    fn input_is_validated_and_changes_are_logged() {
        let (mut db, boss) = world();
        for bad in ["", "a b", "eu/../x", &"x".repeat(65)] {
            assert!(
                db.set_tenant_region(&boss, T, Some(bad), 1).is_err(),
                "{bad:?}"
            );
        }
        for bad in [0u32, MAX_RETENTION_DAYS + 1] {
            assert!(db.set_tenant_retention(&boss, T, Some(bad), 1).is_err());
        }
        db.set_tenant_region(&boss, T, Some("eu"), 10).unwrap();
        db.set_tenant_region(&boss, T, Some("us-east"), 20).unwrap();
        db.set_tenant_retention(&boss, T, Some(90), 30).unwrap();
        db.set_tenant_retention(&boss, T, None, 40).unwrap();
        let h = db.tenant_policy_history(&boss, T).unwrap().unwrap();
        assert_eq!(h.len(), 4);
        assert_eq!(
            h[1],
            PolicyChange {
                at: 20,
                actor: boss.clone(),
                field: "region".into(),
                old: Some("eu".into()),
                new: Some("us-east".into())
            }
        );
        assert_eq!(h[3].new, None);
        assert!(db.tenant_policy_history(&p('2'), T).unwrap().is_none());
        assert!(db.db.execute("DELETE FROM tenant_policy_log", []).is_err());
        assert!(db
            .db
            .execute("UPDATE tenant_policy_log SET new='x'", [])
            .is_err());
    }

    #[test]
    fn settings_are_visible_to_members_only() {
        let (mut db, boss) = world();
        db.set_tenant_region(&boss, T, Some("eu"), 1).unwrap();
        let s = db.tenant_settings(&p('2'), T).unwrap().unwrap();
        assert_eq!(s.region.as_deref(), Some("eu"));
        assert!(
            s.residency_mismatch,
            "the store has not been attested to eu"
        );
        assert!(db.tenant_settings(&p('9'), T).unwrap().is_none());
        db.attest_store_region("eu", 2).unwrap();
        assert!(
            !db.tenant_settings(&p('2'), T)
                .unwrap()
                .unwrap()
                .residency_mismatch
        );
        assert!(db.attest_store_region("bad region", 3).is_err());
    }

    #[test]
    fn work_is_refused_while_the_store_is_not_in_the_tenants_region() {
        let (mut db, boss) = world();
        // no region set: unconstrained, as before
        assert!(require_resident(&db.db, T).is_ok());
        db.set_tenant_region(&boss, T, Some("eu"), 1).unwrap();
        assert_eq!(
            require_resident(&db.db, T).unwrap_err(),
            "RESIDENCY_MISMATCH"
        );
        db.attest_store_region("us-east", 2).unwrap();
        assert_eq!(
            require_resident(&db.db, T).unwrap_err(),
            "RESIDENCY_MISMATCH"
        );
        db.attest_store_region("eu", 3).unwrap();
        assert!(require_resident(&db.db, T).is_ok());
        // clearing the region lifts the constraint
        db.set_tenant_region(&boss, T, None, 4).unwrap();
        db.attest_store_region("us-east", 5).unwrap();
        assert!(require_resident(&db.db, T).is_ok());
        // another tenant is never affected by this one's region
        assert!(require_resident(&db.db, "org-b").is_ok());
    }
}
