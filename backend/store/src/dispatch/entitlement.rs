//! Per-group invocation entitlement for published missions.
//!
//! Publication says a mission revision exists; entitlement says *who may ask for it to run*. A mission
//! with no entitlement rows is open to the department's operators and supervisors (the existing role
//! gate in admission). Once a manager entitles at least one group, only members of an entitled group
//! may request it, and the same check is repeated when a consumer asks whether an approved admission
//! is still ready, so removing someone from the group or removing the entitlement stops a queued run.
//! Entitlement never grants a role: the requester must still be an enabled operator or supervisor.
use super::{digest, id, sql, DispatchStore, Result, Role};
use rusqlite::{params, Connection};

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mission_entitlement(
           tenant TEXT NOT NULL, department TEXT NOT NULL, mission TEXT NOT NULL, group_id TEXT NOT NULL,
           PRIMARY KEY(tenant,department,mission,group_id),
           FOREIGN KEY(tenant,group_id) REFERENCES idp_group(tenant,group_id));",
    )
    .map_err(sql)
}

/// True when the mission is unrestricted, or `principal` belongs to an entitled group.
pub(super) fn entitled(
    db: &Connection,
    tenant: &str,
    department: &str,
    mission: &str,
    principal: &str,
) -> Result<bool> {
    db.query_row(
        "SELECT
           NOT EXISTS(SELECT 1 FROM mission_entitlement WHERE tenant=?1 AND department=?2 AND mission=?3)
           OR EXISTS(SELECT 1 FROM mission_entitlement e
                     JOIN group_member g ON g.tenant=e.tenant AND g.group_id=e.group_id
                     WHERE e.tenant=?1 AND e.department=?2 AND e.mission=?3 AND g.principal=?4)",
        params![tenant, department, mission, principal],
        |r| r.get(0),
    )
    .map_err(sql)
}

impl DispatchStore {
    /// Manager-of-the-department gated. `allow` adds or removes one group's entitlement.
    pub fn entitle_mission(
        &mut self,
        actor: &str,
        tenant: &str,
        department: &str,
        mission: &str,
        group: &str,
        allow: bool,
    ) -> Result<()> {
        if !digest(actor) || ![tenant, department, mission, group].iter().all(|v| id(v)) {
            return Err("ENTITLEMENT_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        let role: Option<String> = super::missions::role(&tx, tenant, department, actor)?;
        if role.as_deref() != Some(Role::Manager.name()) {
            return Err("ENTITLEMENT_MANAGER_ROLE_DENIED".into());
        }
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM mission_revision WHERE tenant=?1 AND department=?2 AND mission=?3)",
                params![tenant, department, mission],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if !exists {
            return Err("ENTITLEMENT_MISSION_NOT_FOUND".into());
        }
        if allow {
            let group_ok: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM idp_group WHERE tenant=?1 AND group_id=?2)",
                    params![tenant, group],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            if !group_ok {
                return Err("GROUP_NOT_FOUND".into());
            }
            tx.execute(
                "INSERT OR IGNORE INTO mission_entitlement(tenant,department,mission,group_id) VALUES(?1,?2,?3,?4)",
                params![tenant, department, mission, group],
            )
            .map_err(sql)?;
        } else {
            tx.execute(
                "DELETE FROM mission_entitlement WHERE tenant=?1 AND department=?2 AND mission=?3 AND group_id=?4",
                params![tenant, department, mission, group],
            )
            .map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    /// Groups entitled to invoke a mission; manager-only.
    pub fn mission_entitlements(
        &self,
        actor: &str,
        tenant: &str,
        department: &str,
        mission: &str,
    ) -> Result<Option<Vec<String>>> {
        if !digest(actor) || ![tenant, department, mission].iter().all(|v| id(v)) {
            return Err("ENTITLEMENT_REQUEST_INVALID".into());
        }
        let role = super::missions::role(&self.db, tenant, department, actor)?;
        if role.as_deref() != Some(Role::Manager.name()) {
            return Ok(None);
        }
        let mut s = self
            .db
            .prepare(
                "SELECT group_id FROM mission_entitlement WHERE tenant=?1 AND department=?2 AND mission=?3 ORDER BY group_id",
            )
            .map_err(sql)?;
        let rows = s
            .query_map(params![tenant, department, mission], |r| r.get(0))
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<_>>().map(Some).map_err(sql)
    }
}
