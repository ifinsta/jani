//! Non-executable registry of immutable, scoped mission contract references.
//! Publishing a reference is not verification of the contract or execution authority.
use super::{digest, id, sql, DispatchStore, Result, Role};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

#[derive(Clone, Debug)]
pub struct MissionDraft<'a> {
    pub tenant: &'a str,
    pub department: &'a str,
    pub mission: &'a str,
    pub revision: u32,
    pub contract_digest: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionRevision {
    pub mission: String,
    pub revision: u32,
    pub contract_digest: String,
    pub state: String,
}

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mission_revision(
          tenant TEXT NOT NULL, department TEXT NOT NULL, mission TEXT NOT NULL,
          revision INTEGER NOT NULL, contract_digest TEXT NOT NULL, owner TEXT NOT NULL,
          reviewer TEXT, state TEXT NOT NULL CHECK(state IN ('draft','published','retired')),
          PRIMARY KEY(tenant,department,mission,revision));
         CREATE INDEX IF NOT EXISTS mission_scope ON mission_revision(tenant,department,state,mission,revision);
         CREATE TABLE IF NOT EXISTS mission_history(
           sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, department TEXT NOT NULL,
           mission TEXT NOT NULL, revision INTEGER NOT NULL, contract_digest TEXT NOT NULL,
           actor TEXT NOT NULL, action TEXT NOT NULL, recorded_at INTEGER NOT NULL);",
    ).map_err(sql)
}

fn role(
    db: &Connection,
    tenant: &str,
    department: &str,
    principal: &str,
) -> Result<Option<String>> {
    db.query_row(
        "SELECT role FROM member WHERE tenant=?1 AND department=?2 AND principal=?3 AND enabled=1",
        params![tenant, department, principal],
        |row| row.get(0),
    )
    .optional()
    .map_err(sql)
}

fn valid(draft: &MissionDraft<'_>) -> bool {
    id(draft.tenant)
        && id(draft.department)
        && id(draft.mission)
        && draft.revision > 0
        && digest(draft.contract_digest)
}

fn record(db: &Connection, actor: &str, draft: &MissionDraft<'_>, action: &str) -> Result<()> {
    db.execute(
        "INSERT INTO mission_history(tenant,department,mission,revision,contract_digest,actor,action,recorded_at)
         VALUES(?1,?2,?3,?4,?5,?6,?7,unixepoch())",
        params![draft.tenant,draft.department,draft.mission,draft.revision,draft.contract_digest,actor,action],
    ).map_err(sql)?;
    Ok(())
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MissionHistory {
    pub sequence: u64,
    pub mission: String,
    pub revision: u32,
    pub contract_digest: String,
    pub actor: String,
    pub action: String,
    pub recorded_at: u64,
}

impl DispatchStore {
    /// Latest revision per mission, restricted to the owner or an enrolled reviewer.
    pub fn mission_admin_list(
        &mut self,
        actor: &str,
        tenant: &str,
        department: &str,
        after: &str,
        limit: u32,
    ) -> Result<Option<Vec<MissionRevision>>> {
        if !digest(actor)
            || !id(tenant)
            || !id(department)
            || (!after.is_empty() && !id(after))
            || !(1..=100).contains(&limit)
        {
            return Err("invalid mission administration query".into());
        }
        let tx = self.db.transaction().map_err(sql)?;
        let current = role(&tx, tenant, department, actor)?;
        let reviewer = current.as_deref() == Some(Role::Reviewer.name());
        if !reviewer && current.as_deref() != Some(Role::Manager.name()) {
            return Ok(None);
        }
        let rows =
            {
                let mut stmt = tx.prepare(
                "SELECT m.mission,m.revision,m.contract_digest,m.state FROM mission_revision m
                 WHERE m.tenant=?1 AND m.department=?2 AND m.mission>?3
                 AND (?4 OR m.owner=?5)
                 AND m.revision=(SELECT MAX(n.revision) FROM mission_revision n
                    WHERE n.tenant=m.tenant AND n.department=m.department AND n.mission=m.mission)
                 ORDER BY m.mission LIMIT ?6"
            ).map_err(sql)?;
                let mapped = stmt
                    .query_map(
                        params![tenant, department, after, reviewer, actor, limit],
                        |r| {
                            Ok(MissionRevision {
                                mission: r.get(0)?,
                                revision: r.get(1)?,
                                contract_digest: r.get(2)?,
                                state: r.get(3)?,
                            })
                        },
                    )
                    .map_err(sql)?;
                mapped.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?
            };
        tx.commit().map_err(sql)?;
        Ok(Some(rows))
    }

    /// Auditor-only mission transition records. No contract body or secret is stored.
    pub fn mission_history(
        &mut self,
        actor: &str,
        tenant: &str,
        department: &str,
        after: u64,
        limit: u32,
    ) -> Result<Option<Vec<MissionHistory>>> {
        if !digest(actor)
            || !id(tenant)
            || !id(department)
            || after > i64::MAX as u64
            || !(1..=100).contains(&limit)
        {
            return Err("invalid mission history query".into());
        }
        let tx = self.db.transaction().map_err(sql)?;
        if role(&tx, tenant, department, actor)?.as_deref() != Some(Role::Auditor.name()) {
            return Ok(None);
        }
        let rows = {
            let mut stmt=tx.prepare("SELECT sequence,mission,revision,contract_digest,actor,action,recorded_at
              FROM mission_history WHERE tenant=?1 AND department=?2 AND sequence>?3 ORDER BY sequence LIMIT ?4").map_err(sql)?;
            let mapped = stmt
                .query_map(params![tenant, department, after, limit], |r| {
                    Ok(MissionHistory {
                        sequence: r.get(0)?,
                        mission: r.get(1)?,
                        revision: r.get(2)?,
                        contract_digest: r.get(3)?,
                        actor: r.get(4)?,
                        action: r.get(5)?,
                        recorded_at: r.get(6)?,
                    })
                })
                .map_err(sql)?;
            mapped.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?
        };
        tx.commit().map_err(sql)?;
        Ok(Some(rows))
    }

    /// Only a currently enrolled manager can register an immutable digest.
    /// This intentionally stores no executable command, credential or contract body.
    pub fn draft_mission(&mut self, actor: &str, draft: &MissionDraft<'_>) -> Result<()> {
        if !digest(actor) || !valid(draft) {
            return Err("invalid mission revision".into());
        }
        let tx = self.tx()?;
        if role(&tx, draft.tenant, draft.department, actor)?.as_deref()
            != Some(Role::Manager.name())
        {
            return Err("mission owner role denied".into());
        }
        let max: u32 = tx
            .query_row(
                "SELECT COALESCE(MAX(revision),0) FROM mission_revision
             WHERE tenant=?1 AND department=?2 AND mission=?3",
                params![draft.tenant, draft.department, draft.mission],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if max > 0 {
            let owner: String = tx.query_row(
                "SELECT owner FROM mission_revision WHERE tenant=?1 AND department=?2 AND mission=?3 AND revision=?4",
                params![draft.tenant,draft.department,draft.mission,max], |r| r.get(0),
            ).map_err(sql)?;
            if owner != actor {
                return Err("mission ownership transfer requires a separate workflow".into());
            }
        }
        if max.checked_add(1) != Some(draft.revision) {
            return Err("mission revisions must be consecutive and immutable".into());
        }
        tx.execute(
            "INSERT INTO mission_revision(tenant,department,mission,revision,contract_digest,owner,state)
             VALUES(?1,?2,?3,?4,?5,?6,'draft')",
            params![draft.tenant, draft.department, draft.mission, draft.revision, draft.contract_digest, actor],
        ).map_err(sql)?;
        record(&tx, actor, draft, "draft")?;
        tx.commit().map_err(sql)
    }

    /// Independent, enabled reviewer publishes only the exact pinned digest.
    /// A newer published revision retires its predecessor atomically.
    pub fn publish_mission(&mut self, actor: &str, draft: &MissionDraft<'_>) -> Result<()> {
        if !digest(actor) || !valid(draft) {
            return Err("invalid mission publication".into());
        }
        let tx = self.tx()?;
        if role(&tx, draft.tenant, draft.department, actor)?.as_deref()
            != Some(Role::Reviewer.name())
        {
            return Err("mission reviewer role denied".into());
        }
        let owner: String = tx
            .query_row(
                "SELECT owner FROM mission_revision WHERE tenant=?1 AND department=?2
             AND mission=?3 AND revision=?4 AND contract_digest=?5 AND state='draft'",
                params![
                    draft.tenant,
                    draft.department,
                    draft.mission,
                    draft.revision,
                    draft.contract_digest
                ],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if owner == actor
            || role(&tx, draft.tenant, draft.department, &owner)?.as_deref()
                != Some(Role::Manager.name())
        {
            return Err("independent active mission owner required".into());
        }
        let newer: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM mission_revision WHERE tenant=?1 AND department=?2
             AND mission=?3 AND revision>?4)",
                params![
                    draft.tenant,
                    draft.department,
                    draft.mission,
                    draft.revision
                ],
                |row| row.get(0),
            )
            .map_err(sql)?;
        if newer {
            return Err("stale mission revision".into());
        }
        let prior: Option<(u32,String)> = tx.query_row(
            "SELECT revision,contract_digest FROM mission_revision WHERE tenant=?1 AND department=?2 AND mission=?3 AND state='published'",
            params![draft.tenant,draft.department,draft.mission], |r| Ok((r.get(0)?,r.get(1)?)),
        ).optional().map_err(sql)?;
        tx.execute(
            "UPDATE mission_revision SET state='retired' WHERE tenant=?1 AND department=?2
             AND mission=?3 AND state='published'",
            params![draft.tenant, draft.department, draft.mission],
        )
        .map_err(sql)?;
        let changed = tx
            .execute(
                "UPDATE mission_revision SET state='published',reviewer=?6
             WHERE tenant=?1 AND department=?2 AND mission=?3 AND revision=?4
             AND contract_digest=?5 AND state='draft'",
                params![
                    draft.tenant,
                    draft.department,
                    draft.mission,
                    draft.revision,
                    draft.contract_digest,
                    actor
                ],
            )
            .map_err(sql)?;
        if changed != 1 {
            return Err("mission publication conflict".into());
        }
        if let Some((revision, contract_digest)) = prior {
            let retired = MissionDraft {
                revision,
                contract_digest: &contract_digest,
                ..draft.clone()
            };
            record(&tx, actor, &retired, "superseded")?;
        }
        record(&tx, actor, draft, "publish")?;
        tx.commit().map_err(sql)
    }

    /// Owner can retire an exact revision; retired revisions cannot be republished.
    pub fn retire_mission(&mut self, actor: &str, draft: &MissionDraft<'_>) -> Result<()> {
        if !digest(actor) || !valid(draft) {
            return Err("invalid mission retirement".into());
        }
        let tx = self.tx()?;
        if role(&tx, draft.tenant, draft.department, actor)?.as_deref()
            != Some(Role::Manager.name())
        {
            return Err("mission owner role denied".into());
        }
        let changed = tx
            .execute(
                "UPDATE mission_revision SET state='retired' WHERE tenant=?1 AND department=?2
             AND mission=?3 AND revision=?4 AND contract_digest=?5 AND owner=?6
             AND state IN ('draft','published')",
                params![
                    draft.tenant,
                    draft.department,
                    draft.mission,
                    draft.revision,
                    draft.contract_digest,
                    actor
                ],
            )
            .map_err(sql)?;
        if changed != 1 {
            return Err("mission retirement denied".into());
        }
        record(&tx, actor, draft, "retire")?;
        tx.commit().map_err(sql)
    }

    /// Only published references are listed, with exact membership checked in
    /// the same transaction. This is not entitlement to invoke any mission.
    pub fn scope_missions(
        &mut self,
        actor: &str,
        tenant: &str,
        department: &str,
        after: &str,
        limit: u32,
    ) -> Result<Option<Vec<MissionRevision>>> {
        if !digest(actor)
            || !id(tenant)
            || !id(department)
            || (!after.is_empty() && !id(after))
            || !(1..=100).contains(&limit)
        {
            return Err("invalid mission query".into());
        }
        let tx = self.db.transaction().map_err(sql)?;
        if role(&tx, tenant, department, actor)?.is_none() {
            return Ok(None);
        }
        let rows =
            {
                let mut stmt = tx.prepare(
                "SELECT m.mission,m.revision,m.contract_digest,m.state FROM mission_revision m
                 JOIN member o ON o.tenant=m.tenant AND o.department=m.department
                   AND o.principal=m.owner AND o.enabled=1 AND o.role='manager'
                 JOIN member r ON r.tenant=m.tenant AND r.department=m.department
                   AND r.principal=m.reviewer AND r.enabled=1 AND r.role='reviewer'
                 WHERE m.tenant=?1 AND m.department=?2 AND m.state='published'
                 AND m.mission>?3 ORDER BY m.mission LIMIT ?4",
            ).map_err(sql)?;
                let mapped = stmt
                    .query_map(params![tenant, department, after, limit], |row| {
                        Ok(MissionRevision {
                            mission: row.get(0)?,
                            revision: row.get(1)?,
                            contract_digest: row.get(2)?,
                            state: row.get(3)?,
                        })
                    })
                    .map_err(sql)?;
                mapped.collect::<rusqlite::Result<Vec<_>>>().map_err(sql)?
            };
        tx.commit().map_err(sql)?;
        Ok(Some(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn exact_revision_independent_review_scope_and_revocation() {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let mut enroll = |department, subject, role| {
            db.enroll_identity(
                "a",
                department,
                ("https://issuer.test", "jani", subject),
                role,
            )
            .unwrap()
        };
        let manager = enroll("risk", "owner", Role::Manager);
        let reviewer = enroll("risk", "reviewer", Role::Reviewer);
        let operator = enroll("risk", "operator", Role::Operator);
        let auditor = enroll("risk", "auditor", Role::Auditor);
        let other_manager = enroll("risk", "other-manager", Role::Manager);
        let foreign = enroll("sales", "foreign-reviewer", Role::Reviewer);
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        let first = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "check",
            revision: 1,
            contract_digest: &digest_a,
        };
        let second = MissionDraft {
            revision: 2,
            contract_digest: &digest_b,
            ..first.clone()
        };
        assert!(db.draft_mission(&operator, &first).is_err());
        assert!(db.draft_mission(&manager, &second).is_err());
        db.draft_mission(&manager, &first).unwrap();
        assert!(db.draft_mission(&other_manager, &second).is_err());
        assert!(db
            .mission_admin_list(&operator, "a", "risk", "", 50)
            .unwrap()
            .is_none());
        assert!(db
            .mission_admin_list(&other_manager, "a", "risk", "", 50)
            .unwrap()
            .unwrap()
            .is_empty());
        assert_eq!(
            db.mission_admin_list(&reviewer, "a", "risk", "", 50)
                .unwrap()
                .unwrap()[0]
                .state,
            "draft"
        );
        assert!(db.draft_mission(&manager, &first).is_err());
        assert!(db.publish_mission(&manager, &first).is_err());
        assert!(db.publish_mission(&foreign, &first).is_err());
        assert!(db
            .scope_missions(&operator, "a", "risk", "", 50)
            .unwrap()
            .unwrap()
            .is_empty());
        db.publish_mission(&reviewer, &first).unwrap();
        assert_eq!(
            db.scope_missions(&operator, "a", "risk", "", 50)
                .unwrap()
                .unwrap()[0]
                .revision,
            1
        );
        assert!(db
            .scope_missions(&foreign, "a", "risk", "", 50)
            .unwrap()
            .is_none());
        db.draft_mission(&manager, &second).unwrap();
        db.publish_mission(&reviewer, &second).unwrap();
        let rows = db
            .scope_missions(&operator, "a", "risk", "", 50)
            .unwrap()
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].revision, 2);
        assert!(db.publish_mission(&reviewer, &first).is_err());
        assert!(db.retire_mission(&operator, &second).is_err());
        db.disable("a", "risk", &reviewer).unwrap();
        assert!(db
            .scope_missions(&operator, "a", "risk", "", 50)
            .unwrap()
            .unwrap()
            .is_empty());
        db.retire_mission(&manager, &second).unwrap();
        let history = db
            .mission_history(&auditor, "a", "risk", 0, 100)
            .unwrap()
            .unwrap();
        assert_eq!(
            history
                .iter()
                .map(|e| e.action.as_str())
                .collect::<Vec<_>>(),
            [
                "draft",
                "publish",
                "draft",
                "superseded",
                "publish",
                "retire"
            ]
        );
        assert!(db
            .mission_history(&manager, "a", "risk", 0, 100)
            .unwrap()
            .is_none());
        assert!(db
            .mission_history(&auditor, "a", "sales", 0, 100)
            .unwrap()
            .is_none());
        db.disable("a", "risk", &auditor).unwrap();
        assert!(db
            .mission_history(&auditor, "a", "risk", 0, 100)
            .unwrap()
            .is_none());
        assert!(db.publish_mission(&reviewer, &second).is_err());
    }
}
