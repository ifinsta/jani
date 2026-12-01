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
         CREATE TABLE IF NOT EXISTS mission_template(
           tenant TEXT NOT NULL, department TEXT NOT NULL, mission TEXT NOT NULL, revision INTEGER NOT NULL,
           template_digest TEXT NOT NULL CHECK(length(template_digest)=64),
           template_bytes BLOB NOT NULL CHECK(length(template_bytes) BETWEEN 1 AND 65536),
           PRIMARY KEY(tenant,department,mission,revision),
           FOREIGN KEY(tenant,department,mission,revision)
             REFERENCES mission_revision(tenant,department,mission,revision));
         CREATE TRIGGER IF NOT EXISTS mission_template_no_update BEFORE UPDATE ON mission_template
           BEGIN SELECT RAISE(ABORT,'mission templates are immutable'); END;
         CREATE TRIGGER IF NOT EXISTS mission_template_no_delete BEFORE DELETE ON mission_template
           BEGIN SELECT RAISE(ABORT,'mission templates are immutable'); END;
         CREATE TABLE IF NOT EXISTS mission_history(
           sequence INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, department TEXT NOT NULL,
           mission TEXT NOT NULL, revision INTEGER NOT NULL, contract_digest TEXT NOT NULL,
           actor TEXT NOT NULL, action TEXT NOT NULL, recorded_at INTEGER NOT NULL);",
    ).map_err(sql)
}

pub(super) fn role(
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
        draft_in(&tx, actor, draft)?;
        tx.commit().map_err(sql)
    }

    /// Registers a revision *together with* its canonical template bytes, in one transaction. The
    /// revision's pinned digest is the template digest, so the independent reviewer publishes exactly
    /// these bytes. Digest-only revisions made by [`Self::draft_mission`] stay non-executable.
    /// The caller validates the template's meaning (`jani-core`); the store re-checks everything it can
    /// without that crate: digest of the bytes, and that the bytes name this exact scope, revision and
    /// owner.
    pub fn draft_mission_template(
        &mut self,
        actor: &str,
        draft: &MissionDraft<'_>,
        template_bytes: &[u8],
    ) -> Result<()> {
        if !digest(actor) || !valid(draft) {
            return Err("invalid mission revision".into());
        }
        check_template_bytes(actor, draft, template_bytes)?;
        let tx = self.tx()?;
        draft_in(&tx, actor, draft)?;
        tx.execute(
            "INSERT INTO mission_template(tenant,department,mission,revision,template_digest,template_bytes)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![draft.tenant, draft.department, draft.mission, draft.revision, draft.contract_digest, template_bytes],
        ).map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// The canonical bytes of an *executable* revision: published, backed by a stored template, and
    /// still matching its pinned digest. A draft, a retired revision, a digest-only revision or any
    /// mismatch yields `None`, never a fallback. Execution authority is a separate, per-run decision.
    pub fn published_template(
        &mut self,
        tenant: &str,
        department: &str,
        mission: &str,
        revision: u32,
    ) -> Result<Option<Vec<u8>>> {
        if !id(tenant) || !id(department) || !id(mission) || revision == 0 {
            return Err("invalid mission template query".into());
        }
        published_in(&self.db, tenant, department, mission, revision)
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

const TEMPLATE_DOMAIN: &[u8] = b"jani.mission-template/v1\0";
pub(super) const TEMPLATE_API_VERSION: &str = "jani.dev/mission-template/v1";

/// Transaction-usable form of [`DispatchStore::published_template`]. Callers that make a decision from
/// the publication must call it inside the same transaction as the decision.
pub(super) fn published_in(
    db: &Connection,
    tenant: &str,
    department: &str,
    mission: &str,
    revision: u32,
) -> Result<Option<Vec<u8>>> {
    let row: Option<(String, String, Vec<u8>)> = db
        .query_row(
            "SELECT m.state,m.contract_digest,t.template_bytes FROM mission_revision m
             JOIN mission_template t USING(tenant,department,mission,revision)
             WHERE m.tenant=?1 AND m.department=?2 AND m.mission=?3 AND m.revision=?4",
            params![tenant, department, mission, revision],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(sql)?;
    Ok(row.and_then(|(state, pinned, bytes)| {
        (state == "published" && template_digest(&bytes) == pinned).then_some(bytes)
    }))
}

/// Same domain-separated digest as `jani_core::mission_template`; a cross-crate test keeps them equal.
pub(super) fn template_digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(TEMPLATE_DOMAIN);
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn check_template_bytes(actor: &str, draft: &MissionDraft<'_>, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return Err("mission template size is out of range".into());
    }
    if template_digest(bytes) != draft.contract_digest {
        return Err("mission template digest does not match its bytes".into());
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "mission template is not valid JSON")?;
    let text = |path: &[&str]| {
        path.iter()
            .try_fold(&value, |v, k| v.get(k))
            .and_then(|v| v.as_str())
    };
    let revision = value
        .pointer("/metadata/revision")
        .and_then(serde_json::Value::as_u64);
    if text(&["apiVersion"]) != Some(TEMPLATE_API_VERSION)
        || text(&["kind"]) != Some("MissionTemplate")
        || text(&["metadata", "tenant"]) != Some(draft.tenant)
        || text(&["metadata", "department"]) != Some(draft.department)
        || text(&["metadata", "mission"]) != Some(draft.mission)
        || text(&["metadata", "owner"]) != Some(actor)
        || revision != Some(u64::from(draft.revision))
    {
        return Err("mission template does not match the revision it is registered under".into());
    }
    Ok(())
}

/// Shared by digest-only and template-backed drafting so the ownership and consecutive-revision
/// rules are identical.
fn draft_in(tx: &Connection, actor: &str, draft: &MissionDraft<'_>) -> Result<()> {
    {
        if role(tx, draft.tenant, draft.department, actor)?.as_deref() != Some(Role::Manager.name())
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
        record(tx, actor, draft, "draft")?;
    }
    Ok(())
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

    fn template_json(actor: &str, revision: u32) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": TEMPLATE_API_VERSION, "kind": "MissionTemplate",
            "metadata": {"tenant":"a","department":"risk","mission":"brief","owner":actor,"revision":revision},
            "spec": {"purpose":"brief"}
        })
    }

    #[test]
    fn template_backed_revisions_are_immutable_and_executable_only_when_published() {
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
        let other_manager = enroll("risk", "other", Role::Manager);
        let bytes = serde_json::to_vec(&template_json(&manager, 1)).unwrap();
        let pinned = template_digest(&bytes);
        let draft = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "brief",
            revision: 1,
            contract_digest: &pinned,
        };
        // Refused: not a manager, wrong digest, wrong scope, wrong owner, wrong revision, oversize.
        assert!(db
            .draft_mission_template(&operator, &draft, &bytes)
            .is_err());
        let wrong_digest = MissionDraft {
            contract_digest: &"0".repeat(64),
            ..draft.clone()
        };
        assert!(db
            .draft_mission_template(&manager, &wrong_digest, &bytes)
            .is_err());
        let mutate = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = template_json(&manager, 1);
            f(&mut v);
            let b = serde_json::to_vec(&v).unwrap();
            let d = template_digest(&b);
            (b, d)
        };
        type Mutation<'a> = Box<dyn Fn(&mut serde_json::Value) + 'a>;
        let cases: Vec<(&str, Mutation<'_>)> = vec![
            ("tenant", Box::new(|v| v["metadata"]["tenant"] = "b".into())),
            (
                "department",
                Box::new(|v| v["metadata"]["department"] = "sales".into()),
            ),
            (
                "mission",
                Box::new(|v| v["metadata"]["mission"] = "other".into()),
            ),
            (
                "owner",
                Box::new(|v| v["metadata"]["owner"] = other_manager.clone().into()),
            ),
            (
                "revision",
                Box::new(|v| v["metadata"]["revision"] = 2.into()),
            ),
            (
                "version",
                Box::new(|v| v["apiVersion"] = "jani.dev/v1alpha1".into()),
            ),
            ("kind", Box::new(|v| v["kind"] = "WorkContract".into())),
        ];
        for (name, f) in cases {
            let (b, d) = mutate(&*f);
            let draft = MissionDraft {
                contract_digest: &d,
                ..draft.clone()
            };
            assert!(
                db.draft_mission_template(&manager, &draft, &b).is_err(),
                "{name}"
            );
        }
        assert!(db
            .draft_mission_template(&manager, &draft, &vec![b' '; 65537])
            .is_err());
        assert!(db.draft_mission_template(&manager, &draft, b"").is_err());
        assert!(db
            .published_template("a", "risk", "brief", 1)
            .unwrap()
            .is_none());

        db.draft_mission_template(&manager, &draft, &bytes).unwrap();
        // A draft is not executable, and the revision cannot be drafted twice.
        assert!(db
            .published_template("a", "risk", "brief", 1)
            .unwrap()
            .is_none());
        assert!(db.draft_mission_template(&manager, &draft, &bytes).is_err());
        // Only the independent reviewer, publishing the exact pinned digest, makes it executable.
        assert!(db.publish_mission(&manager, &draft).is_err());
        let wrong = MissionDraft {
            contract_digest: &"1".repeat(64),
            ..draft.clone()
        };
        assert!(db.publish_mission(&reviewer, &wrong).is_err());
        db.publish_mission(&reviewer, &draft).unwrap();
        assert_eq!(
            db.published_template("a", "risk", "brief", 1).unwrap(),
            Some(bytes.clone())
        );
        // Scope is exact: another tenant, department, mission or revision sees nothing.
        for (t, d, m, r) in [
            ("b", "risk", "brief", 1),
            ("a", "sales", "brief", 1),
            ("a", "risk", "other", 1),
            ("a", "risk", "brief", 2),
        ] {
            assert!(
                db.published_template(t, d, m, r).unwrap().is_none(),
                "{t}/{d}/{m}/{r}"
            );
        }
        assert!(db.published_template("a", "risk", "brief", 0).is_err());
        assert!(db.published_template("a b", "risk", "brief", 1).is_err());

        // Stored bytes can never be edited or removed, even by direct SQL.
        assert!(db
            .db
            .execute("UPDATE mission_template SET template_bytes=x'00'", [])
            .is_err());
        assert!(db
            .db
            .execute(
                "UPDATE mission_template SET template_digest=?1",
                [&"2".repeat(64)]
            )
            .is_err());
        assert!(db.db.execute("DELETE FROM mission_template", []).is_err());
        assert_eq!(
            db.published_template("a", "risk", "brief", 1).unwrap(),
            Some(bytes)
        );

        // Retirement stops new executions of that revision.
        db.retire_mission(&manager, &draft).unwrap();
        assert!(db
            .published_template("a", "risk", "brief", 1)
            .unwrap()
            .is_none());
    }

    #[test]
    fn digest_only_revisions_stay_non_executable_even_when_published() {
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let mut enroll = |subject, role| {
            db.enroll_identity("a", "risk", ("https://issuer.test", "jani", subject), role)
                .unwrap()
        };
        let manager = enroll("owner", Role::Manager);
        let reviewer = enroll("reviewer", Role::Reviewer);
        let pinned = "a".repeat(64);
        let draft = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "brief",
            revision: 1,
            contract_digest: &pinned,
        };
        db.draft_mission(&manager, &draft).unwrap();
        db.publish_mission(&reviewer, &draft).unwrap();
        // Existing registry behaviour is unchanged, and it has no template, so it cannot run.
        assert!(db
            .published_template("a", "risk", "brief", 1)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_swapped_template_row_is_not_returned() {
        // Defence in depth: if bytes ever disagreed with the pinned digest, nothing is executable.
        let mut db = DispatchStore::open(Path::new(":memory:")).unwrap();
        let mut enroll = |subject, role| {
            db.enroll_identity("a", "risk", ("https://issuer.test", "jani", subject), role)
                .unwrap()
        };
        let manager = enroll("owner", Role::Manager);
        let reviewer = enroll("reviewer", Role::Reviewer);
        let bytes = serde_json::to_vec(&template_json(&manager, 1)).unwrap();
        let pinned = template_digest(&bytes);
        let draft = MissionDraft {
            tenant: "a",
            department: "risk",
            mission: "brief",
            revision: 1,
            contract_digest: &pinned,
        };
        db.draft_mission_template(&manager, &draft, &bytes).unwrap();
        db.publish_mission(&reviewer, &draft).unwrap();
        // Simulate corruption by dropping the trigger the way only a database owner could.
        db.db
            .execute_batch("DROP TRIGGER mission_template_no_update")
            .unwrap();
        db.db
            .execute(
                "UPDATE mission_template SET template_bytes=?1",
                [b"{}".to_vec()],
            )
            .unwrap();
        assert!(db
            .published_template("a", "risk", "brief", 1)
            .unwrap()
            .is_none());
    }
}
