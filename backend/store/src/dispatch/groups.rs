//! Trusted groups and directory-driven membership, local single-store slice.
//!
//! A *group* is a named set of principals. A *binding* says "members of this group hold `role` in
//! `department`". Bindings never widen anything on their own: reconciliation writes ordinary `member`
//! rows, so every existing check (`missions::role`, `membership_role`, admission, audit) keeps reading
//! the one authoritative table, and revocation cancels sessions exactly as `disable` does.
//!
//! Safety rules:
//! * A group never changes an existing membership. If a principal already has a different role in the
//!   department, or was disabled, the pair is reported as a conflict and left alone. Re-enrolment of a
//!   disabled member stays a deliberate administrator act.
//! * Only rows a group created are disabled when the last group source disappears. A membership that
//!   was provisioned directly is never disabled by group churn.
//! * Offboarded principals (`tenant_offboarding`) are never added to a group or materialised.
//! * Human-facing changes need an enabled manager. The `scim_*` entry points are trusted-call only:
//!   the caller must already have authenticated the directory connection (see `scim::verify_bearer`).
use super::scim::{GroupPatch, ScimGroup};
use super::{digest, id, principal_ref, revoke_member, sql, DispatchStore, Result, Role};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;
use std::collections::BTreeSet;

pub(super) fn setup(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS idp_group(
           tenant TEXT NOT NULL, group_id TEXT NOT NULL, display_name TEXT NOT NULL,
           PRIMARY KEY(tenant,group_id));
         CREATE TABLE IF NOT EXISTS group_member(
           tenant TEXT NOT NULL, group_id TEXT NOT NULL, principal TEXT NOT NULL,
           PRIMARY KEY(tenant,group_id,principal),
           FOREIGN KEY(tenant,group_id) REFERENCES idp_group(tenant,group_id));
         CREATE TABLE IF NOT EXISTS group_binding(
           tenant TEXT NOT NULL, group_id TEXT NOT NULL, department TEXT NOT NULL, role TEXT NOT NULL,
           PRIMARY KEY(tenant,group_id,department),
           FOREIGN KEY(tenant,group_id) REFERENCES idp_group(tenant,group_id));
         CREATE TABLE IF NOT EXISTS member_source(
           tenant TEXT NOT NULL, department TEXT NOT NULL, principal TEXT NOT NULL,
           group_id TEXT NOT NULL, created INTEGER NOT NULL,
           PRIMARY KEY(tenant,department,principal,group_id));",
    )
    .map_err(sql)
}

/// What one reconciliation did. `conflicts` are (department, principal) pairs left unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reconciled {
    pub added: u32,
    pub removed: u32,
    pub conflicts: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupSummary {
    pub group_id: String,
    pub display_name: String,
    pub members: u32,
    pub bindings: Vec<(String, Role)>,
}

fn offboarded(tx: &Connection, tenant: &str, principal: &str) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM tenant_offboarding WHERE tenant=?1 AND principal=?2)",
        params![tenant, principal],
        |r| r.get(0),
    )
    .map_err(sql)
}

fn group_exists(tx: &Connection, tenant: &str, group: &str) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM idp_group WHERE tenant=?1 AND group_id=?2)",
        params![tenant, group],
        |r| r.get(0),
    )
    .map_err(sql)
}

fn role_of(tx: &Connection, tenant: &str, dept: &str, principal: &str) -> Result<Option<String>> {
    tx.query_row(
        "SELECT role FROM member WHERE tenant=?1 AND department=?2 AND principal=?3 AND enabled=1",
        params![tenant, dept, principal],
        |r| r.get(0),
    )
    .optional()
    .map_err(sql)
}

fn is_tenant_manager(tx: &Connection, tenant: &str, actor: &str) -> Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM member WHERE tenant=?1 AND principal=?2 AND role='manager' AND enabled=1)",
        params![tenant, actor],
        |r| r.get(0),
    )
    .map_err(sql)
}

/// Brings `member` rows in line with the bindings and group membership of one group.
fn reconcile(tx: &Transaction<'_>, tenant: &str, group: &str) -> Result<Reconciled> {
    let mut out = Reconciled::default();
    let bindings: Vec<(String, String)> = {
        let mut s = tx
            .prepare("SELECT department,role FROM group_binding WHERE tenant=?1 AND group_id=?2")
            .map_err(sql)?;
        let rows = s
            .query_map(params![tenant, group], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<_>>().map_err(sql)?
    };
    let principals: Vec<String> = {
        let mut s = tx
            .prepare("SELECT principal FROM group_member WHERE tenant=?1 AND group_id=?2")
            .map_err(sql)?;
        let rows = s
            .query_map(params![tenant, group], |r| r.get(0))
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<_>>().map_err(sql)?
    };
    let mut desired: BTreeSet<(String, String)> = BTreeSet::new();
    let mut role_for = std::collections::BTreeMap::new();
    for (dept, role) in &bindings {
        role_for.insert(dept.clone(), role.clone());
        for p in &principals {
            desired.insert((dept.clone(), p.clone()));
        }
    }
    let current: Vec<(String, String, bool)> = {
        let mut s = tx
            .prepare(
                "SELECT department,principal,created FROM member_source WHERE tenant=?1 AND group_id=?2",
            )
            .map_err(sql)?;
        let rows = s
            .query_map(params![tenant, group], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))
            })
            .map_err(sql)?;
        rows.collect::<rusqlite::Result<_>>().map_err(sql)?
    };
    // Removals first, so a freed role never lingers beside an addition.
    for (dept, principal, created) in &current {
        if desired.contains(&(dept.clone(), principal.clone())) {
            continue;
        }
        tx.execute(
            "DELETE FROM member_source WHERE tenant=?1 AND department=?2 AND principal=?3 AND group_id=?4",
            params![tenant, dept, principal, group],
        )
        .map_err(sql)?;
        let left: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM member_source WHERE tenant=?1 AND department=?2 AND principal=?3",
                params![tenant, dept, principal],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if *created {
            if left == 0 {
                revoke_member(tx, tenant, dept, principal)?;
            } else {
                // Another group still sources the row: it inherits responsibility for it.
                tx.execute(
                    "UPDATE member_source SET created=1 WHERE rowid=(
                       SELECT rowid FROM member_source
                       WHERE tenant=?1 AND department=?2 AND principal=?3 ORDER BY group_id LIMIT 1)",
                    params![tenant, dept, principal],
                )
                .map_err(sql)?;
            }
        }
        out.removed += 1;
    }
    let have: BTreeSet<(String, String)> = current.into_iter().map(|(d, p, _)| (d, p)).collect();
    for (dept, principal) in desired {
        if have.contains(&(dept.clone(), principal.clone())) {
            continue;
        }
        let role = role_for.get(&dept).cloned().unwrap_or_default();
        if offboarded(tx, tenant, &principal)? {
            out.conflicts.push((dept, principal));
            continue;
        }
        let existing: Option<(String, i64)> = tx
            .query_row(
                "SELECT role,enabled FROM member WHERE tenant=?1 AND department=?2 AND principal=?3",
                params![tenant, dept, principal],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        let created = match existing {
            None => {
                tx.execute(
                    "INSERT INTO member(tenant,department,principal,role) VALUES(?1,?2,?3,?4)",
                    params![tenant, dept, principal, role],
                )
                .map_err(sql)?;
                1
            }
            Some((r, 1)) if r == role => 0,
            Some(_) => {
                out.conflicts.push((dept, principal));
                continue;
            }
        };
        tx.execute(
            "INSERT INTO member_source(tenant,department,principal,group_id,created) VALUES(?1,?2,?3,?4,?5)",
            params![tenant, dept, principal, group, created],
        )
        .map_err(sql)?;
        out.added += 1;
    }
    Ok(out)
}

fn set_members(tx: &Transaction<'_>, tenant: &str, group: &str, want: &[String]) -> Result<()> {
    for p in want {
        if offboarded(tx, tenant, p)? {
            return Err("GROUP_MEMBER_OFFBOARDED".into());
        }
    }
    tx.execute(
        "DELETE FROM group_member WHERE tenant=?1 AND group_id=?2",
        params![tenant, group],
    )
    .map_err(sql)?;
    for p in want {
        tx.execute(
            "INSERT INTO group_member(tenant,group_id,principal) VALUES(?1,?2,?3)",
            params![tenant, group, p],
        )
        .map_err(sql)?;
    }
    Ok(())
}

fn members_of(tx: &Connection, tenant: &str, group: &str) -> Result<Vec<String>> {
    let mut s = tx
        .prepare(
            "SELECT principal FROM group_member WHERE tenant=?1 AND group_id=?2 ORDER BY principal",
        )
        .map_err(sql)?;
    let rows = s
        .query_map(params![tenant, group], |r| r.get(0))
        .map_err(sql)?;
    rows.collect::<rusqlite::Result<_>>().map_err(sql)
}

impl DispatchStore {
    /// Manager-gated group creation or rename.
    pub fn upsert_group(
        &mut self,
        actor: &str,
        tenant: &str,
        group: &str,
        display_name: &str,
    ) -> Result<()> {
        if !digest(actor)
            || !id(tenant)
            || !id(group)
            || display_name.is_empty()
            || display_name.len() > 256
        {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if !is_tenant_manager(&tx, tenant, actor)? {
            return Err("GROUP_MANAGER_ROLE_DENIED".into());
        }
        tx.execute(
            "INSERT INTO idp_group(tenant,group_id,display_name) VALUES(?1,?2,?3)
             ON CONFLICT(tenant,group_id) DO UPDATE SET display_name=excluded.display_name",
            params![tenant, group, display_name],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Manager-gated add or remove of one principal. Returns what reconciliation changed.
    pub fn set_group_member(
        &mut self,
        actor: &str,
        tenant: &str,
        group: &str,
        principal: &str,
        present: bool,
    ) -> Result<Reconciled> {
        if !digest(actor) || !digest(principal) || !id(tenant) || !id(group) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if !is_tenant_manager(&tx, tenant, actor)? {
            return Err("GROUP_MANAGER_ROLE_DENIED".into());
        }
        if !group_exists(&tx, tenant, group)? {
            return Err("GROUP_NOT_FOUND".into());
        }
        let mut want = members_of(&tx, tenant, group)?;
        want.retain(|p| p != principal);
        if present {
            want.push(principal.to_string());
        }
        set_members(&tx, tenant, group, &want)?;
        let r = reconcile(&tx, tenant, group)?;
        tx.commit().map_err(sql)?;
        Ok(r)
    }

    /// Binds a group to a role in one department. The actor must manage that department. An existing
    /// binding with a different role is refused: unbind first, which revokes what the group created.
    pub fn bind_group(
        &mut self,
        actor: &str,
        tenant: &str,
        group: &str,
        department: &str,
        role: Role,
    ) -> Result<Reconciled> {
        if !digest(actor) || !id(tenant) || !id(group) || !id(department) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if role_of(&tx, tenant, department, actor)?.as_deref() != Some(Role::Manager.name()) {
            return Err("GROUP_MANAGER_ROLE_DENIED".into());
        }
        if !group_exists(&tx, tenant, group)? {
            return Err("GROUP_NOT_FOUND".into());
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT role FROM group_binding WHERE tenant=?1 AND group_id=?2 AND department=?3",
                params![tenant, group, department],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        match existing {
            Some(r) if r == role.name() => {}
            Some(_) => return Err("GROUP_BINDING_ROLE_CHANGE_REFUSED".into()),
            None => {
                tx.execute(
                    "INSERT INTO group_binding(tenant,group_id,department,role) VALUES(?1,?2,?3,?4)",
                    params![tenant, group, department, role.name()],
                )
                .map_err(sql)?;
            }
        }
        let r = reconcile(&tx, tenant, group)?;
        tx.commit().map_err(sql)?;
        Ok(r)
    }

    /// Removes a binding. Memberships that only this group provided are disabled.
    pub fn unbind_group(
        &mut self,
        actor: &str,
        tenant: &str,
        group: &str,
        department: &str,
    ) -> Result<Reconciled> {
        if !digest(actor) || !id(tenant) || !id(group) || !id(department) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if role_of(&tx, tenant, department, actor)?.as_deref() != Some(Role::Manager.name()) {
            return Err("GROUP_MANAGER_ROLE_DENIED".into());
        }
        tx.execute(
            "DELETE FROM group_binding WHERE tenant=?1 AND group_id=?2 AND department=?3",
            params![tenant, group, department],
        )
        .map_err(sql)?;
        let r = reconcile(&tx, tenant, group)?;
        tx.commit().map_err(sql)?;
        Ok(r)
    }

    /// Manager-only listing of the tenant's groups, bounded.
    pub fn list_groups(&self, actor: &str, tenant: &str) -> Result<Option<Vec<GroupSummary>>> {
        if !digest(actor) || !id(tenant) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        if !is_tenant_manager(&self.db, tenant, actor)? {
            return Ok(None);
        }
        let mut s = self
            .db
            .prepare(
                "SELECT g.group_id,g.display_name,
                   (SELECT COUNT(*) FROM group_member m WHERE m.tenant=g.tenant AND m.group_id=g.group_id)
                 FROM idp_group g WHERE g.tenant=?1 ORDER BY g.group_id LIMIT 101",
            )
            .map_err(sql)?;
        let rows = s
            .query_map([tenant], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u32>(2)?,
                ))
            })
            .map_err(sql)?;
        let mut out = Vec::new();
        for row in rows {
            let (group_id, display_name, members) = row.map_err(sql)?;
            let mut b = self
                .db
                .prepare("SELECT department,role FROM group_binding WHERE tenant=?1 AND group_id=?2 ORDER BY department")
                .map_err(sql)?;
            let bs = b
                .query_map(params![tenant, group_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(sql)?;
            let mut bindings = Vec::new();
            for x in bs {
                let (d, r) = x.map_err(sql)?;
                bindings.push((d, Role::parse(&r)?));
            }
            out.push(GroupSummary {
                group_id,
                display_name,
                members,
                bindings,
            });
        }
        if out.len() > 100 {
            return Err("group listing limit exceeded".into());
        }
        Ok(Some(out))
    }

    /// Trusted-call: full replace of a group from a directory push (SCIM PUT or POST).
    pub fn scim_put_group(&mut self, tenant: &str, g: &ScimGroup) -> Result<Reconciled> {
        if !id(tenant) || !id(&g.group_id) || g.members.iter().any(|m| !digest(m)) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        tx.execute(
            "INSERT INTO idp_group(tenant,group_id,display_name) VALUES(?1,?2,?3)
             ON CONFLICT(tenant,group_id) DO UPDATE SET display_name=excluded.display_name",
            params![tenant, g.group_id, g.display_name],
        )
        .map_err(sql)?;
        set_members(&tx, tenant, &g.group_id, &g.members)?;
        let r = reconcile(&tx, tenant, &g.group_id)?;
        tx.commit().map_err(sql)?;
        Ok(r)
    }

    /// Trusted-call: applies a parsed PatchOp to an existing group.
    pub fn scim_patch_group(
        &mut self,
        tenant: &str,
        group: &str,
        ops: &[GroupPatch],
    ) -> Result<Reconciled> {
        if !id(tenant) || !id(group) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if !group_exists(&tx, tenant, group)? {
            return Err("GROUP_NOT_FOUND".into());
        }
        let mut want: BTreeSet<String> = members_of(&tx, tenant, group)?.into_iter().collect();
        for op in ops {
            match op {
                GroupPatch::AddMembers(m) => want.extend(m.iter().cloned()),
                GroupPatch::RemoveMembers(m) => {
                    for p in m {
                        want.remove(p);
                    }
                }
                GroupPatch::ReplaceMembers(m) => want = m.iter().cloned().collect(),
                GroupPatch::Rename(n) => {
                    tx.execute(
                        "UPDATE idp_group SET display_name=?3 WHERE tenant=?1 AND group_id=?2",
                        params![tenant, group, n],
                    )
                    .map_err(sql)?;
                }
            }
        }
        if want.len() > super::scim::MAX_MEMBERS * 10 {
            return Err("GROUP_TOO_LARGE".into());
        }
        let want: Vec<String> = want.into_iter().collect();
        set_members(&tx, tenant, group, &want)?;
        let r = reconcile(&tx, tenant, group)?;
        tx.commit().map_err(sql)?;
        Ok(r)
    }

    /// Trusted-call: deletes a group, its bindings and memberships. Rows it created are disabled.
    pub fn scim_delete_group(&mut self, tenant: &str, group: &str) -> Result<Reconciled> {
        if !id(tenant) || !id(group) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        if !group_exists(&tx, tenant, group)? {
            return Err("GROUP_NOT_FOUND".into());
        }
        tx.execute(
            "DELETE FROM group_binding WHERE tenant=?1 AND group_id=?2",
            params![tenant, group],
        )
        .map_err(sql)?;
        tx.execute(
            "DELETE FROM group_member WHERE tenant=?1 AND group_id=?2",
            params![tenant, group],
        )
        .map_err(sql)?;
        let r = reconcile(&tx, tenant, group)?;
        tx.execute(
            "DELETE FROM idp_group WHERE tenant=?1 AND group_id=?2",
            params![tenant, group],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(r)
    }

    /// Trusted-call: SCIM user deactivation. The IdP subject is mapped to a principal reference; the
    /// principal is offboarded from the tenant (permanent tombstone) and removed from every group.
    /// Deactivating an unknown identity records the tombstone too, so a later push cannot add it.
    /// `active: true` grants nothing: roles only ever come from group bindings or enrolment.
    pub fn scim_set_user_active(
        &mut self,
        tenant: &str,
        identity: (&str, &str, &str),
        active: bool,
    ) -> Result<String> {
        if !id(tenant) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let principal = principal_ref(identity.0, identity.1, identity.2)?;
        if active {
            return Ok(principal);
        }
        self.scim_deactivate_principal(tenant, &principal)?;
        Ok(principal)
    }

    /// Trusted-call: read-back of one group for SCIM `GET`. `None` when it does not exist.
    pub fn scim_get_group(&self, tenant: &str, group: &str) -> Result<Option<ScimGroup>> {
        use rusqlite::OptionalExtension;
        if !id(tenant) || !id(group) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let name: Option<String> = self
            .db
            .query_row(
                "SELECT display_name FROM idp_group WHERE tenant=?1 AND group_id=?2",
                params![tenant, group],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql)?;
        match name {
            None => Ok(None),
            Some(display_name) => Ok(Some(ScimGroup {
                group_id: group.to_string(),
                display_name,
                members: members_of(&self.db, tenant, group)?,
            })),
        }
    }

    /// Trusted-call: false once the principal has been deactivated for this tenant. The tombstone is
    /// permanent, so `true` here is not a grant of anything.
    pub fn scim_principal_active(&self, tenant: &str, principal: &str) -> Result<bool> {
        if !id(tenant) || !digest(principal) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        Ok(!offboarded(&self.db, tenant, principal)?)
    }

    /// Trusted-call: the same deactivation, addressed by principal reference. SCIM Group members and
    /// User resource ids are principal references, so `DELETE /Users/{id}` arrives in this form.
    pub fn scim_deactivate_principal(&mut self, tenant: &str, principal: &str) -> Result<()> {
        if !id(tenant) || !digest(principal) {
            return Err("GROUP_REQUEST_INVALID".into());
        }
        let tx = self.tx()?;
        tx.execute(
            "INSERT OR IGNORE INTO tenant_offboarding(tenant,principal) VALUES(?1,?2)",
            params![tenant, principal],
        )
        .map_err(sql)?;
        let groups: Vec<String> = {
            let mut s = tx
                .prepare("SELECT group_id FROM group_member WHERE tenant=?1 AND principal=?2")
                .map_err(sql)?;
            let rows = s
                .query_map(params![tenant, principal], |r| r.get(0))
                .map_err(sql)?;
            rows.collect::<rusqlite::Result<_>>().map_err(sql)?
        };
        tx.execute(
            "DELETE FROM group_member WHERE tenant=?1 AND principal=?2",
            params![tenant, principal],
        )
        .map_err(sql)?;
        for g in &groups {
            reconcile(&tx, tenant, g)?;
        }
        let depts: Vec<String> = {
            let mut s = tx
                .prepare(
                    "SELECT department FROM member WHERE tenant=?1 AND principal=?2 AND enabled=1",
                )
                .map_err(sql)?;
            let rows = s
                .query_map(params![tenant, principal], |r| r.get(0))
                .map_err(sql)?;
            rows.collect::<rusqlite::Result<_>>().map_err(sql)?
        };
        for d in depts {
            revoke_member(&tx, tenant, &d, principal)?;
        }
        tx.commit().map_err(sql)
    }
}

#[cfg(test)]
mod tests {
    use super::super::scim::{self, GroupPatch};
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
        (db, boss)
    }

    fn role(db: &DispatchStore, who: &str, dept: &str) -> Option<Role> {
        db.membership_role(who, T, dept).unwrap()
    }

    #[test]
    fn binding_materialises_members_and_unbinding_revokes_only_what_the_group_made() {
        let (mut db, boss) = world();
        db.upsert_group(&boss, T, "eng", "Engineering").unwrap();
        // a is already a direct operator in risk; b is not a member yet
        db.provision(T, "risk", &p('a'), Role::Operator).unwrap();
        for who in [p('a'), p('b')] {
            db.set_group_member(&boss, T, "eng", &who, true).unwrap();
        }
        let r = db
            .bind_group(&boss, T, "eng", "risk", Role::Operator)
            .unwrap();
        assert_eq!(r.added, 2);
        assert!(r.conflicts.is_empty());
        assert_eq!(role(&db, &p('b'), "risk"), Some(Role::Operator));
        // removing the binding disables b (group-created) and leaves a (direct) alone
        let r = db.unbind_group(&boss, T, "eng", "risk").unwrap();
        assert_eq!(r.removed, 2);
        assert_eq!(role(&db, &p('b'), "risk"), None);
        assert_eq!(role(&db, &p('a'), "risk"), Some(Role::Operator));
    }

    #[test]
    fn removal_from_group_revokes_and_never_touches_a_different_existing_role() {
        let (mut db, boss) = world();
        db.upsert_group(&boss, T, "eng", "Engineering").unwrap();
        db.provision(T, "risk", &p('c'), Role::Reviewer).unwrap();
        db.bind_group(&boss, T, "eng", "risk", Role::Operator)
            .unwrap();
        // c holds a different role: a conflict, left unchanged, never silently promoted or demoted
        let r = db.set_group_member(&boss, T, "eng", &p('c'), true).unwrap();
        assert_eq!(r.conflicts, vec![("risk".to_string(), p('c'))]);
        assert_eq!(role(&db, &p('c'), "risk"), Some(Role::Reviewer));
        db.set_group_member(&boss, T, "eng", &p('d'), true).unwrap();
        assert_eq!(role(&db, &p('d'), "risk"), Some(Role::Operator));
        let r = db
            .set_group_member(&boss, T, "eng", &p('d'), false)
            .unwrap();
        assert_eq!(r.removed, 1);
        assert_eq!(role(&db, &p('d'), "risk"), None);
        assert_eq!(role(&db, &p('c'), "risk"), Some(Role::Reviewer));
    }

    #[test]
    fn two_groups_share_one_row_and_responsibility_transfers() {
        let (mut db, boss) = world();
        for g in ["g1", "g2"] {
            db.upsert_group(&boss, T, g, g).unwrap();
            db.bind_group(&boss, T, g, "ops", Role::Operator).unwrap();
            db.set_group_member(&boss, T, g, &p('e'), true).unwrap();
        }
        assert_eq!(role(&db, &p('e'), "ops"), Some(Role::Operator));
        db.set_group_member(&boss, T, "g1", &p('e'), false).unwrap();
        assert_eq!(
            role(&db, &p('e'), "ops"),
            Some(Role::Operator),
            "g2 still sources it"
        );
        db.set_group_member(&boss, T, "g2", &p('e'), false).unwrap();
        assert_eq!(role(&db, &p('e'), "ops"), None, "last source gone");
    }

    #[test]
    fn only_a_manager_of_the_right_scope_may_administer() {
        let (mut db, boss) = world();
        db.provision(T, "risk", &p('f'), Role::Operator).unwrap();
        db.provision("org-b", "risk", &p('9'), Role::Manager)
            .unwrap();
        assert_eq!(
            db.upsert_group(&p('f'), T, "eng", "E").unwrap_err(),
            "GROUP_MANAGER_ROLE_DENIED"
        );
        assert!(
            db.upsert_group(&p('9'), T, "eng", "E").is_err(),
            "foreign tenant manager"
        );
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        // a manager of risk only cannot bind into ops
        db.provision(T, "risk", &p('8'), Role::Manager).unwrap();
        assert_eq!(
            db.bind_group(&p('8'), T, "eng", "ops", Role::Operator)
                .unwrap_err(),
            "GROUP_MANAGER_ROLE_DENIED"
        );
        assert!(db.list_groups(&p('f'), T).unwrap().is_none());
        let listed = db.list_groups(&boss, T).unwrap().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].group_id, "eng");
        // a disabled manager is nothing
        db.disable(T, "risk", &p('8')).unwrap();
        assert!(db.upsert_group(&p('8'), T, "x", "X").is_err());
    }

    #[test]
    fn binding_role_change_is_refused_and_unknown_group_is_not_found() {
        let (mut db, boss) = world();
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        db.bind_group(&boss, T, "eng", "risk", Role::Operator)
            .unwrap();
        assert_eq!(
            db.bind_group(&boss, T, "eng", "risk", Role::Manager)
                .unwrap_err(),
            "GROUP_BINDING_ROLE_CHANGE_REFUSED"
        );
        assert_eq!(
            db.set_group_member(&boss, T, "nope", &p('a'), true)
                .unwrap_err(),
            "GROUP_NOT_FOUND"
        );
        // re-binding the same role is idempotent
        assert_eq!(
            db.bind_group(&boss, T, "eng", "risk", Role::Operator)
                .unwrap()
                .added,
            0
        );
    }

    #[test]
    fn offboarded_principals_never_enter_or_materialise() {
        let (mut db, boss) = world();
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        db.bind_group(&boss, T, "eng", "risk", Role::Operator)
            .unwrap();
        db.provision(T, "ops", &p('7'), Role::Operator).unwrap();
        db.offboard_identity_by_principal_for_test(T, &p('7'));
        assert_eq!(
            db.set_group_member(&boss, T, "eng", &p('7'), true)
                .unwrap_err(),
            "GROUP_MEMBER_OFFBOARDED"
        );
        assert_eq!(role(&db, &p('7'), "risk"), None);
    }

    #[test]
    fn scim_readback_and_principal_addressed_deactivation() {
        let (mut db, boss) = world();
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        db.bind_group(&boss, T, "eng", "risk", Role::Operator)
            .unwrap();
        assert_eq!(
            db.scim_get_group(T, "eng").unwrap().unwrap().members.len(),
            0
        );
        assert!(db.scim_get_group(T, "nope").unwrap().is_none());
        assert!(db.scim_get_group("bad tenant", "eng").is_err());
        let g = group_of("eng", &[p('a')]);
        db.scim_put_group(T, &g).unwrap();
        let got = db.scim_get_group(T, "eng").unwrap().unwrap();
        assert_eq!(got.display_name, "eng", "a PUT replaces the display name");
        assert_eq!(got.members, vec![p('a')]);
        assert!(db.scim_principal_active(T, &p('a')).unwrap());
        db.scim_deactivate_principal(T, &p('a')).unwrap();
        assert!(!db.scim_principal_active(T, &p('a')).unwrap());
        assert_eq!(role(&db, &p('a'), "risk"), None);
        assert!(db
            .scim_get_group(T, "eng")
            .unwrap()
            .unwrap()
            .members
            .is_empty());
        // Idempotent, scoped to the tenant, and strict about the principal's shape.
        db.scim_deactivate_principal(T, &p('a')).unwrap();
        assert!(db.scim_principal_active("org-b", &p('a')).unwrap());
        assert!(db.scim_deactivate_principal(T, "not-a-digest").is_err());
    }

    fn user_body(ext: &str, active: bool) -> String {
        format!(
            r#"{{"schemas":["{}"],"externalId":"{ext}","active":{active}}}"#,
            scim::USER_SCHEMA
        )
    }

    #[test]
    fn scim_group_push_patch_and_delete_drive_membership() {
        let (mut db, boss) = world();
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        db.bind_group(&boss, T, "eng", "risk", Role::Operator)
            .unwrap();
        let push = format!(
            r#"{{"schemas":["{}"],"externalId":"eng","displayName":"Engineering","members":[{{"value":"{}"}},{{"value":"{}"}}]}}"#,
            scim::GROUP_SCHEMA,
            p('a'),
            p('b')
        );
        let g = scim::parse_group(push.as_bytes()).unwrap();
        let r = db.scim_put_group(T, &g).unwrap();
        assert_eq!(r.added, 2);
        assert_eq!(role(&db, &p('a'), "risk"), Some(Role::Operator));
        // PUT with fewer members removes the missing one
        let g2 = group_of("eng", &[p('a')]);
        assert_eq!(db.scim_put_group(T, &g2).unwrap().removed, 1);
        assert_eq!(role(&db, &p('b'), "risk"), None);
        // PATCH add then remove-by-filter
        let patch = format!(
            r#"{{"schemas":["{}"],"Operations":[{{"op":"add","path":"members","value":[{{"value":"{}"}}]}}]}}"#,
            scim::PATCH_SCHEMA,
            p('c')
        );
        let ops = scim::parse_group_patch(patch.as_bytes()).unwrap();
        assert_eq!(db.scim_patch_group(T, "eng", &ops).unwrap().added, 1);
        let ops = vec![GroupPatch::RemoveMembers(vec![p('c')])];
        assert_eq!(db.scim_patch_group(T, "eng", &ops).unwrap().removed, 1);
        // DELETE disables what the group made, keeps nothing dangling
        let r = db.scim_delete_group(T, "eng").unwrap();
        assert_eq!(r.removed, 1);
        assert_eq!(role(&db, &p('a'), "risk"), None);
        assert_eq!(
            db.scim_patch_group(T, "eng", &ops).unwrap_err(),
            "GROUP_NOT_FOUND"
        );
    }

    #[test]
    fn scim_deactivation_offboards_and_blocks_a_later_push() {
        let (mut db, boss) = world();
        let user = scim::parse_user(user_body("sub-9", false).as_bytes()).unwrap();
        let ident = ("https://idp.test", "jani", user.external_id.as_str());
        let who = principal_ref(ident.0, ident.1, ident.2).unwrap();
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        db.bind_group(&boss, T, "eng", "risk", Role::Operator)
            .unwrap();
        let g = group_of("eng", std::slice::from_ref(&who));
        db.scim_put_group(T, &g).unwrap();
        assert_eq!(role(&db, &who, "risk"), Some(Role::Operator));
        // active:true grants nothing and is idempotent
        assert_eq!(db.scim_set_user_active(T, ident, true).unwrap(), who);
        // deactivation revokes every role and removes group membership
        assert_eq!(db.scim_set_user_active(T, ident, user.active).unwrap(), who);
        assert_eq!(role(&db, &who, "risk"), None);
        // a later directory push cannot bring the principal back
        assert_eq!(
            db.scim_put_group(T, &g).unwrap_err(),
            "GROUP_MEMBER_OFFBOARDED"
        );
        assert_eq!(
            db.provision(T, "risk", &who, Role::Operator).unwrap_err(),
            "principal offboarded from tenant"
        );
    }

    #[test]
    fn scim_deactivation_of_unknown_identity_still_tombstones() {
        let (mut db, boss) = world();
        let who = db
            .scim_set_user_active(T, ("https://idp.test", "jani", "ghost"), false)
            .unwrap();
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        assert_eq!(
            db.set_group_member(&boss, T, "eng", &who, true)
                .unwrap_err(),
            "GROUP_MEMBER_OFFBOARDED"
        );
    }

    #[test]
    fn deactivation_cancels_sessions_through_the_shared_revocation_path() {
        let (mut db, boss) = world();
        db.upsert_group(&boss, T, "eng", "E").unwrap();
        db.bind_group(&boss, T, "eng", "ops", Role::Operator)
            .unwrap();
        let who = principal_ref("https://idp.test", "jani", "sub-1").unwrap();
        db.scim_put_group(T, &group_of("eng", std::slice::from_ref(&who)))
            .unwrap();
        assert_eq!(role(&db, &who, "ops"), Some(Role::Operator));
        db.scim_set_user_active(T, ("https://idp.test", "jani", "sub-1"), false)
            .unwrap();
        // the group-created membership was disabled in the same transaction
        assert_eq!(role(&db, &who, "ops"), None);
        // second deactivation is safe
        db.scim_set_user_active(T, ("https://idp.test", "jani", "sub-1"), false)
            .unwrap();
    }

    fn group_of(id: &str, members: &[String]) -> scim::ScimGroup {
        scim::ScimGroup {
            group_id: id.into(),
            display_name: id.into(),
            members: members.to_vec(),
        }
    }

    impl DispatchStore {
        fn offboard_identity_by_principal_for_test(&mut self, tenant: &str, principal: &str) {
            self.db
                .execute(
                    "INSERT INTO tenant_offboarding(tenant,principal) VALUES(?1,?2)",
                    params![tenant, principal],
                )
                .unwrap();
        }
    }
}
