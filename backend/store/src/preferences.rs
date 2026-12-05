//! Operator-owned preference documents, stored outside individual workspaces.
use crate::{harden, safe};
use rusqlite::{params, Connection, OpenFlags};
use std::path::Path;

pub struct PreferenceStore(Connection);

impl PreferenceStore {
    pub fn open(home: &Path, create: bool) -> Result<Option<Self>, String> {
        let state = home.join(".jani");
        let directory = state.join("operator-preferences");
        let path = directory.join("state.sqlite3");
        for component in [&state, &directory, &path] {
            safe(component)?;
        }
        if !create && !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        if create {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&directory).map_err(|e| e.to_string())?;
        }
        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE;
        if create {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let conn = Connection::open_with_flags(&path, flags).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if create {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        if create {
            harden(&conn)?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS operator_preferences (
                tenant TEXT NOT NULL, principal TEXT NOT NULL, workspace TEXT NOT NULL,
                revision INTEGER NOT NULL, body TEXT NOT NULL,
                PRIMARY KEY (tenant,principal,workspace)
            );",
            )
            .map_err(|e| e.to_string())?;
        } else {
            conn.busy_timeout(crate::BUSY_TIMEOUT)
                .map_err(|e| e.to_string())?;
        }
        Ok(Some(Self(conn)))
    }

    pub fn read(
        &self,
        tenant: &str,
        principal: &str,
        workspace: &str,
    ) -> Result<Vec<(String, i64, String)>, String> {
        let mut stmt = self
            .0
            .prepare(
                "SELECT workspace,revision,body FROM operator_preferences
            WHERE tenant=?1 AND principal=?2 AND workspace IN ('',?3)",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![tenant, principal, workspace], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn save(
        &self,
        tenant: &str,
        principal: &str,
        workspace: &str,
        revision: i64,
        body: &str,
    ) -> Result<bool, String> {
        self.0.execute("INSERT INTO operator_preferences(tenant,principal,workspace,revision,body)
            SELECT ?1,?2,?3,?4+1,?5 WHERE ?4=0 OR EXISTS(SELECT 1 FROM operator_preferences
                WHERE tenant=?1 AND principal=?2 AND workspace=?3 AND revision=?4)
            ON CONFLICT(tenant,principal,workspace) DO UPDATE SET revision=excluded.revision,body=excluded.body
            WHERE operator_preferences.revision=?4", params![tenant,principal,workspace,revision,body])
            .map(|count| count==1).map_err(|e| e.to_string())
    }
}
