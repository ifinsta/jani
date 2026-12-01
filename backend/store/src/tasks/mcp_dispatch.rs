//! Durable source-only dispatch queue. A local process lock is required by
//! the runtime around claim, execution and reconciliation. SQLite fences
//! claim generations and atomically protects admission against other tasks.
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct McpDispatchItem {
    pub tenant: String,
    pub task_id: String,
    pub profile: String,
    pub profile_digest: String,
    pub binding: String,
    pub assignment_digest: String,
    pub nonce: String,
    pub status: String,
    pub attempt: u32,
}

const MAX_ATTEMPTS: u32 = 4;
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<McpDispatchItem> {
    Ok(McpDispatchItem {
        tenant: row.get(0)?,
        task_id: row.get(1)?,
        profile: row.get(2)?,
        profile_digest: row.get(3)?,
        binding: row.get(4)?,
        assignment_digest: row.get(5)?,
        nonce: row.get(6)?,
        status: row.get(7)?,
        attempt: row.get(8)?,
    })
}
const SELECT:&str="SELECT tenant,task_id,profile,profile_digest,binding,assignment_digest,nonce,status,attempt FROM mcp_dispatch_queue";
impl TaskStore {
    pub(super) fn dispatch_item(
        conn: &Connection,
        tenant: &str,
        task: &str,
    ) -> Result<Option<McpDispatchItem>, String> {
        conn.query_row(
            &format!("{SELECT} WHERE tenant=?1 AND task_id=?2"),
            params![tenant, task],
            read,
        )
        .optional()
        .map_err(|e| e.to_string())
    }
    pub(super) fn require_mcp_dispatch_claim(
        conn: &Connection,
        tenant: &str,
        task: &str,
        attempt: Option<u32>,
    ) -> Result<(), String> {
        match (Self::dispatch_item(conn, tenant, task)?, attempt) {
            (None, None) => Ok(()),
            (Some(item), Some(attempt)) if item.status == "running" && item.attempt == attempt => {
                Ok(())
            }
            _ => Err("MCP_DISPATCH_CLAIM_REQUIRED_OR_STALE".into()),
        }
    }
    pub fn check_mcp_dispatch_claim(
        &self,
        tenant: &str,
        task: &str,
        attempt: Option<u32>,
    ) -> Result<(), String> {
        Self::require_mcp_dispatch_claim(&self.conn, tenant, task, attempt)
    }

    pub fn enqueue_mcp_dispatch(&mut self, item: &McpDispatchItem) -> Result<bool, String> {
        if item.status != "queued"
            || item.attempt != 0
            || [&item.profile_digest, &item.binding, &item.assignment_digest]
                .iter()
                .any(|s| !digest(s))
        {
            return Err("MCP_DISPATCH_RECORD_INVALID".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_not_revoked(&tx, &item.tenant, &item.task_id)?;
        if let Some(old) = Self::dispatch_item(&tx, &item.tenant, &item.task_id)? {
            if old.profile == item.profile
                && old.profile_digest == item.profile_digest
                && old.binding == item.binding
                && old.assignment_digest == item.assignment_digest
                && old.nonce == item.nonce
            {
                tx.commit().map_err(|e| e.to_string())?;
                return Ok(false);
            }
            return Err("MCP_DISPATCH_CONFLICT".into());
        }
        if Self::load_checkpoint(&tx, &item.tenant, &item.task_id)?.is_some()
            || Self::dispatch_owns_task(&tx, &item.tenant, &item.task_id, false)?
        {
            return Err("MCP_DISPATCH_TASK_ALREADY_EXISTS".into());
        }
        let used: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM mcp_manager_assignments WHERE tenant=?1 AND nonce=?2)",
                params![item.tenant, item.nonce],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if used {
            return Err("MCP_DISPATCH_NONCE_REPLAY".into());
        }
        tx.execute("INSERT INTO mcp_dispatch_queue(tenant,task_id,profile,profile_digest,binding,assignment_digest,nonce,status,attempt,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,'queued',0,?8,?8)",params![item.tenant,item.task_id,item.profile,item.profile_digest,item.binding,item.assignment_digest,item.nonce,now()]).map_err(|_|"MCP_DISPATCH_DUPLICATE_PROFILE_OR_NONCE")?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    }
    pub fn list_mcp_dispatch(
        &self,
        tenant: &str,
        eligible_only: bool,
    ) -> Result<Vec<McpDispatchItem>, String> {
        let mut stmt=self.conn.prepare(&format!("{SELECT} WHERE tenant=?1 AND (?2=0 OR status IN ('queued','running','awaiting_certification')) ORDER BY CASE status WHEN 'queued' THEN 0 WHEN 'running' THEN 1 ELSE 2 END,created_at,task_id LIMIT 256")).map_err(|e|e.to_string())?;
        let rows = stmt
            .query_map(params![tenant, eligible_only], read)
            .map_err(|e| e.to_string())?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|e| e.to_string())
    }
    pub fn mcp_dispatch_revoked(&self, tenant: &str, task: &str) -> Result<bool, String> {
        self.conn.query_row("SELECT EXISTS(SELECT 1 FROM mcp_manager_revocations WHERE tenant=?1 AND task_id=?2)",params![tenant,task],|r|r.get(0)).map_err(|e|e.to_string())
    }
    /// Caller holds the per-task dispatch process lock. A generation change
    /// fences stale queue finalizers, while the child owns the worker lock.
    pub fn claim_mcp_dispatch(&mut self, item: &McpDispatchItem) -> Result<u32, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_not_revoked(&tx, &item.tenant, &item.task_id)?;
        if !matches!(item.status.as_str(), "queued" | "running") || item.attempt >= MAX_ATTEMPTS {
            return Err("MCP_DISPATCH_ATTEMPT_LIMIT_OR_TERMINAL".into());
        }
        let n = item.attempt + 1;
        let changed=tx.execute("UPDATE mcp_dispatch_queue SET status='running',attempt=?1,updated_at=?2 WHERE tenant=?3 AND task_id=?4 AND profile_digest=?5 AND binding=?6 AND status=?7 AND attempt=?8",params![n,now(),item.tenant,item.task_id,item.profile_digest,item.binding,item.status,item.attempt]).map_err(|e|e.to_string())?;
        if changed != 1 {
            return Err("MCP_DISPATCH_STALE_CLAIM".into());
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(n)
    }
    pub fn finish_mcp_dispatch(
        &mut self,
        item: &McpDispatchItem,
        status: &str,
    ) -> Result<(), String> {
        if !matches!(
            status,
            "paused"
                | "awaiting_certification"
                | "completed"
                | "reconciliation_required"
                | "revoked"
        ) {
            return Err("MCP_DISPATCH_STATUS_INVALID".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if status == "revoked" {
            let revoked:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM mcp_manager_revocations WHERE tenant=?1 AND task_id=?2)",params![item.tenant,item.task_id],|r|r.get(0)).map_err(|e|e.to_string())?;
            if !revoked {
                return Err("MCP_DISPATCH_NOT_REVOKED".into());
            }
        } else if status != "reconciliation_required" {
            Self::require_not_revoked(&tx, &item.tenant, &item.task_id)?;
            let cp = Self::load_checkpoint(&tx, &item.tenant, &item.task_id)?
                .ok_or("MCP_DISPATCH_TASK_MISSING")?;
            if cp.status != status {
                return Err("MCP_DISPATCH_CHECKPOINT_MISMATCH".into());
            }
            let admitted:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM mcp_manager_assignments WHERE tenant=?1 AND task_id=?2 AND digest=?3)",params![item.tenant,item.task_id,item.assignment_digest],|r|r.get(0)).map_err(|e|e.to_string())?;
            if !admitted {
                return Err("MCP_DISPATCH_ASSIGNMENT_MISMATCH".into());
            }
            if status == "completed" {
                let certified:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM mcp_completion_certificates WHERE tenant=?1 AND task_id=?2)",params![item.tenant,item.task_id],|r|r.get(0)).map_err(|e|e.to_string())?;
                if !certified {
                    return Err("MCP_DISPATCH_CERTIFICATE_REQUIRED".into());
                }
            }
        }
        let changed=tx.execute("UPDATE mcp_dispatch_queue SET status=?1,updated_at=?2 WHERE tenant=?3 AND task_id=?4 AND status=?5 AND attempt=?6 AND binding=?7",params![status,now(),item.tenant,item.task_id,item.status,item.attempt,item.binding]).map_err(|e|e.to_string())?;
        if changed != 1 {
            return Err("MCP_DISPATCH_STALE_CLAIM".into());
        }
        tx.commit().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn item() -> McpDispatchItem {
        McpDispatchItem {
            tenant: "tenant".into(),
            task_id: "task".into(),
            profile: "profile".into(),
            profile_digest: "a".repeat(64),
            binding: "b".repeat(64),
            assignment_digest: "c".repeat(64),
            nonce: "nonce".into(),
            status: "queued".into(),
            attempt: 0,
        }
    }
    fn cp() -> TaskCheckpoint {
        TaskCheckpoint {
            tenant: "tenant".into(),
            task_id: "task".into(),
            epoch: 1,
            status: "running".into(),
            run_id: Some("run".into()),
            approval_id: None,
            principal: "human".into(),
            purpose: "READ".into(),
            workspace: "/work".into(),
            messages: vec![
                serde_json::json!({"role":"system","content":"You are Jani in restricted public MCP mode."}),
                serde_json::json!({"role":"user","content":"read"}),
            ],
            updated_at: 0,
        }
    }
    #[test]
    fn queue_admission_claim_recovery_and_certified_finalization_are_fenced() {
        let dir = crate::test_temp_dir("jani-mcp-dispatch");
        let mut store = TaskStore::open(&dir).unwrap();
        let mut item = item();
        assert!(store.enqueue_mcp_dispatch(&item).unwrap());
        assert!(!store.enqueue_mcp_dispatch(&item).unwrap());
        let mut changed = item.clone();
        changed.profile_digest = "d".repeat(64);
        assert!(store.enqueue_mcp_dispatch(&changed).is_err());
        changed.task_id = "other".into();
        changed.profile = "other".into();
        assert!(store.enqueue_mcp_dispatch(&changed).is_err());
        assert!(store
            .revoke_mcp_assignment("tenant", "task", "wrong")
            .is_err());
        assert!(store
            .start_restricted_mcp_assigned(&cp(), Some((&item.assignment_digest, &item.nonce)))
            .is_err());
        assert!(store
            .checkpoint(
                "tenant",
                "task",
                1,
                "running",
                None,
                None,
                "human",
                "READ",
                "/work",
                &cp().messages
            )
            .is_err());
        assert!(store
            .check_mcp_dispatch_claim("tenant", "task", None)
            .is_err());
        assert_eq!(store.claim_mcp_dispatch(&item).unwrap(), 1);
        assert!(store.claim_mcp_dispatch(&item).is_err());
        item.status = "running".into();
        item.attempt = 1;
        assert!(store.finish_mcp_dispatch(&item, "completed").is_err());
        assert!(store
            .start_restricted_mcp_dispatched(
                &cp(),
                Some((&item.assignment_digest, &item.nonce)),
                Some(2)
            )
            .is_err());
        store
            .start_restricted_mcp_dispatched(
                &cp(),
                Some((&item.assignment_digest, &item.nonce)),
                Some(1),
            )
            .unwrap();
        store
            .checkpoint(
                "tenant",
                "task",
                1,
                "running",
                Some("run"),
                None,
                "human",
                "READ",
                "/work",
                &cp().messages,
            )
            .unwrap();
        store.mcp_boundary(&cp(), &item.binding, true).unwrap();
        drop(store);
        let mut store = TaskStore::open(&dir).unwrap();
        assert_eq!(
            store.list_mcp_dispatch("tenant", true).unwrap(),
            vec![item.clone()]
        );
        assert!(store.list_mcp_dispatch("other", true).unwrap().is_empty());
        assert_eq!(store.claim_mcp_dispatch(&item).unwrap(), 2);
        assert!(store
            .finish_mcp_dispatch(&item, "reconciliation_required")
            .is_err());
        assert!(store
            .claim_restricted_mcp_dispatched(
                "tenant",
                "task",
                "human",
                "READ",
                "/work",
                &item.binding,
                Some(1),
                Some(1)
            )
            .is_err());
        let resumed = store
            .claim_restricted_mcp_dispatched(
                "tenant",
                "task",
                "human",
                "READ",
                "/work",
                &item.binding,
                Some(1),
                Some(2),
            )
            .unwrap();
        assert_eq!(resumed.epoch, 2);
        item.attempt = 2;
        store
            .checkpoint(
                "tenant",
                "task",
                2,
                "awaiting_certification",
                Some("run"),
                None,
                "human",
                "READ",
                "/work",
                &resumed.messages,
            )
            .unwrap();
        store
            .finish_mcp_dispatch(&item, "awaiting_certification")
            .unwrap();
        item.status = "awaiting_certification".into();
        assert!(store.claim_mcp_dispatch(&item).is_err());
        assert!(store.finish_mcp_dispatch(&item, "completed").is_err());
        let (epoch, digest) = store
            .mcp_completion_candidate("tenant", "task", &item.assignment_digest, &item.binding)
            .unwrap();
        store
            .certify_mcp_completion(
                "tenant",
                "task",
                &item.assignment_digest,
                &item.binding,
                epoch,
                &digest,
                &serde_json::json!({"test":"externally verified fixture"}),
                now() + 60,
            )
            .unwrap();
        store.finish_mcp_dispatch(&item, "completed").unwrap();
        assert_eq!(
            store.list_mcp_dispatch("tenant", false).unwrap()[0].status,
            "completed"
        );
        assert!(store.list_mcp_dispatch("tenant", true).unwrap().is_empty());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn queued_revocation_and_attempt_limit_survive_reopen() {
        let dir = crate::test_temp_dir("jani-mcp-dispatch-revoke");
        let mut store = TaskStore::open(&dir).unwrap();
        let mut item = item();
        store.enqueue_mcp_dispatch(&item).unwrap();
        for attempt in 1..=MAX_ATTEMPTS {
            assert_eq!(store.claim_mcp_dispatch(&item).unwrap(), attempt);
            item.status = "running".into();
            item.attempt = attempt;
        }
        assert!(store.claim_mcp_dispatch(&item).is_err());
        assert!(store
            .revoke_mcp_assignment("tenant", "task", &item.assignment_digest)
            .unwrap());
        drop(store);
        let mut store = TaskStore::open(&dir).unwrap();
        assert!(store.claim_mcp_dispatch(&item).is_err());
        store.finish_mcp_dispatch(&item, "revoked").unwrap();
        assert_eq!(
            store.list_mcp_dispatch("tenant", false).unwrap()[0].status,
            "revoked"
        );
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }
}
