//! Durable checkpoint and idempotent effect tracking for long-lived digital-employee tasks.
use crate::{harden, now, safe};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

mod branches;
mod mcp_dispatch;
pub use branches::{BranchRequest, BranchVerification};
pub use mcp_dispatch::McpDispatchItem;
const DIR_NAME: &str = "tasks";
const DB_NAME: &str = "state.sqlite3";
pub const MAX_MCP_RESTARTS: u32 = 3;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskCheckpoint {
    pub tenant: String,
    pub task_id: String,
    pub epoch: u64,
    pub status: String,
    pub run_id: Option<String>,
    pub approval_id: Option<String>,
    pub principal: String,
    pub purpose: String,
    pub workspace: String,
    pub messages: Vec<Value>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskSummary {
    pub tenant: String,
    pub task_id: String,
    pub epoch: u64,
    pub status: String,
    pub run_id: Option<String>,
    pub approval_id: Option<String>,
    pub principal: String,
    pub updated_at: u64,
}

#[derive(Default)]
pub struct TaskCanvas {
    pub revision: i64,
    pub markdown: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectGate {
    Proceed,
    AlreadyApplied(Option<Value>),
    InFlight,
}

pub struct DispatchRequest<'a> {
    pub tenant: &'a str,
    pub task_id: &'a str,
    pub principal: &'a str,
    pub purpose: &'a str,
    pub workspace: &'a str,
    pub delivery_key: &'a str,
    pub request_digest: &'a str,
    pub source: &'a str,
    pub delivery_id: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DispatchClaim {
    Acquired,
    Completed { turn_status: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum GraphNodeState {
    Ready,
    Started,
    Finished { result: Value },
    Uncertain,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphCheckpoint {
    pub call: Value,
    pub digest: String,
    pub nodes: Vec<GraphNodeState>,
}
impl GraphCheckpoint {
    fn validate(&self) -> Result<(), String> {
        if self.nodes.is_empty()
            || self.nodes.len() > 32
            || self.digest.len() != 64
            || !self
                .digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || self.call["function"]["name"] != "mcp_read_plan"
            || self.call["id"].as_str().is_none_or(str::is_empty)
        {
            return Err("MCP_GRAPH_CHECKPOINT_INVALID".into());
        }
        Ok(())
    }
    fn terminal(&self) -> bool {
        self.nodes.iter().all(|n| {
            matches!(
                n,
                GraphNodeState::Finished { .. } | GraphNodeState::Uncertain
            )
        })
    }
    fn verified(&self) -> bool {
        self.nodes
            .iter()
            .all(|n| matches!(n,GraphNodeState::Finished{result} if result["status"]=="ok"))
    }
}

pub struct TaskStore {
    conn: Connection,
}

impl TaskStore {
    pub fn open(state_dir: &Path) -> Result<Self, String> {
        let dir = state_dir.join(DIR_NAME);
        safe(state_dir)?;
        safe(&dir)?;
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let path = dir.join(DB_NAME);
        safe(&path)?;
        let conn = Connection::open(&path).map_err(|e| format!("open task store: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        harden(&conn)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS task_sessions (
                tenant TEXT NOT NULL,
                task_id TEXT NOT NULL,
                epoch INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL,
                run_id TEXT,
                approval_id TEXT,
                principal TEXT NOT NULL,
                purpose TEXT NOT NULL,
                workspace TEXT NOT NULL,
                messages_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (tenant, task_id)
            );
            CREATE TABLE IF NOT EXISTS task_canvases (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL,
                revision INTEGER NOT NULL, markdown TEXT NOT NULL,
                PRIMARY KEY (tenant, task_id),
                FOREIGN KEY (tenant, task_id) REFERENCES task_sessions (tenant, task_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS task_conversation (
                position INTEGER PRIMARY KEY, tenant TEXT NOT NULL, task_id TEXT NOT NULL,
                entry_json TEXT NOT NULL,
                FOREIGN KEY (tenant, task_id) REFERENCES task_sessions (tenant, task_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS task_conversation_order ON task_conversation (tenant, task_id, position);
            CREATE TABLE IF NOT EXISTS task_conversation_branches (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, receipt_json TEXT NOT NULL,
                PRIMARY KEY (tenant, task_id),
                FOREIGN KEY (tenant, task_id) REFERENCES task_sessions (tenant, task_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS task_conversation_preferences (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, title TEXT, deleted INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (tenant, task_id),
                FOREIGN KEY (tenant, task_id) REFERENCES task_sessions (tenant, task_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS restricted_mcp_sessions (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL,
                PRIMARY KEY (tenant, task_id)
            );
            CREATE TABLE IF NOT EXISTS mcp_dispatch_queue (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, profile TEXT NOT NULL, profile_digest TEXT NOT NULL,
                binding TEXT NOT NULL, assignment_digest TEXT NOT NULL, nonce TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('queued','running','paused','awaiting_certification','completed','reconciliation_required','revoked')),
                attempt INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                PRIMARY KEY(tenant,task_id), UNIQUE(tenant,nonce), UNIQUE(tenant,profile)
            );
            CREATE TABLE IF NOT EXISTS mcp_manager_assignments (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, digest TEXT NOT NULL, nonce TEXT NOT NULL,
                PRIMARY KEY(tenant,task_id), UNIQUE(tenant,nonce)
            );
            CREATE TABLE IF NOT EXISTS mcp_completion_certificates (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, certificate_json TEXT NOT NULL,
                PRIMARY KEY(tenant,task_id)
            );
            CREATE TABLE IF NOT EXISTS mcp_manager_revocations (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, digest TEXT NOT NULL, revoked_at INTEGER NOT NULL,
                PRIMARY KEY(tenant,task_id)
            );
            CREATE TABLE IF NOT EXISTS restricted_mcp_recovery (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL,
                binding TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('safe','pending','blocked')),
                PRIMARY KEY (tenant, task_id)
            );
            CREATE TABLE IF NOT EXISTS restricted_mcp_graph (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, graph_json TEXT NOT NULL,
                PRIMARY KEY(tenant,task_id)
            );
            CREATE TABLE IF NOT EXISTS restricted_mcp_restarts (
                tenant TEXT NOT NULL, task_id TEXT NOT NULL, attempt INTEGER NOT NULL,
                epoch INTEGER NOT NULL, signal INTEGER NOT NULL, created_at INTEGER NOT NULL,
                PRIMARY KEY (tenant,task_id,attempt), UNIQUE(tenant,task_id,epoch)
            );
            CREATE TABLE IF NOT EXISTS task_steps (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant TEXT NOT NULL,
                task_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                step_idx INTEGER NOT NULL,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS effect_intents (
                tenant TEXT NOT NULL,
                task_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                tool TEXT NOT NULL,
                resource TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                status TEXT NOT NULL,
                result_json TEXT,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (tenant, task_id, idempotency_key)
            );
            CREATE INDEX IF NOT EXISTS legacy_dispatch_by_key
                ON effect_intents(tenant, idempotency_key) WHERE tool='intake.dispatch';
            CREATE TABLE IF NOT EXISTS dispatch_deliveries (
                tenant TEXT NOT NULL,
                delivery_key TEXT NOT NULL,
                task_id TEXT NOT NULL,
                request_digest TEXT NOT NULL,
                turn_status TEXT,
                completed_at INTEGER,
                PRIMARY KEY (tenant, delivery_key),
                UNIQUE (tenant, task_id)
            );",
        )
        .map_err(|e| format!("task schema migration: {e}"))?;
        Ok(Self { conn })
    }

    pub fn claim_dispatch(
        &mut self,
        request: &DispatchRequest<'_>,
    ) -> Result<DispatchClaim, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_mcp_dispatch_claim(&tx, request.tenant, request.task_id, None)?;
        let existing: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT task_id, request_digest, turn_status FROM dispatch_deliveries
                 WHERE tenant=?1 AND delivery_key=?2",
                params![request.tenant, request.delivery_key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some((task_id, digest, turn_status)) = existing {
            if task_id != request.task_id || digest != request.request_digest {
                return Err("delivery ID reused with a different request or assignment".into());
            }
            return if let Some(turn_status) = turn_status {
                Ok(DispatchClaim::Completed { turn_status })
            } else {
                Err("delivery is in flight or requires reconciliation".into())
            };
        }

        // Match the old source prefix and delivery suffix by bytes. References could contain colons or NUL.
        let prefix = format!("intake:{}:", request.source);
        let prefix_end = format!("intake:{};", request.source);
        let suffix = format!(":{}", request.delivery_id);
        let legacy: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM effect_intents
                 WHERE tenant=?1 AND tool='intake.dispatch'
                   AND idempotency_key>=?2 AND idempotency_key<?3
                   AND substr(CAST(idempotency_key AS BLOB), -length(CAST(?4 AS BLOB)))=CAST(?4 AS BLOB))",
                params![request.tenant, prefix, prefix_end, suffix],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        if legacy {
            return Err("legacy delivery requires reconciliation before it can be retried".into());
        }

        let now = now() as i64;
        let inserted = tx
            .execute(
                "INSERT INTO task_sessions(tenant,task_id,epoch,status,principal,purpose,workspace,messages_json,updated_at)
                 VALUES(?1,?2,1,'dispatch_queued',?3,?4,?5,'[]',?6)
                 ON CONFLICT(tenant,task_id) DO NOTHING",
                params![request.tenant, request.task_id, request.principal, request.purpose, request.workspace, now],
            )
            .map_err(|e| e.to_string())?;
        if inserted != 1 {
            return Err("assigned task ID already has a checkpoint".into());
        }
        tx.execute(
            "INSERT INTO dispatch_deliveries(tenant,delivery_key,task_id,request_digest)
             VALUES(?1,?2,?3,?4)",
            params![
                request.tenant,
                request.delivery_key,
                request.task_id,
                request.request_digest
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(DispatchClaim::Acquired)
    }

    pub fn start_dispatch_session(
        &mut self,
        tenant: &str,
        task_id: &str,
        delivery_key: &str,
        messages: &[Value],
    ) -> Result<(), String> {
        let messages = serde_json::to_string(messages).map_err(|e| e.to_string())?;
        let updated = self
            .conn
            .execute(
                "UPDATE task_sessions SET status='ready', messages_json=?1, updated_at=?2
             WHERE tenant=?3 AND task_id=?4 AND epoch=1 AND status='dispatch_queued'
               AND EXISTS(SELECT 1 FROM dispatch_deliveries
                   WHERE tenant=?3 AND task_id=?4 AND delivery_key=?5 AND turn_status IS NULL)",
                params![messages, now() as i64, tenant, task_id, delivery_key],
            )
            .map_err(|e| e.to_string())?;
        if updated != 1 {
            return Err("delivery no longer owns the initial task checkpoint".into());
        }
        Ok(())
    }

    /// Called only when initialization returned an error before entering the agent turn.
    pub fn release_unstarted_dispatch(
        &mut self,
        request: &DispatchRequest<'_>,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let released = tx.execute(
            "DELETE FROM dispatch_deliveries
             WHERE tenant=?1 AND task_id=?2 AND delivery_key=?3 AND request_digest=?4 AND turn_status IS NULL
               AND EXISTS(SELECT 1 FROM task_sessions WHERE tenant=?1 AND task_id=?2
                   AND epoch=1 AND status='dispatch_queued' AND run_id IS NULL)",
            params![request.tenant, request.task_id, request.delivery_key, request.request_digest],
        ).map_err(|e| e.to_string())?;
        if released != 1 {
            return Err("delivery no longer owns an unstarted task".into());
        }
        tx.execute(
            "DELETE FROM task_sessions WHERE tenant=?1 AND task_id=?2",
            params![request.tenant, request.task_id],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn complete_dispatch(
        &mut self,
        request: &DispatchRequest<'_>,
        run_id: &str,
    ) -> Result<String, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let turn_status: String = tx.query_row(
            "SELECT status FROM task_sessions WHERE tenant=?1 AND task_id=?2 AND epoch=1 AND run_id=?3
               AND status IN ('completed', 'paused', 'waiting_input', 'waiting_approval')",
            params![request.tenant, request.task_id, run_id],
            |row| row.get(0),
        ).optional().map_err(|e| e.to_string())?
            .ok_or("delivery turn has no matching final checkpoint")?;
        let updated = tx
            .execute(
                "UPDATE dispatch_deliveries SET completed_at=?1, turn_status=?6
                 WHERE tenant=?2 AND delivery_key=?3 AND task_id=?4 AND request_digest=?5
                   AND turn_status IS NULL",
                params![
                    now() as i64,
                    request.tenant,
                    request.delivery_key,
                    request.task_id,
                    request.request_digest,
                    turn_status
                ],
            )
            .map_err(|e| e.to_string())?;
        if updated != 1 {
            return Err("no matching unfinished delivery claim".into());
        }
        tx.commit().map_err(|e| e.to_string())?;
        Ok(turn_status)
    }

    fn restricted_marker(conn: &Connection, tenant: &str, task_id: &str) -> Result<bool, String> {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM restricted_mcp_sessions WHERE tenant=?1 AND task_id=?2)",
            params![tenant, task_id],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())
    }

    fn legacy_restricted(cp: &TaskCheckpoint) -> bool {
        cp.messages.first().is_some_and(|m| {
            m["role"] == "system"
                && m["content"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("You are Jani in restricted public MCP mode."))
        })
    }

    pub fn is_restricted_mcp(&self, tenant: &str, task_id: &str) -> Result<bool, String> {
        Ok(Self::restricted_marker(&self.conn, tenant, task_id)?
            || self
                .load(tenant, task_id)?
                .as_ref()
                .is_some_and(Self::legacy_restricted))
    }

    /// Atomically establish a fresh restricted task and a durable mode fence.
    /// A crash cannot turn a restricted session into an ordinary coding task.
    pub fn start_restricted_mcp(&mut self, cp: &TaskCheckpoint) -> Result<(), String> {
        self.start_restricted_mcp_assigned(cp, None)
    }

    /// The caller has verified the manager signature. Admit nonce and mode
    /// fence in the same transaction; revocation is a permanent task fence.
    pub fn start_restricted_mcp_assigned(
        &mut self,
        cp: &TaskCheckpoint,
        assignment: Option<(&str, &str)>,
    ) -> Result<(), String> {
        self.start_restricted_mcp_dispatched(cp, assignment, None)
    }

    pub fn start_restricted_mcp_dispatched(
        &mut self,
        cp: &TaskCheckpoint,
        assignment: Option<(&str, &str)>,
        dispatch_attempt: Option<u32>,
    ) -> Result<(), String> {
        let encoded = serde_json::to_string(&cp.messages).map_err(|e| e.to_string())?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if Self::load_checkpoint(&tx, &cp.tenant, &cp.task_id)?.is_some()
            || Self::restricted_marker(&tx, &cp.tenant, &cp.task_id)?
            || Self::dispatch_owns_task(&tx, &cp.tenant, &cp.task_id, false)?
        {
            return Err("MCP_RESTRICTED_TASK_ALREADY_EXISTS: reconciliation required".into());
        }
        Self::require_mcp_dispatch_claim(&tx, &cp.tenant, &cp.task_id, dispatch_attempt)?;
        Self::check_assignment(
            &tx,
            &cp.tenant,
            &cp.task_id,
            assignment.map(|(digest, _)| digest),
        )?;
        if let Some((digest, nonce)) = assignment {
            let queued:Option<(String,String)>=tx.query_row("SELECT task_id,assignment_digest FROM mcp_dispatch_queue WHERE tenant=?1 AND nonce=?2",params![cp.tenant,nonce],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(|e|e.to_string())?;
            if queued
                .as_ref()
                .is_some_and(|(task, pin)| task != &cp.task_id || pin != digest)
            {
                return Err("MCP_DISPATCH_NONCE_REPLAY".into());
            }

            tx.execute("INSERT INTO mcp_manager_assignments(tenant,task_id,digest,nonce) VALUES(?1,?2,?3,?4)",params![cp.tenant,cp.task_id,digest,nonce]).map_err(|_|"MCP_ASSIGNMENT_NONCE_REPLAY")?;
        }
        tx.execute(
            "INSERT INTO restricted_mcp_sessions(tenant,task_id) VALUES(?1,?2)",
            params![cp.tenant, cp.task_id],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO task_sessions(tenant,task_id,epoch,status,principal,purpose,workspace,messages_json,updated_at)
            VALUES(?1,?2,1,'ready',?3,?4,?5,?6,?7)",
            params![cp.tenant,cp.task_id,cp.principal,cp.purpose,cp.workspace,encoded,now() as i64]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    fn require_not_revoked(conn: &Connection, tenant: &str, task: &str) -> Result<(), String> {
        let revoked:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM mcp_manager_revocations WHERE tenant=?1 AND task_id=?2)",params![tenant,task],|r|r.get(0)).map_err(|e|e.to_string())?;
        if revoked {
            return Err("MCP_ASSIGNMENT_REVOKED".into());
        }
        Ok(())
    }

    fn check_assignment(
        conn: &Connection,
        tenant: &str,
        task: &str,
        digest: Option<&str>,
    ) -> Result<(), String> {
        Self::require_not_revoked(conn, tenant, task)?;
        let admitted: Option<String> = conn
            .query_row(
                "SELECT digest FROM mcp_manager_assignments WHERE tenant=?1 AND task_id=?2",
                params![tenant, task],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if Self::dispatch_item(conn, tenant, task)?
            .as_ref()
            .is_some_and(|item| Some(item.assignment_digest.as_str()) != digest)
        {
            return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
        }
        if admitted.as_deref().is_some_and(|pin| Some(pin) != digest) {
            return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
        }
        Ok(())
    }

    pub fn check_mcp_assignment(
        &self,
        tenant: &str,
        task: &str,
        digest: Option<&str>,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        Self::check_assignment(&tx, tenant, task, digest)?;
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn revoke_mcp_assignment(
        &mut self,
        tenant: &str,
        task: &str,
        digest: &str,
    ) -> Result<bool, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let admitted: Option<String> = tx
            .query_row(
                "SELECT digest FROM mcp_manager_assignments WHERE tenant=?1 AND task_id=?2",
                params![tenant, task],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if Self::dispatch_item(&tx, tenant, task)?
            .as_ref()
            .is_some_and(|item| item.assignment_digest != digest)
        {
            return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
        }
        if admitted.as_deref().is_some_and(|pin| pin != digest) {
            return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
        }
        if admitted.is_none() && Self::load_checkpoint(&tx, tenant, task)?.is_some() {
            return Err("MCP_ASSIGNMENT_NOT_ADMITTED".into());
        }
        let prior: Option<String> = tx
            .query_row(
                "SELECT digest FROM mcp_manager_revocations WHERE tenant=?1 AND task_id=?2",
                params![tenant, task],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if prior.as_deref().is_some_and(|pin| pin != digest) {
            return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
        }
        let inserted=tx.execute("INSERT OR IGNORE INTO mcp_manager_revocations(tenant,task_id,digest,revoked_at) VALUES(?1,?2,?3,?4)",params![tenant,task,digest,now()]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(inserted == 1)
    }

    fn candidate_digest(cp: &TaskCheckpoint) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let value = serde_json::json!({"tenant":cp.tenant,"taskId":cp.task_id,"epoch":cp.epoch,"principal":cp.principal,"purpose":cp.purpose,"workspace":cp.workspace,"runId":cp.run_id,"messages":cp.messages});
        Ok(format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&value).map_err(|e| e.to_string())?)
        ))
    }

    fn candidate(
        conn: &Connection,
        tenant: &str,
        task: &str,
        assignment: &str,
        binding: &str,
    ) -> Result<(TaskCheckpoint, String), String> {
        Self::check_assignment(conn, tenant, task, Some(assignment))?;
        let cp = Self::load_checkpoint(conn, tenant, task)?.ok_or("MCP_COMPLETION_TASK_MISSING")?;
        let valid:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM mcp_manager_assignments a JOIN restricted_mcp_recovery r ON a.tenant=r.tenant AND a.task_id=r.task_id WHERE a.tenant=?1 AND a.task_id=?2 AND a.digest=?3 AND r.binding=?4 AND r.state='safe')",params![tenant,task,assignment,binding],|r|r.get(0)).map_err(|e|e.to_string())?;
        if !valid
            || !matches!(cp.status.as_str(), "awaiting_certification" | "completed")
            || !Self::complete_mcp_history(&cp)
            || Self::load_graph(conn, tenant, task)?.is_some()
        {
            return Err("MCP_COMPLETION_CANDIDATE_NOT_FROZEN".into());
        }
        let digest = Self::candidate_digest(&cp)?;
        Ok((cp, digest))
    }

    pub fn mcp_completion_candidate(
        &self,
        tenant: &str,
        task: &str,
        assignment: &str,
        binding: &str,
    ) -> Result<(u64, String), String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        let (cp, digest) = Self::candidate(&tx, tenant, task, assignment, binding)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok((cp.epoch, digest))
    }

    /// Signature and evidence are validated by the independent verifier layer.
    /// Freeze and epoch checks are repeated in the write transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn certify_mcp_completion(
        &mut self,
        tenant: &str,
        task: &str,
        assignment: &str,
        binding: &str,
        epoch: u64,
        checkpoint_digest: &str,
        certificate: &Value,
        expires_at: u64,
    ) -> Result<bool, String> {
        let encoded = serde_json::to_string(certificate).map_err(|e| e.to_string())?;
        if encoded.len() > 64 * 1024 || expires_at <= now() {
            return Err("MCP_COMPLETION_EXPIRED_OR_TOO_LARGE".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let (cp, digest) = Self::candidate(&tx, tenant, task, assignment, binding)?;
        if cp.epoch != epoch || digest != checkpoint_digest {
            return Err("MCP_COMPLETION_CANDIDATE_CHANGED".into());
        }
        if cp.status == "completed" {
            let prior:Option<String>=tx.query_row("SELECT certificate_json FROM mcp_completion_certificates WHERE tenant=?1 AND task_id=?2",params![tenant,task],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
            if prior.as_deref() != Some(encoded.as_str()) {
                return Err("MCP_COMPLETION_ALREADY_FINALIZED".into());
            }
            tx.commit().map_err(|e| e.to_string())?;
            return Ok(false);
        }
        if expires_at <= now() {
            return Err("MCP_COMPLETION_EXPIRED".into());
        }
        tx.execute("INSERT INTO mcp_completion_certificates(tenant,task_id,certificate_json) VALUES(?1,?2,?3)",params![tenant,task,encoded]).map_err(|e|e.to_string())?;
        tx.execute("UPDATE task_sessions SET status='completed',updated_at=?3 WHERE tenant=?1 AND task_id=?2",params![tenant,task,now()]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(true)
    }

    fn complete_mcp_history(cp: &TaskCheckpoint) -> bool {
        if !Self::legacy_restricted(cp) || cp.messages.len() < 2 {
            return false;
        }
        let mut outstanding = std::collections::BTreeSet::new();
        for msg in cp.messages.iter().skip(1) {
            match msg["role"].as_str() {
                Some("user") if outstanding.is_empty() => {}
                Some("assistant") if outstanding.is_empty() => {
                    if let Some(calls) = msg.get("tool_calls") {
                        if !calls.is_null() {
                            let Some(calls) = calls.as_array() else {
                                return false;
                            };
                            for call in calls {
                                let Some(id) = call["id"].as_str().filter(|s| !s.is_empty()) else {
                                    return false;
                                };
                                if !outstanding.insert(id) {
                                    return false;
                                }
                            }
                        }
                    }
                }
                Some("tool") => {
                    let Some(id) = msg["tool_call_id"].as_str() else {
                        return false;
                    };
                    if !outstanding.remove(id) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        outstanding.is_empty()
    }

    fn load_graph(
        conn: &Connection,
        tenant: &str,
        task: &str,
    ) -> Result<Option<GraphCheckpoint>, String> {
        let raw: Option<String> = conn
            .query_row(
                "SELECT graph_json FROM restricted_mcp_graph WHERE tenant=?1 AND task_id=?2",
                params![tenant, task],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        raw.map(|raw| {
            if raw.len() > 512 * 1024 {
                return Err("MCP_GRAPH_CHECKPOINT_TOO_LARGE".into());
            }
            let graph: GraphCheckpoint =
                serde_json::from_str(&raw).map_err(|_| "MCP_GRAPH_CHECKPOINT_INVALID")?;
            graph.validate()?;
            Ok(graph)
        })
        .transpose()
    }

    pub fn mcp_graph(
        &self,
        tenant: &str,
        task: &str,
        epoch: u64,
    ) -> Result<Option<GraphCheckpoint>, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        let valid:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM task_sessions WHERE tenant=?1 AND task_id=?2 AND epoch=?3 AND status IN ('running','ready','paused'))",params![tenant,task,epoch as i64],|r|r.get(0)).map_err(|e|e.to_string())?;
        if !valid {
            return Err("MCP_GRAPH_STALE_EPOCH".into());
        }
        let graph = Self::load_graph(&tx, tenant, task)?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(graph)
    }

    /// Persist the plan, prior complete conversation and pending marker atomically.
    /// The caller has already durably reserved the full graph budget.
    pub fn mcp_begin_graph(
        &mut self,
        cp: &TaskCheckpoint,
        binding: &str,
        graph: &GraphCheckpoint,
    ) -> Result<(), String> {
        graph.validate()?;
        if cp.status != "running"
            || !Self::complete_mcp_history(cp)
            || graph.nodes.iter().any(|n| *n != GraphNodeState::Ready)
        {
            return Err("MCP_GRAPH_CHECKPOINT_INVALID".into());
        }
        let encoded = serde_json::to_string(&cp.messages).map_err(|e| e.to_string())?;
        let raw = serde_json::to_string(graph).map_err(|e| e.to_string())?;
        if raw.len() > 512 * 1024 {
            return Err("MCP_GRAPH_CHECKPOINT_TOO_LARGE".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_not_revoked(&tx, &cp.tenant, &cp.task_id)?;
        let old = Self::load_checkpoint(&tx, &cp.tenant, &cp.task_id)?
            .ok_or("MCP_RECOVERY_TASK_MISSING")?;
        if old.epoch != cp.epoch
            || old.status != "running"
            || old.principal != cp.principal
            || old.purpose != cp.purpose
            || old.workspace != cp.workspace
            || !Self::restricted_marker(&tx, &cp.tenant, &cp.task_id)?
        {
            return Err("MCP_GRAPH_STALE_EPOCH".into());
        }
        let changed=tx.execute("UPDATE restricted_mcp_recovery SET state='pending' WHERE tenant=?1 AND task_id=?2 AND binding=?3 AND state='safe'",params![cp.tenant,cp.task_id,binding]).map_err(|e|e.to_string())?;
        if changed != 1 {
            return Err("MCP_GRAPH_RECOVERY_FENCE_DENIED".into());
        }
        tx.execute(
            "INSERT INTO restricted_mcp_graph(tenant,task_id,graph_json) VALUES(?1,?2,?3)",
            params![cp.tenant, cp.task_id, raw],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("UPDATE task_sessions SET messages_json=?1,updated_at=?2 WHERE tenant=?3 AND task_id=?4 AND epoch=?5",params![encoded,now() as i64,cp.tenant,cp.task_id,cp.epoch as i64]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// A node can move Ready -> Started -> Finished or Ready -> Skipped.
    /// Started is persisted before invocation; a crash never replays it.
    pub fn mcp_graph_node(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        digest: &str,
        index: usize,
        next: GraphNodeState,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_not_revoked(&tx, tenant, task)?;
        let valid:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM task_sessions t JOIN restricted_mcp_recovery r ON t.tenant=r.tenant AND t.task_id=r.task_id WHERE t.tenant=?1 AND t.task_id=?2 AND t.epoch=?3 AND t.status='running' AND r.state='pending')",params![tenant,task,epoch as i64],|r|r.get(0)).map_err(|e|e.to_string())?;
        if !valid {
            return Err("MCP_GRAPH_STALE_EPOCH".into());
        }
        let mut graph =
            Self::load_graph(&tx, tenant, task)?.ok_or("MCP_GRAPH_CHECKPOINT_MISSING")?;
        if graph.digest != digest {
            return Err("MCP_GRAPH_DIGEST_MISMATCH".into());
        }
        let old = graph
            .nodes
            .get_mut(index)
            .ok_or("MCP_GRAPH_NODE_INDEX_INVALID")?;
        let allowed = match (&*old, &next) {
            (GraphNodeState::Ready, GraphNodeState::Started) => true,
            (GraphNodeState::Started, GraphNodeState::Finished { result }) => {
                matches!(result["status"].as_str(), Some("ok" | "denied"))
            }
            (GraphNodeState::Ready, GraphNodeState::Finished { result }) => {
                result["status"] == "skipped"
            }
            _ => false,
        };
        if !allowed {
            return Err("MCP_GRAPH_NODE_TRANSITION_DENIED".into());
        }
        *old = next;
        let raw = serde_json::to_string(&graph).map_err(|e| e.to_string())?;
        if raw.len() > 512 * 1024 {
            return Err("MCP_GRAPH_CHECKPOINT_TOO_LARGE".into());
        }
        tx.execute(
            "UPDATE restricted_mcp_graph SET graph_json=?1 WHERE tenant=?2 AND task_id=?3",
            params![raw, tenant, task],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Commit a complete conversation and a recoverable boundary in one transaction.
    /// A blocked or ambiguous batch can never be made safe by a later checkpoint.
    pub fn mcp_boundary(
        &mut self,
        cp: &TaskCheckpoint,
        binding: &str,
        verified_batch: bool,
    ) -> Result<(), String> {
        if cp.status != "running" || !Self::complete_mcp_history(cp) {
            return Err("MCP_RECOVERY_HISTORY_INVALID".into());
        }
        let encoded = serde_json::to_string(&cp.messages).map_err(|e| e.to_string())?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_not_revoked(&tx, &cp.tenant, &cp.task_id)?;
        let old = Self::load_checkpoint(&tx, &cp.tenant, &cp.task_id)?
            .ok_or("MCP_RECOVERY_TASK_MISSING")?;
        if old.epoch != cp.epoch
            || old.status != "running"
            || old.principal != cp.principal
            || old.purpose != cp.purpose
            || old.workspace != cp.workspace
            || !Self::restricted_marker(&tx, &cp.tenant, &cp.task_id)?
        {
            return Err("MCP_RECOVERY_STALE_OR_SCOPE_MISMATCH".into());
        }
        let current: Option<(String, String)> = tx
            .query_row(
                "SELECT binding,state FROM restricted_mcp_recovery WHERE tenant=?1 AND task_id=?2",
                params![cp.tenant, cp.task_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(graph) = Self::load_graph(&tx, &cp.tenant, &cp.task_id)? {
            let last = cp.messages.last().ok_or("MCP_GRAPH_HISTORY_INVALID")?;
            let assistant = cp
                .messages
                .get(cp.messages.len().saturating_sub(2))
                .ok_or("MCP_GRAPH_HISTORY_INVALID")?;
            if !graph.terminal()
                || graph.verified() != verified_batch
                || assistant["role"] != "assistant"
                || assistant["tool_calls"] != serde_json::json!([graph.call])
                || last["role"] != "tool"
                || last["tool_call_id"] != graph.call["id"]
            {
                return Err("MCP_GRAPH_NOT_FINALIZED".into());
            }
            tx.execute(
                "DELETE FROM restricted_mcp_graph WHERE tenant=?1 AND task_id=?2",
                params![cp.tenant, cp.task_id],
            )
            .map_err(|e| e.to_string())?;
        }
        let state = match current {
            None if verified_batch => "safe",
            Some((pin, state)) if pin == binding => {
                if state == "blocked" || !verified_batch {
                    "blocked"
                } else {
                    "safe"
                }
            }
            _ => return Err("MCP_RECOVERY_BINDING_MISMATCH".into()),
        };
        tx.execute(
            "INSERT INTO restricted_mcp_recovery(tenant,task_id,binding,state) VALUES(?1,?2,?3,?4)
            ON CONFLICT(tenant,task_id) DO UPDATE SET state=excluded.state",
            params![cp.tenant, cp.task_id, binding, state],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("UPDATE task_sessions SET status=?1,run_id=?2,approval_id=NULL,messages_json=?3,updated_at=?4
            WHERE tenant=?5 AND task_id=?6 AND epoch=?7",
            params![cp.status,cp.run_id,encoded,now() as i64,cp.tenant,cp.task_id,cp.epoch as i64]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Mark a batch as potentially executed before any source dispatch. If the
    /// process dies, the pending marker bars resumption. Blocked stays blocked.
    pub fn mcp_begin_batch(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        binding: &str,
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_not_revoked(&tx, tenant, task)?;
        let changed=tx.execute("UPDATE restricted_mcp_recovery SET state=CASE WHEN state='blocked' THEN 'blocked' ELSE 'pending' END
            WHERE tenant=?1 AND task_id=?2 AND binding=?3 AND state IN ('safe','blocked')
            AND EXISTS(SELECT 1 FROM task_sessions WHERE tenant=?1 AND task_id=?2 AND epoch=?4 AND status='running')",
            params![tenant,task,binding,epoch as i64]).map_err(|e|e.to_string())?;
        if changed != 1 {
            return Err("MCP_RECOVERY_BATCH_FENCE_DENIED".into());
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Status is scoped like the claim, but never changes the epoch or exposes history.
    pub fn restricted_mcp_recovery_status(
        &self,
        tenant: &str,
        task: &str,
        principal: &str,
        purpose: &str,
        workspace: &str,
        binding: &str,
    ) -> Result<Value, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        let cp = Self::load_checkpoint(&tx, tenant, task)?.ok_or("MCP_RECOVERY_TASK_MISSING")?;
        if cp.principal != principal
            || cp.purpose != purpose
            || cp.workspace != workspace
            || !(Self::restricted_marker(&tx, tenant, task)? || Self::legacy_restricted(&cp))
        {
            return Err("MCP_RECOVERY_SCOPE_MISMATCH".into());
        }
        let record: Option<(String, String)> = tx
            .query_row(
                "SELECT binding,state FROM restricted_mcp_recovery WHERE tenant=?1 AND task_id=?2",
                params![tenant, task],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let state = match record {
            Some((pin, state)) if pin == binding => state,
            Some(_) => return Err("MCP_RECOVERY_BINDING_MISMATCH".into()),
            None => "legacy_or_uninitialized".into(),
        };
        let graph = Self::load_graph(&tx, tenant, task)?;
        let recoverable = (state == "safe" || (state == "pending" && graph.is_some()))
            && matches!(cp.status.as_str(), "running" | "paused")
            && Self::complete_mcp_history(&cp)
            && Self::restricted_marker(&tx, tenant, task)?
            && !Self::dispatch_owns_task(&tx, tenant, task, false)?;
        let attempts: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM restricted_mcp_restarts WHERE tenant=?1 AND task_id=?2",
                params![tenant, task],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let node_states = graph.as_ref().map(|g| {
            g.nodes
                .iter()
                .map(|n| match n {
                    GraphNodeState::Ready => "ready",
                    GraphNodeState::Started => "started",
                    GraphNodeState::Uncertain => "uncertain",
                    GraphNodeState::Finished { result } => {
                        result["status"].as_str().unwrap_or("invalid")
                    }
                })
                .collect::<Vec<_>>()
        });
        let value = serde_json::json!({"graphNodeStates":node_states,"restartAttempts":attempts,"restartLimit":MAX_MCP_RESTARTS,"supervisorRestartAvailable":recoverable && attempts<MAX_MCP_RESTARTS,"taskId":task,"epoch":cp.epoch,"taskStatus":cp.status,
            "recoveryState":state,"recoverable":recoverable,"networkInvoked":false});
        tx.commit().map_err(|e| e.to_string())?;
        Ok(value)
    }

    /// Reserve a restart against the exact crashed epoch. No retry allowance
    /// is restored by restarting the supervisor. This never changes task ownership.
    pub fn reserve_mcp_restart(
        &mut self,
        tenant: &str,
        task: &str,
        epoch: u64,
        binding: &str,
        signal: i32,
    ) -> Result<u32, String> {
        if !matches!(signal, 4 | 6 | 7 | 8 | 9 | 11) {
            return Err("MCP_SUPERVISOR_SIGNAL_NOT_RESTARTABLE".into());
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_not_revoked(&tx, tenant, task)?;
        let cp = Self::load_checkpoint(&tx, tenant, task)?.ok_or("MCP_RECOVERY_TASK_MISSING")?;
        let state:Option<String>=tx.query_row("SELECT state FROM restricted_mcp_recovery WHERE tenant=?1 AND task_id=?2 AND binding=?3",params![tenant,task,binding],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        let safe = state.as_deref() == Some("safe")
            || (state.as_deref() == Some("pending")
                && Self::load_graph(&tx, tenant, task)?.is_some());
        if !safe
            || cp.epoch != epoch
            || !matches!(cp.status.as_str(), "running" | "paused")
            || !Self::complete_mcp_history(&cp)
            || !Self::restricted_marker(&tx, tenant, task)?
            || Self::dispatch_owns_task(&tx, tenant, task, false)?
        {
            return Err("MCP_SUPERVISOR_RECONCILIATION_REQUIRED".into());
        }
        let count: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM restricted_mcp_restarts WHERE tenant=?1 AND task_id=?2",
                params![tenant, task],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if count >= MAX_MCP_RESTARTS {
            return Err("MCP_SUPERVISOR_RESTART_LIMIT".into());
        }
        let attempt = count + 1;
        tx.execute("INSERT INTO restricted_mcp_restarts(tenant,task_id,attempt,epoch,signal,created_at) VALUES(?1,?2,?3,?4,?5,?6)",params![tenant,task,attempt,epoch as i64,signal,now() as i64]).map_err(|_|"MCP_SUPERVISOR_RESTART_ALREADY_RESERVED")?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(attempt)
    }

    /// Only an explicitly restricted, identically authorized session may claim
    /// a clean boundary. Legacy, uncertain and completed tasks cannot resume.
    pub fn claim_restricted_mcp(
        &mut self,
        tenant: &str,
        task: &str,
        principal: &str,
        purpose: &str,
        workspace: &str,
        binding: &str,
    ) -> Result<TaskCheckpoint, String> {
        self.claim_restricted_mcp_expected(
            tenant, task, principal, purpose, workspace, binding, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn claim_restricted_mcp_expected(
        &mut self,
        tenant: &str,
        task: &str,
        principal: &str,
        purpose: &str,
        workspace: &str,
        binding: &str,
        expected_epoch: Option<u64>,
    ) -> Result<TaskCheckpoint, String> {
        self.claim_restricted_mcp_dispatched(
            tenant,
            task,
            principal,
            purpose,
            workspace,
            binding,
            expected_epoch,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn claim_restricted_mcp_dispatched(
        &mut self,
        tenant: &str,
        task: &str,
        principal: &str,
        purpose: &str,
        workspace: &str,
        binding: &str,
        expected_epoch: Option<u64>,
        dispatch_attempt: Option<u32>,
    ) -> Result<TaskCheckpoint, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        Self::require_mcp_dispatch_claim(&tx, tenant, task, dispatch_attempt)?;
        Self::require_not_revoked(&tx, tenant, task)?;
        let mut cp =
            Self::load_checkpoint(&tx, tenant, task)?.ok_or("MCP_RECOVERY_TASK_MISSING")?;
        if expected_epoch.is_some_and(|e| e != cp.epoch) {
            return Err("MCP_SUPERVISOR_EPOCH_CHANGED".into());
        }
        let state:Option<String>=tx.query_row("SELECT state FROM restricted_mcp_recovery WHERE tenant=?1 AND task_id=?2 AND binding=?3",params![tenant,task,binding],|r|r.get(0)).optional().map_err(|e|e.to_string())?;
        let safe = state.as_deref() == Some("safe")
            || (state.as_deref() == Some("pending")
                && Self::load_graph(&tx, tenant, task)?.is_some());
        if !safe
            || !Self::restricted_marker(&tx, tenant, task)?
            || !Self::complete_mcp_history(&cp)
            || !matches!(cp.status.as_str(), "running" | "paused")
            || cp.principal != principal
            || cp.purpose != purpose
            || cp.workspace != workspace
            || Self::dispatch_owns_task(&tx, tenant, task, false)?
        {
            return Err("MCP_RESTRICTED_RESUME_REQUIRES_RECONCILIATION".into());
        }
        if let Some(mut graph) = Self::load_graph(&tx, tenant, task)? {
            for node in &mut graph.nodes {
                if *node == GraphNodeState::Started {
                    *node = GraphNodeState::Uncertain;
                }
            }
            let raw = serde_json::to_string(&graph).map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE restricted_mcp_graph SET graph_json=?1 WHERE tenant=?2 AND task_id=?3",
                params![raw, tenant, task],
            )
            .map_err(|e| e.to_string())?;
        }
        let next = i64::try_from(cp.epoch)
            .ok()
            .and_then(|v| v.checked_add(1))
            .ok_or("MCP_RECOVERY_EPOCH_EXHAUSTED")?;
        let updated = now();
        tx.execute(
            "UPDATE task_sessions SET epoch=?1,updated_at=?2 WHERE tenant=?3 AND task_id=?4",
            params![next, updated as i64, tenant, task],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        cp.epoch = next as u64;
        cp.updated_at = updated;
        Ok(cp)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn checkpoint(
        &mut self,
        tenant: &str,
        task_id: &str,
        epoch: u64,
        status: &str,
        run_id: Option<&str>,
        approval_id: Option<&str>,
        principal: &str,
        purpose: &str,
        workspace: &str,
        messages: &[Value],
    ) -> Result<(), String> {
        let encoded = serde_json::to_string(messages).map_err(|e| e.to_string())?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if !matches!(status, "failed" | "cancelled") {
            Self::require_not_revoked(&tx, tenant, task_id)?;
        }
        if !Self::restricted_marker(&tx, tenant, task_id)? {
            Self::require_mcp_dispatch_claim(&tx, tenant, task_id, None)?;
        }
        let assigned:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM mcp_manager_assignments WHERE tenant=?1 AND task_id=?2)",params![tenant,task_id],|r|r.get(0)).map_err(|e|e.to_string())?;
        if assigned {
            if status == "completed" {
                return Err("MCP_COMPLETION_CERTIFICATE_REQUIRED".into());
            }
            if Self::load_checkpoint(&tx, tenant, task_id)?.is_some_and(|cp| {
                matches!(cp.status.as_str(), "awaiting_certification" | "completed")
            }) {
                return Err("MCP_COMPLETION_CANDIDATE_FROZEN".into());
            }
            if status == "awaiting_certification" {
                let safe:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM restricted_mcp_recovery WHERE tenant=?1 AND task_id=?2 AND state='safe')",params![tenant,task_id],|r|r.get(0)).map_err(|e|e.to_string())?;
                if !safe {
                    return Err("MCP_COMPLETION_RECOVERY_UNSAFE".into());
                }
            }
        } else if status == "awaiting_certification" {
            return Err("MCP_COMPLETION_ASSIGNMENT_REQUIRED".into());
        }
        let current_epoch: Option<i64> = tx
            .query_row(
                "SELECT epoch FROM task_sessions WHERE tenant=?1 AND task_id=?2",
                params![tenant, task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some(cur) = current_epoch {
            if (epoch as i64) < cur {
                return Err(format!("stale worker epoch {epoch} < persisted {cur}"));
            }
        }
        if Self::load_graph(&tx, tenant, task_id)?.is_some() {
            return Err("MCP_GRAPH_CHECKPOINT_REQUIRES_ATOMIC_FINALIZATION".into());
        }
        if status == "ready"
            && (Self::restricted_marker(&tx, tenant, task_id)?
                || Self::load_checkpoint(&tx, tenant, task_id)?
                    .as_ref()
                    .is_some_and(Self::legacy_restricted))
        {
            return Err("MCP_RESTRICTED_TASK_ALREADY_EXISTS: reconciliation required".into());
        }
        if status == "ready" && epoch == 1 && Self::dispatch_owns_task(&tx, tenant, task_id, false)?
        {
            return Err(format!(
                "task '{task_id}' was assigned to an intake delivery; use resume"
            ));
        }
        tx.execute(
            "INSERT INTO task_sessions(tenant,task_id,epoch,status,run_id,approval_id,principal,purpose,workspace,messages_json,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(tenant,task_id) DO UPDATE SET
               epoch=excluded.epoch,
               status=excluded.status,
               run_id=excluded.run_id,
               approval_id=excluded.approval_id,
               messages_json=excluded.messages_json,
               updated_at=excluded.updated_at",
            params![
                tenant,
                task_id,
                epoch as i64,
                status,
                run_id,
                approval_id,
                principal,
                purpose,
                workspace,
                encoded,
                now() as i64
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Require the current session generation without modifying state.
    /// The caller must still fence writes atomically at their commit boundary.
    pub fn require_epoch(&self, tenant: &str, task_id: &str, epoch: u64) -> Result<(), String> {
        Self::require_not_revoked(&self.conn, tenant, task_id)?;
        let matches: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM task_sessions WHERE tenant=?1 AND task_id=?2 AND epoch=?3)",
            params![tenant, task_id, epoch as i64],
            |row| row.get(0),
        ).map_err(|error| error.to_string())?;
        if !matches {
            return Err("stale or missing task epoch; execution refused".into());
        }
        Ok(())
    }

    pub fn record_step(
        &mut self,
        tenant: &str,
        task_id: &str,
        epoch: u64,
        step_idx: usize,
        kind: &str,
        payload: &Value,
    ) -> Result<(), String> {
        let json = serde_json::to_string(payload).map_err(|e| e.to_string())?;
        // Fence the step and write it in one SQLite statement; a worker that
        // has lost ownership cannot publish new execution progress.
        let inserted = self
            .conn
            .execute(
                "INSERT INTO task_steps(tenant,task_id,epoch,step_idx,kind,payload_json,created_at)
                 SELECT ?1,?2,?3,?4,?5,?6,?7
                 WHERE EXISTS (
                     SELECT 1 FROM task_sessions WHERE tenant=?1 AND task_id=?2 AND epoch=?3
                 )",
                params![
                    tenant,
                    task_id,
                    epoch as i64,
                    step_idx as i64,
                    kind,
                    json,
                    now() as i64
                ],
            )
            .map_err(|e| e.to_string())?;
        if inserted != 1 {
            return Err("stale or missing task epoch; step was not recorded".into());
        }
        Ok(())
    }

    pub fn claim_resume_epoch(&mut self, tenant: &str, task_id: &str) -> Result<u64, String> {
        self.claim_checkpoint(tenant, task_id)?
            .map(|checkpoint| checkpoint.epoch)
            .ok_or_else(|| format!("no durable checkpoint for task '{task_id}'"))
    }

    /// Load and fence the same version of the checkpoint in one transaction.
    pub fn claim_checkpoint(
        &mut self,
        tenant: &str,
        task_id: &str,
    ) -> Result<Option<TaskCheckpoint>, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let Some(mut checkpoint) = Self::load_checkpoint(&tx, tenant, task_id)? else {
            return Ok(None);
        };
        if Self::restricted_marker(&tx, tenant, task_id)? || Self::legacy_restricted(&checkpoint) {
            return Err("MCP_RESTRICTED_RESUME_REQUIRES_RECONCILIATION".into());
        }
        if checkpoint.status == "killed" {
            return Err(format!("task '{task_id}' was killed by fleet control"));
        }
        if Self::dispatch_owns_task(&tx, tenant, task_id, true)? {
            return Err(format!(
                "intake delivery for task '{task_id}' is in flight or requires reconciliation"
            ));
        }
        let next = i64::try_from(checkpoint.epoch)
            .ok()
            .and_then(|epoch| epoch.checked_add(1))
            .ok_or_else(|| format!("task '{task_id}' has exhausted its checkpoint epochs"))?;
        let updated = now();
        tx.execute(
            "UPDATE task_sessions SET epoch=?1, updated_at=?2 WHERE tenant=?3 AND task_id=?4",
            params![next, updated as i64, tenant, task_id],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        checkpoint.epoch = next as u64;
        checkpoint.updated_at = updated;
        Ok(Some(checkpoint))
    }

    /// Tasks of this tenant and worktree whose last checkpoint was taken in the
    /// middle of a turn, newest first. A live process leaves the same mark, so
    /// callers check that nothing holds the task before calling it interrupted.
    pub fn mid_turn(&self, tenant: &str, workspace: &str) -> Result<Vec<String>, String> {
        let mut query = self
            .conn
            .prepare(
                "SELECT task_id FROM task_sessions
                 WHERE tenant=?1 AND workspace=?2 AND status='running'
                 ORDER BY updated_at DESC LIMIT 20",
            )
            .map_err(|e| e.to_string())?;
        let rows = query
            .query_map(params![tenant, workspace], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn load(&self, tenant: &str, task_id: &str) -> Result<Option<TaskCheckpoint>, String> {
        Self::load_checkpoint(&self.conn, tenant, task_id)
    }

    pub fn task_belongs_to(
        &self,
        tenant: &str,
        task_id: &str,
        principal: &str,
        workspace: &str,
    ) -> Result<bool, String> {
        Self::owns_conversation(&self.conn, tenant, task_id, principal, workspace)
    }

    fn owns_conversation(
        conn: &Connection,
        tenant: &str,
        task_id: &str,
        principal: &str,
        workspace: &str,
    ) -> Result<bool, String> {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM task_sessions
                 WHERE tenant=?1 AND task_id=?2 AND principal=?3 AND workspace=?4
                   AND NOT EXISTS(SELECT 1 FROM task_conversation_preferences
                       WHERE tenant=?1 AND task_id=?2 AND deleted=1))",
            params![tenant, task_id, principal, workspace],
            |row| row.get(0),
        )
        .map_err(|error| error.to_string())
    }

    /// Change an owned workspace conversation without changing its execution record.
    /// `None` marks the conversation deleted in the workspace.
    pub fn update_conversation(
        &self,
        tenant: &str,
        task_id: &str,
        principal: &str,
        workspace: &str,
        title: Option<&str>,
    ) -> Result<bool, String> {
        self.conn.execute(
            "INSERT INTO task_conversation_preferences (tenant,task_id,title,deleted)
             SELECT tenant,task_id,?5,?6 FROM task_sessions
             WHERE tenant=?1 AND task_id=?2 AND principal=?3 AND workspace=?4
             ON CONFLICT(tenant,task_id) DO UPDATE SET title=excluded.title, deleted=excluded.deleted
             WHERE task_conversation_preferences.deleted=0",
            params![tenant, task_id, principal, workspace, title, title.is_none()],
        ).map(|changed| changed > 0).map_err(|error| error.to_string())
    }

    pub fn conversation(
        &self,
        tenant: &str,
        task_id: &str,
        limit: usize,
    ) -> Result<Vec<Value>, String> {
        let mut query = self
            .conn
            .prepare(
                "SELECT position,entry_json FROM task_conversation WHERE tenant=?1 AND task_id=?2
             ORDER BY position DESC LIMIT ?3",
            )
            .map_err(|error| error.to_string())?;
        let rows = query
            .query_map(params![tenant, task_id, limit], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|error| error.to_string())?;
        let mut entries = rows
            .map(|row| {
                let (position, encoded) = row.map_err(|error| error.to_string())?;
                let mut entry: Value =
                    serde_json::from_str(&encoded).map_err(|error| error.to_string())?;
                entry
                    .as_object_mut()
                    .ok_or("invalid conversation entry")?
                    .insert(
                        "historyPosition".into(),
                        Value::String(position.to_string()),
                    );
                Ok::<_, String>(entry)
            })
            .collect::<Result<Vec<_>, _>>()?;
        entries.reverse();
        Ok(entries)
    }

    pub fn append_conversation(
        &self,
        tenant: &str,
        task_id: &str,
        entry: &Value,
    ) -> Result<i64, String> {
        self.conn
            .execute(
                "INSERT INTO task_conversation (tenant, task_id, entry_json) VALUES (?1, ?2, ?3)",
                params![tenant, task_id, entry.to_string()],
            )
            .map(|_| self.conn.last_insert_rowid())
            .map_err(|error| error.to_string())
    }

    pub fn seed_conversation(
        &mut self,
        tenant: &str,
        task_id: &str,
        entries: &[Value],
    ) -> Result<(), String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| error.to_string())?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM task_conversation WHERE tenant=?1 AND task_id=?2)",
                params![tenant, task_id],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        if !exists {
            let mut insert = tx.prepare("INSERT INTO task_conversation (tenant, task_id, entry_json) VALUES (?1, ?2, ?3)")
                .map_err(|error| error.to_string())?;
            for entry in entries {
                insert
                    .execute(params![tenant, task_id, entry.to_string()])
                    .map_err(|error| error.to_string())?;
            }
        }
        tx.commit().map_err(|error| error.to_string())
    }

    pub fn canvas(&self, tenant: &str, task_id: &str) -> Result<TaskCanvas, String> {
        self.conn
            .query_row(
                "SELECT revision, markdown FROM task_canvases WHERE tenant=?1 AND task_id=?2",
                params![tenant, task_id],
                |row| {
                    Ok(TaskCanvas {
                        revision: row.get(0)?,
                        markdown: row.get(1)?,
                    })
                },
            )
            .optional()
            .map(|canvas| canvas.unwrap_or_default())
            .map_err(|error| error.to_string())
    }

    pub fn save_canvas(
        &self,
        tenant: &str,
        task_id: &str,
        expected: i64,
        markdown: &str,
    ) -> Result<bool, String> {
        let changed = if expected == 0 {
            self.conn.execute(
                "INSERT INTO task_canvases (tenant, task_id, revision, markdown)
                 VALUES (?1, ?2, 1, ?3) ON CONFLICT (tenant, task_id) DO NOTHING",
                params![tenant, task_id, markdown],
            )
        } else {
            self.conn.execute(
                "UPDATE task_canvases SET markdown=?4, revision=revision+1
                 WHERE tenant=?1 AND task_id=?2 AND revision=?3",
                params![tenant, task_id, expected, markdown],
            )
        };
        changed
            .map(|rows| rows == 1)
            .map_err(|error| error.to_string())
    }

    fn dispatch_owns_task(
        conn: &Connection,
        tenant: &str,
        task_id: &str,
        unfinished_only: bool,
    ) -> Result<bool, String> {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM dispatch_deliveries
             WHERE tenant=?1 AND task_id=?2 AND (?3=0 OR turn_status IS NULL))",
            params![tenant, task_id, unfinished_only],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())
    }

    fn load_checkpoint(
        conn: &Connection,
        tenant: &str,
        task_id: &str,
    ) -> Result<Option<TaskCheckpoint>, String> {
        let row = conn
            .query_row(
                "SELECT epoch,status,run_id,approval_id,principal,purpose,workspace,messages_json,updated_at
                 FROM task_sessions WHERE tenant=?1 AND task_id=?2",
                params![tenant, task_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((
            epoch,
            status,
            run_id,
            approval_id,
            principal,
            purpose,
            workspace,
            messages_json,
            updated_at,
        )) = row
        else {
            return Ok(None);
        };
        let messages: Vec<Value> = serde_json::from_str(&messages_json)
            .map_err(|e| format!("corrupt task checkpoint messages: {e}"))?;
        Ok(Some(TaskCheckpoint {
            tenant: tenant.into(),
            task_id: task_id.into(),
            epoch: u64::try_from(epoch)
                .ok()
                .filter(|epoch| *epoch > 0)
                .ok_or("corrupt task checkpoint epoch")?,
            status,
            run_id,
            approval_id,
            principal,
            purpose,
            workspace,
            messages,
            updated_at: updated_at.max(0) as u64,
        }))
    }

    pub fn list(
        &self,
        tenant: &str,
        status_filter: Option<&str>,
    ) -> Result<Vec<TaskSummary>, String> {
        self.list_for(tenant, status_filter, None)
    }

    pub fn list_for(
        &self,
        tenant: &str,
        status_filter: Option<&str>,
        owner: Option<(&str, &str)>,
    ) -> Result<Vec<TaskSummary>, String> {
        Ok(self
            .list_rows(tenant, status_filter, owner)?
            .into_iter()
            .map(|(task, _)| task)
            .collect())
    }

    pub fn list_conversations(
        &self,
        tenant: &str,
        status_filter: Option<&str>,
        principal: &str,
        workspace: &str,
    ) -> Result<Vec<(TaskSummary, Option<String>)>, String> {
        self.list_rows(tenant, status_filter, Some((principal, workspace)))
    }

    fn list_rows(
        &self,
        tenant: &str,
        status_filter: Option<&str>,
        owner: Option<(&str, &str)>,
    ) -> Result<Vec<(TaskSummary, Option<String>)>, String> {
        let (principal, workspace) = owner.map_or((None, None), |(principal, workspace)| {
            (Some(principal), Some(workspace))
        });
        let mut out = Vec::new();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT s.task_id,s.epoch,s.status,s.run_id,s.approval_id,s.principal,s.updated_at,p.title
                 FROM task_sessions s LEFT JOIN task_conversation_preferences p USING(tenant,task_id)
                 WHERE s.tenant=?1 AND (?2 IS NULL OR (s.principal=?2 AND s.workspace=?3 AND p.deleted IS NOT 1))
                 ORDER BY s.updated_at DESC LIMIT 200",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![tenant, principal, workspace], |r| {
                Ok((
                    TaskSummary {
                        tenant: tenant.into(),
                        task_id: r.get(0)?,
                        epoch: r.get::<_, i64>(1)?.max(0) as u64,
                        status: r.get(2)?,
                        run_id: r.get(3)?,
                        approval_id: r.get(4)?,
                        principal: r.get(5)?,
                        updated_at: r.get::<_, i64>(6)?.max(0) as u64,
                    },
                    r.get(7)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        for row in rows {
            let item = row.map_err(|e| e.to_string())?;
            if status_filter.is_none_or(|f| item.0.status == f) {
                out.push(item);
            }
        }
        Ok(out)
    }

    /// The first message a person sent in a task, as saved text (a JSON string when the
    /// content was a list of parts). `None` when the task is unknown, has no person message
    /// yet, or its saved transcript cannot be read. Read-only: used to name tasks for display.
    pub fn first_user_text(&self, tenant: &str, task_id: &str) -> Result<Option<String>, String> {
        let text: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT COALESCE(
                    (SELECT CAST(substr(json_extract(c.entry_json,'$.text'),1,2000) AS TEXT)
                       FROM task_conversation AS c
                      WHERE c.tenant=task_sessions.tenant AND c.task_id=task_sessions.task_id
                        AND json_extract(c.entry_json,'$.kind')='you' ORDER BY c.position LIMIT 1),
                    CASE WHEN json_valid(messages_json) THEN
                    (SELECT CAST(substr(json_extract(m.value,'$.content'),1,2000) AS TEXT)
                       FROM json_each(task_sessions.messages_json) AS m
                      WHERE json_extract(m.value,'$.role')='user' LIMIT 1)
                    END)
                 FROM task_sessions WHERE tenant=?1 AND task_id=?2",
                params![tenant, task_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(text.flatten())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn begin_effect(
        &mut self,
        tenant: &str,
        task_id: &str,
        epoch: u64,
        idempotency_key: &str,
        tool: &str,
        resource: &str,
        payload_digest: &str,
    ) -> Result<EffectGate, String> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        // Legacy intake rows have no task session; retain their reconciliation
        // path only. All agent effects require a matching durable owner.
        let current: Option<i64> = tx
            .query_row(
                "SELECT epoch FROM task_sessions WHERE tenant=?1 AND task_id=?2",
                params![tenant, task_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| error.to_string())?;
        if current != Some(epoch as i64) && !(current.is_none() && tool == "intake.dispatch") {
            return Err("stale or missing task epoch; effect claim refused".into());
        }
        let existing: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT status, result_json, payload_digest
                 FROM effect_intents WHERE tenant=?1 AND task_id=?2 AND idempotency_key=?3",
                params![tenant, task_id, idempotency_key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some((status, result_json, saved_digest)) = existing {
            if saved_digest != payload_digest {
                return Err("idempotency key reused with mismatched payload digest".into());
            }
            if status == "applied" {
                let parsed = result_json
                    .as_deref()
                    .map(serde_json::from_str)
                    .transpose()
                    .map_err(|e| e.to_string())?;
                return Ok(EffectGate::AlreadyApplied(parsed));
            }
            if status == "in_flight" {
                return Ok(EffectGate::InFlight);
            }
        }
        tx.execute(
            "INSERT INTO effect_intents(tenant,task_id,idempotency_key,epoch,tool,resource,payload_digest,status,result_json,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,'in_flight',NULL,?8)
             ON CONFLICT(tenant,task_id,idempotency_key) DO UPDATE SET
               epoch=excluded.epoch, status='in_flight', result_json=NULL, updated_at=excluded.updated_at",
            params![
                tenant,
                task_id,
                idempotency_key,
                epoch as i64,
                tool,
                resource,
                payload_digest,
                now() as i64
            ],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(EffectGate::Proceed)
    }

    /// Finalize only an in-flight effect belonging to the current generation.
    /// Ownership loss leaves the claim unresolved for reconciliation, not retry.
    pub fn finish_effect_fenced(
        &mut self,
        tenant: &str,
        task_id: &str,
        epoch: u64,
        idempotency_key: &str,
        applied: bool,
        result: Option<&Value>,
    ) -> Result<(), String> {
        let status = if applied { "applied" } else { "failed" };
        let encoded = result
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| e.to_string())?;
        let updated = self
            .conn
            .execute(
                "UPDATE effect_intents SET status=?1, result_json=?2, updated_at=?3
             WHERE tenant=?4 AND task_id=?5 AND idempotency_key=?6 AND epoch=?7
               AND status='in_flight' AND EXISTS (
                 SELECT 1 FROM task_sessions WHERE tenant=?4 AND task_id=?5 AND epoch=?7
               )",
                params![
                    status,
                    encoded,
                    now() as i64,
                    tenant,
                    task_id,
                    idempotency_key,
                    epoch as i64
                ],
            )
            .map_err(|error| error.to_string())?;
        if updated != 1 {
            return Err("stale, absent or finalized effect claim; reconciliation required".into());
        }
        Ok(())
    }

    /// Compatibility for legacy intake records, which did not have a session.
    pub fn finish_effect(
        &mut self,
        tenant: &str,
        task_id: &str,
        idempotency_key: &str,
        applied: bool,
        result: Option<&Value>,
    ) -> Result<(), String> {
        let status = if applied { "applied" } else { "failed" };
        let result_json = result
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| e.to_string())?;
        let updated = self
            .conn
            .execute(
                "UPDATE effect_intents SET status=?1, result_json=?2, updated_at=?3
                 WHERE tenant=?4 AND task_id=?5 AND idempotency_key=?6
                   AND tool='intake.dispatch' AND status='in_flight'
                   AND NOT EXISTS (SELECT 1 FROM task_sessions WHERE tenant=?4 AND task_id=?5)",
                params![
                    status,
                    result_json,
                    now() as i64,
                    tenant,
                    task_id,
                    idempotency_key
                ],
            )
            .map_err(|e| e.to_string())?;
        if updated != 1 {
            return Err("legacy effect completion refused".into());
        }
        Ok(())
    }

    pub fn kill_tenant(&mut self, tenant: &str) -> Result<usize, String> {
        self.conn
            .execute(
                "UPDATE task_sessions SET status='killed', epoch=epoch+1, updated_at=?1
                 WHERE tenant=?2 AND status != 'completed'",
                params![now() as i64, tenant],
            )
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn recovery_checkpoint(task: &str) -> TaskCheckpoint {
        TaskCheckpoint {
            tenant: "tenant".into(),
            task_id: task.into(),
            epoch: 1,
            status: "running".into(),
            run_id: Some("run".into()),
            approval_id: None,
            principal: "human".into(),
            purpose: "SOFTWARE_DEV".into(),
            workspace: ".".into(),
            messages: vec![
                json!({"role":"system","content":"You are Jani in restricted public MCP mode."}),
                json!({"role":"user","content":"read"}),
            ],
            updated_at: 0,
        }
    }

    fn put_session(store: &TaskStore, task: &str, messages_json: &str) {
        store
            .conn
            .execute(
                "INSERT INTO task_sessions
                 (tenant,task_id,epoch,status,principal,purpose,workspace,messages_json,updated_at)
                 VALUES ('tenant',?1,1,'ready','human','SOFTWARE_DEV','.',?2,0)",
                params![task, messages_json],
            )
            .unwrap();
    }

    #[test]
    fn first_user_text_skips_system_and_tolerates_bad_transcripts() {
        let dir = crate::test_temp_dir("jani-first-user-text");
        let store = TaskStore::open(&dir).unwrap();
        put_session(
            &store,
            "plain",
            &json!([
                {"role":"system","content":"You are Jani."},
                {"role":"user","content":"Map this project"},
                {"role":"user","content":"second ask"}
            ])
            .to_string(),
        );
        put_session(
            &store,
            "parts",
            &json!([{"role":"user","content":[{"type":"text","text":"Find the biggest risks"}]}])
                .to_string(),
        );
        put_session(
            &store,
            "no-user",
            &json!([{"role":"system","content":"x"}]).to_string(),
        );
        put_session(&store, "broken", "this is not json");

        assert_eq!(
            store.first_user_text("tenant", "plain").unwrap().as_deref(),
            Some("Map this project")
        );
        let parts = store.first_user_text("tenant", "parts").unwrap().unwrap();
        assert!(parts.contains("Find the biggest risks"), "{parts}");
        assert_eq!(store.first_user_text("tenant", "no-user").unwrap(), None);
        assert_eq!(store.first_user_text("tenant", "broken").unwrap(), None);
        assert_eq!(store.first_user_text("tenant", "missing").unwrap(), None);
        assert_eq!(
            store.first_user_text("other-tenant", "plain").unwrap(),
            None
        );
    }

    fn start_recovery(store: &mut TaskStore, cp: &TaskCheckpoint) {
        store.start_restricted_mcp(cp).unwrap();
        store
            .checkpoint(
                &cp.tenant,
                &cp.task_id,
                cp.epoch,
                "running",
                cp.run_id.as_deref(),
                None,
                &cp.principal,
                &cp.purpose,
                &cp.workspace,
                &cp.messages,
            )
            .unwrap();
        store.mcp_boundary(cp, "binding", true).unwrap();
    }

    #[test]
    fn signed_assignment_admission_nonce_and_revocation_are_durable() {
        let dir = crate::test_temp_dir("jani-manager-assignment");
        let mut store = TaskStore::open(&dir).unwrap();
        let mut cp = recovery_checkpoint("assigned");
        let digest = "a".repeat(64);
        store
            .start_restricted_mcp_assigned(&cp, Some((&digest, "nonce")))
            .unwrap();
        assert!(store
            .check_mcp_assignment("tenant", "assigned", None)
            .is_err());
        assert!(store
            .check_mcp_assignment("tenant", "assigned", Some("wrong"))
            .is_err());
        assert!(store
            .check_mcp_assignment("tenant", "assigned", Some(&digest))
            .is_ok());
        let other = recovery_checkpoint("other");
        assert!(store
            .start_restricted_mcp_assigned(&other, Some((&digest, "nonce")))
            .is_err());
        assert!(store.load("tenant", "other").unwrap().is_none());
        cp.status = "running".into();
        store
            .checkpoint(
                "tenant",
                "assigned",
                1,
                "running",
                Some("run"),
                None,
                "human",
                "SOFTWARE_DEV",
                ".",
                &cp.messages,
            )
            .unwrap();
        store.mcp_boundary(&cp, "binding", true).unwrap();
        assert!(store
            .revoke_mcp_assignment("tenant", "assigned", "wrong")
            .is_err());
        assert!(store
            .revoke_mcp_assignment("tenant", "assigned", &digest)
            .unwrap());
        assert!(!store
            .revoke_mcp_assignment("tenant", "assigned", &digest)
            .unwrap());
        drop(store);
        let mut store = TaskStore::open(&dir).unwrap();
        assert!(store
            .check_mcp_assignment("tenant", "assigned", Some(&digest))
            .is_err());
        assert!(store.require_epoch("tenant", "assigned", 1).is_err());
        assert!(store
            .claim_restricted_mcp(
                "tenant",
                "assigned",
                "human",
                "SOFTWARE_DEV",
                ".",
                "binding"
            )
            .is_err());
        assert!(store
            .reserve_mcp_restart("tenant", "assigned", 1, "binding", 9)
            .is_err());
        assert!(store
            .mcp_begin_batch("tenant", "assigned", 1, "binding")
            .is_err());
        assert!(store
            .checkpoint(
                "tenant",
                "assigned",
                1,
                "completed",
                None,
                None,
                "human",
                "SOFTWARE_DEV",
                ".",
                &cp.messages
            )
            .is_err());
        let ordinary = recovery_checkpoint("unassigned");
        store.start_restricted_mcp(&ordinary).unwrap();
        assert!(store
            .revoke_mcp_assignment("tenant", "unassigned", &digest)
            .is_err());
        assert!(store
            .revoke_mcp_assignment("tenant", "unstarted", &digest)
            .unwrap());
        assert!(store
            .revoke_mcp_assignment("tenant", "unstarted", "wrong")
            .is_err());
        assert!(store
            .start_restricted_mcp_assigned(
                &recovery_checkpoint("unstarted"),
                Some((&digest, "fresh"))
            )
            .is_err());
        assert!(store
            .check_mcp_assignment("another", "assigned", None)
            .is_ok());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn graph_checkpoint_is_atomic_and_never_reopens_terminal_nodes() {
        let dir = crate::test_temp_dir("jani-graph-store");
        let mut store = TaskStore::open(&dir).unwrap();
        let mut cp = recovery_checkpoint("task");
        start_recovery(&mut store, &cp);
        let graph = GraphCheckpoint {
            call: json!({"id":"graph","type":"function","function":{"name":"mcp_read_plan","arguments":"{}"}}),
            digest: "a".repeat(64),
            nodes: vec![GraphNodeState::Ready; 2],
        };
        store.mcp_begin_graph(&cp, "binding", &graph).unwrap();
        assert!(store.mcp_begin_graph(&cp, "binding", &graph).is_err());
        assert!(store.mcp_boundary(&cp, "binding", true).is_err());
        assert!(store
            .checkpoint(
                "tenant",
                "task",
                1,
                "completed",
                None,
                None,
                "human",
                "SOFTWARE_DEV",
                ".",
                &cp.messages
            )
            .is_err());
        assert!(store
            .mcp_graph_node(
                "tenant",
                "task",
                1,
                &graph.digest,
                0,
                GraphNodeState::Finished {
                    result: json!({"status":"ok"})
                }
            )
            .is_err());
        assert!(store
            .mcp_graph_node(
                "tenant",
                "task",
                1,
                &"b".repeat(64),
                0,
                GraphNodeState::Started
            )
            .is_err());
        assert!(store
            .mcp_graph_node(
                "tenant",
                "task",
                1,
                &graph.digest,
                2,
                GraphNodeState::Started
            )
            .is_err());
        for i in 0..2 {
            store
                .mcp_graph_node(
                    "tenant",
                    "task",
                    1,
                    &graph.digest,
                    i,
                    GraphNodeState::Started,
                )
                .unwrap();
            assert!(store
                .mcp_graph_node(
                    "tenant",
                    "task",
                    1,
                    &graph.digest,
                    i,
                    GraphNodeState::Started
                )
                .is_err());
            store
                .mcp_graph_node(
                    "tenant",
                    "task",
                    1,
                    &graph.digest,
                    i,
                    GraphNodeState::Finished {
                        result: json!({"status":"ok"}),
                    },
                )
                .unwrap();
            assert!(store
                .mcp_graph_node(
                    "tenant",
                    "task",
                    1,
                    &graph.digest,
                    i,
                    GraphNodeState::Started
                )
                .is_err());
        }
        drop(store);
        let mut store = TaskStore::open(&dir).unwrap();
        cp = store
            .claim_restricted_mcp("tenant", "task", "human", "SOFTWARE_DEV", ".", "binding")
            .unwrap();
        assert_eq!(cp.epoch, 2);
        assert!(store.mcp_boundary(&cp, "binding", true).is_err());
        cp.messages
            .push(json!({"role":"assistant","tool_calls":[graph.call]}));
        cp.messages
            .push(json!({"role":"tool","tool_call_id":"graph","content":"verified results"}));
        assert!(store.mcp_boundary(&cp, "binding", false).is_err());
        store.mcp_boundary(&cp, "binding", true).unwrap();
        assert!(store.mcp_graph("tenant", "task", 2).unwrap().is_none());
        assert!(store
            .claim_restricted_mcp("tenant", "task", "human", "SOFTWARE_DEV", ".", "binding")
            .is_ok());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn supervised_restart_is_durable_epoch_bound_and_lifetime_limited() {
        let dir = crate::test_temp_dir("jani-mcp-supervised-restarts");
        let mut store = TaskStore::open(&dir).unwrap();
        let cp = recovery_checkpoint("task");
        start_recovery(&mut store, &cp);
        assert!(store
            .reserve_mcp_restart("tenant", "task", 1, "binding", 15)
            .is_err());
        assert!(store
            .reserve_mcp_restart("tenant", "task", 1, "changed", 9)
            .is_err());
        assert!(store
            .reserve_mcp_restart("tenant", "task", 2, "binding", 9)
            .is_err());
        for epoch in 1..=3 {
            assert_eq!(
                store
                    .reserve_mcp_restart("tenant", "task", epoch, "binding", 9)
                    .unwrap(),
                epoch as u32
            );
            assert!(store
                .reserve_mcp_restart("tenant", "task", epoch, "binding", 9)
                .is_err());
            drop(store);
            store = TaskStore::open(&dir).unwrap();
            assert!(store
                .claim_restricted_mcp_expected(
                    "tenant",
                    "task",
                    "human",
                    "SOFTWARE_DEV",
                    ".",
                    "binding",
                    Some(epoch + 1)
                )
                .is_err());
            let cp = store
                .claim_restricted_mcp_expected(
                    "tenant",
                    "task",
                    "human",
                    "SOFTWARE_DEV",
                    ".",
                    "binding",
                    Some(epoch),
                )
                .unwrap();
            assert_eq!(cp.epoch, epoch + 1);
        }
        assert_eq!(
            store
                .reserve_mcp_restart("tenant", "task", 4, "binding", 9)
                .unwrap_err(),
            "MCP_SUPERVISOR_RESTART_LIMIT"
        );
        let status = store
            .restricted_mcp_recovery_status(
                "tenant",
                "task",
                "human",
                "SOFTWARE_DEV",
                ".",
                "binding",
            )
            .unwrap();
        assert_eq!(status["restartAttempts"], 3);
        let pending = recovery_checkpoint("pending");
        start_recovery(&mut store, &pending);
        store
            .mcp_begin_batch("tenant", "pending", 1, "binding")
            .unwrap();
        assert!(store
            .reserve_mcp_restart("tenant", "pending", 1, "binding", 9)
            .is_err());
        store.mcp_boundary(&pending, "binding", false).unwrap();
        assert!(store
            .reserve_mcp_restart("tenant", "pending", 1, "binding", 9)
            .is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mcp_recovery_claim_fences_old_epoch_and_preserves_completed_history() {
        let dir = crate::test_temp_dir("jani-mcp-recovery");
        let mut store = TaskStore::open(&dir).unwrap();
        let mut cp = recovery_checkpoint("task");
        start_recovery(&mut store, &cp);
        store
            .mcp_begin_batch("tenant", "task", 1, "binding")
            .unwrap();
        cp.messages
            .push(json!({"role":"assistant","tool_calls":[{"id":"read-1"}]}));
        assert!(store.mcp_boundary(&cp, "binding", true).is_err());
        assert!(store
            .claim_restricted_mcp("tenant", "task", "human", "SOFTWARE_DEV", ".", "binding")
            .is_err());
        cp.messages.push(
            json!({"role":"tool","tool_call_id":"read-1","content":"verified public result"}),
        );
        store.mcp_boundary(&cp, "binding", true).unwrap();
        drop(store);
        let mut store = TaskStore::open(&dir).unwrap();
        for (principal, purpose, workspace, binding) in [
            ("other", "SOFTWARE_DEV", ".", "binding"),
            ("human", "OTHER", ".", "binding"),
            ("human", "SOFTWARE_DEV", "/other", "binding"),
            ("human", "SOFTWARE_DEV", ".", "changed"),
        ] {
            assert!(store
                .claim_restricted_mcp("tenant", "task", principal, purpose, workspace, binding)
                .is_err());
        }
        assert!(store.claim_checkpoint("tenant", "task").is_err());
        let saved = store
            .claim_restricted_mcp("tenant", "task", "human", "SOFTWARE_DEV", ".", "binding")
            .unwrap();
        assert_eq!(saved.epoch, 2);
        assert_eq!(saved.messages, cp.messages);
        assert!(store
            .mcp_begin_batch("tenant", "task", 1, "binding")
            .is_err());
        assert!(store.mcp_boundary(&cp, "binding", true).is_err());
        store
            .mcp_begin_batch("tenant", "task", 2, "binding")
            .unwrap();
        assert!(store
            .claim_restricted_mcp("tenant", "task", "human", "SOFTWARE_DEV", ".", "binding")
            .is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mcp_recovery_blocks_uncertain_batches_permanently_and_legacy_tasks() {
        let dir = crate::test_temp_dir("jani-mcp-recovery-blocked");
        let mut store = TaskStore::open(&dir).unwrap();
        let cp = recovery_checkpoint("task");
        start_recovery(&mut store, &cp);
        store
            .mcp_begin_batch("tenant", "task", 1, "binding")
            .unwrap();
        store.mcp_boundary(&cp, "binding", false).unwrap();
        store
            .mcp_begin_batch("tenant", "task", 1, "binding")
            .unwrap();
        store.mcp_boundary(&cp, "binding", true).unwrap();
        drop(store);
        let mut store = TaskStore::open(&dir).unwrap();
        assert!(store
            .claim_restricted_mcp("tenant", "task", "human", "SOFTWARE_DEV", ".", "binding")
            .is_err());
        let legacy = recovery_checkpoint("legacy");
        store.start_restricted_mcp(&legacy).unwrap();
        store
            .checkpoint(
                "tenant",
                "legacy",
                1,
                "running",
                None,
                None,
                "human",
                "SOFTWARE_DEV",
                ".",
                &legacy.messages,
            )
            .unwrap();
        assert!(store
            .claim_restricted_mcp("tenant", "legacy", "human", "SOFTWARE_DEV", ".", "binding")
            .is_err());
        let cp = recovery_checkpoint("killed");
        start_recovery(&mut store, &cp);
        store.kill_tenant("tenant").unwrap();
        assert!(store
            .claim_restricted_mcp("tenant", "killed", "human", "SOFTWARE_DEV", ".", "binding")
            .is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restricted_mcp_mode_survives_restart_and_denies_ordinary_resume() {
        let dir = crate::test_temp_dir("jani-restricted-mcp-mode");
        let mut store = TaskStore::open(&dir).unwrap();
        let cp = TaskCheckpoint {
            tenant: "tenant".into(),
            task_id: "task".into(),
            epoch: 1,
            status: "ready".into(),
            run_id: None,
            approval_id: None,
            principal: "human".into(),
            purpose: "SOFTWARE_DEV".into(),
            workspace: ".".into(),
            messages: vec![],
            updated_at: 0,
        };
        store.start_restricted_mcp(&cp).unwrap();
        store
            .checkpoint(
                "tenant",
                "task",
                1,
                "running",
                Some("run"),
                None,
                "human",
                "SOFTWARE_DEV",
                ".",
                &[],
            )
            .unwrap();
        drop(store);
        let mut store = TaskStore::open(&dir).unwrap();
        assert!(store.is_restricted_mcp("tenant", "task").unwrap());
        assert!(!store.is_restricted_mcp("other", "task").unwrap());
        assert!(store.start_restricted_mcp(&cp).is_err());
        assert!(store.claim_checkpoint("tenant", "task").is_err());
        assert!(store
            .checkpoint(
                "tenant",
                "task",
                1,
                "ready",
                None,
                None,
                "human",
                "SOFTWARE_DEV",
                ".",
                &[]
            )
            .is_err());
        assert_eq!(
            store.load("tenant", "task").unwrap().unwrap().status,
            "running"
        );
        store.checkpoint("tenant","legacy",1,"ready",None,None,"human","SOFTWARE_DEV",".",&[json!({"role":"system","content":"You are Jani in restricted public MCP mode. Legacy."})]).unwrap();
        assert!(store.is_restricted_mcp("tenant", "legacy").unwrap());
        assert!(store.claim_checkpoint("tenant", "legacy").is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dispatch_rolls_back_partial_claim_and_requires_exact_terminal_checkpoint() {
        let dir = std::env::temp_dir().join(format!("jani-dispatch-store-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut store = TaskStore::open(&dir).unwrap();
        let request = DispatchRequest {
            tenant: "team",
            task_id: "task",
            principal: "worker",
            purpose: "SOFTWARE_DEV",
            workspace: ".",
            delivery_key: "delivery",
            request_digest: "digest",
            source: "github",
            delivery_id: "delivery",
        };
        store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER block_claim BEFORE INSERT ON dispatch_deliveries
             BEGIN SELECT RAISE(ABORT, 'fixture claim failure'); END;",
            )
            .unwrap();
        assert!(store
            .claim_dispatch(&request)
            .unwrap_err()
            .contains("fixture claim failure"));
        assert!(store.load("team", "task").unwrap().is_none());
        store
            .conn
            .execute_batch("DROP TRIGGER block_claim")
            .unwrap();
        assert_eq!(
            store.claim_dispatch(&request).unwrap(),
            DispatchClaim::Acquired
        );
        assert!(store
            .start_dispatch_session("team", "task", "wrong", &[])
            .is_err());
        store
            .start_dispatch_session("team", "task", "delivery", &[])
            .unwrap();
        assert!(store
            .start_dispatch_session("team", "task", "delivery", &[])
            .is_err());
        assert!(store
            .complete_dispatch(&request, "run-1")
            .unwrap_err()
            .contains("no matching final checkpoint"));
        store
            .checkpoint(
                "team",
                "task",
                1,
                "waiting_approval",
                Some("run-1"),
                Some("approval-1"),
                "worker",
                "SOFTWARE_DEV",
                ".",
                &[],
            )
            .unwrap();
        assert!(store.complete_dispatch(&request, "wrong-run").is_err());
        store
            .conn
            .execute_batch(
                "CREATE TEMP TRIGGER block_completion BEFORE UPDATE ON dispatch_deliveries
             BEGIN SELECT RAISE(ABORT, 'fixture completion failure'); END;",
            )
            .unwrap();
        assert!(store
            .complete_dispatch(&request, "run-1")
            .unwrap_err()
            .contains("fixture completion failure"));
        assert!(store
            .claim_dispatch(&request)
            .unwrap_err()
            .contains("requires reconciliation"));
        assert!(store
            .claim_checkpoint("team", "task")
            .unwrap_err()
            .contains("requires reconciliation"));
        store
            .conn
            .execute_batch("DROP TRIGGER block_completion")
            .unwrap();
        store.complete_dispatch(&request, "run-1").unwrap();
        assert_eq!(
            store.claim_dispatch(&request).unwrap(),
            DispatchClaim::Completed {
                turn_status: "waiting_approval".into()
            }
        );
        assert!(store.complete_dispatch(&request, "run-1").is_err());
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_corrupt_checkpoint_cannot_be_claimed_or_advanced() {
        let dir =
            std::env::temp_dir().join(format!("jani-corrupt-checkpoint-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut store = TaskStore::open(&dir).unwrap();
        store
            .checkpoint(
                "team",
                "task",
                1,
                "ready",
                None,
                None,
                "worker",
                "SOFTWARE_DEV",
                ".",
                &[],
            )
            .unwrap();
        store.conn.execute(
            "UPDATE task_sessions SET messages_json='invalid JSON' WHERE tenant=?1 AND task_id=?2",
            params!["team", "task"],
        ).unwrap();
        assert!(store
            .claim_resume_epoch("team", "task")
            .unwrap_err()
            .contains("corrupt task checkpoint"));
        let epoch: i64 = store
            .conn
            .query_row(
                "SELECT epoch FROM task_sessions WHERE tenant=?1 AND task_id=?2",
                params!["team", "task"],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(epoch, 1);
        drop(store);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn checkpoints_epoch_fencing_and_idempotency_work() {
        let dir = std::env::temp_dir().join(format!("jani-tasks-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut store = TaskStore::open(&dir).unwrap();
        let msgs = vec![json!({"role": "user", "content": "fix bug"})];
        store
            .checkpoint(
                "t1",
                "task-1",
                1,
                "suspended_approval",
                Some("run-1"),
                Some("apr-1"),
                "u1",
                "SOFTWARE_DEV",
                ".",
                &msgs,
            )
            .unwrap();
        let loaded = store.load("t1", "task-1").unwrap().unwrap();
        assert_eq!(loaded.epoch, 1);
        assert_eq!(loaded.approval_id.as_deref(), Some("apr-1"));
        assert_eq!(loaded.messages.len(), 1);
        store
            .record_step("t1", "task-1", 1, 0, "tool_call", &json!({}))
            .unwrap();
        assert!(store
            .record_step("foreign", "task-1", 1, 0, "tool_call", &json!({}))
            .is_err());

        let recovered = store.claim_checkpoint("t1", "task-1").unwrap().unwrap();
        assert_eq!(recovered.epoch, 2);
        assert_eq!(recovered.messages, loaded.messages);
        assert_eq!(recovered.approval_id, loaded.approval_id);
        assert!(store
            .record_step("t1", "task-1", 1, 1, "tool_call", &json!({}))
            .is_err());
        assert!(store
            .record_step("t1", "task-1", 3, 1, "tool_call", &json!({}))
            .is_err());
        store
            .record_step("t1", "task-1", 2, 1, "tool_call", &json!({}))
            .unwrap();
        let count: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM task_steps", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
        assert!(store.claim_checkpoint("t1", "missing").unwrap().is_none());
        assert!(store
            .checkpoint(
                "t1",
                "task-1",
                1,
                "running",
                None,
                None,
                "u1",
                "SOFTWARE_DEV",
                ".",
                &msgs
            )
            .is_err());

        assert_eq!(
            store
                .begin_effect("t1", "task-1", 2, "idem-1", "repo.write", "repo:a.rs", "d1")
                .unwrap(),
            EffectGate::Proceed
        );
        assert_eq!(
            store
                .begin_effect("t1", "task-1", 2, "idem-1", "repo.write", "repo:a.rs", "d1")
                .unwrap(),
            EffectGate::InFlight
        );
        let res = json!({"written": true});
        store
            .finish_effect_fenced("t1", "task-1", 2, "idem-1", true, Some(&res))
            .unwrap();
        assert_eq!(
            store
                .begin_effect("t1", "task-1", 2, "idem-1", "repo.write", "repo:a.rs", "d1")
                .unwrap(),
            EffectGate::AlreadyApplied(Some(res))
        );
        assert!(store
            .begin_effect(
                "t1",
                "task-1",
                2,
                "idem-1",
                "repo.write",
                "repo:a.rs",
                "different"
            )
            .is_err());

        assert!(store
            .finish_effect_fenced("t1", "task-1", 2, "idem-1", false, None)
            .is_err());
        assert!(store
            .begin_effect(
                "t1",
                "task-1",
                1,
                "stale-new",
                "repo.write",
                "repo:a.rs",
                "d"
            )
            .is_err());
        assert!(store
            .begin_effect(
                "foreign",
                "task-1",
                2,
                "foreign",
                "repo.write",
                "repo:a.rs",
                "d"
            )
            .is_err());
        assert_eq!(
            store
                .begin_effect("t1", "task-1", 2, "pending", "repo.write", "repo:a.rs", "d")
                .unwrap(),
            EffectGate::Proceed
        );
        let epoch = store.claim_resume_epoch("t1", "task-1").unwrap();
        assert_eq!(epoch, 3);
        assert!(store
            .finish_effect_fenced("t1", "task-1", 2, "pending", true, None)
            .is_err());
        assert!(store
            .finish_effect_fenced("t1", "task-1", 3, "pending", true, None)
            .is_err());
        assert!(store
            .finish_effect("t1", "task-1", "pending", true, None)
            .is_err());
        assert_eq!(
            store
                .begin_effect("t1", "task-1", 3, "pending", "repo.write", "repo:a.rs", "d")
                .unwrap(),
            EffectGate::InFlight
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
