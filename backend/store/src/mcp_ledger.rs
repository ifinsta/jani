//! Single-host MCP invocation fence. A reservation survives failure or crash;
//! it is never automatically retried. This is not remote exactly-once delivery.
use crate::{harden, now, safe};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{fs, path::Path};

#[derive(Debug)]
pub struct WorkEvidence {
    pub request_digest: String,
    pub verified_at: u64,
    pub call: serde_json::Value,
    pub response: serde_json::Value,
}

pub struct Ledger {
    db: Connection,
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Ledger {
    /// The state directory must be controlled by the trusted invoking service,
    /// not an agent. A local operator who can replace it can bypass this fence.
    pub fn open(state: &Path) -> Result<Self, String> {
        safe(state)?;
        let dir = state.join("mcp-invocations");
        safe(&dir)?;
        let builder = {
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = builder;
                builder.mode(0o700);
                builder
            };
            builder
        };
        match builder.create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        let meta = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
        if !meta.is_dir() {
            return Err("MCP_LEDGER_DIRECTORY_UNSAFE".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err("MCP_LEDGER_DIRECTORY_NOT_PRIVATE".into());
            }
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            safe(&dir.join(format!("calls.sqlite3{suffix}")))?;
        }
        let db = Connection::open(dir.join("calls.sqlite3")).map_err(|e| e.to_string())?;
        harden(&db)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS invocation (
                effect_key TEXT PRIMARY KEY, request_digest TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('uncertain','verified')),
                reserved_at INTEGER NOT NULL, verified_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS work_evidence (
                effect_key TEXT PRIMARY KEY REFERENCES invocation(effect_key),
                binding TEXT NOT NULL, call_json TEXT NOT NULL, response_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS work_evidence_binding ON work_evidence(binding);",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { db })
    }

    /// Atomically reserve the logical request before any transport activity.
    /// Retrying with a newly signed grant cannot remove the existing fence.
    pub fn reserve(&mut self, effect: &str, request: &str) -> Result<(), String> {
        if !digest(effect) || !digest(request) {
            return Err("MCP_LEDGER_DIGEST_INVALID".into());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO invocation(effect_key,request_digest,state,reserved_at)
             VALUES(?1,?2,'uncertain',?3)",
                params![effect, request, now()],
            )
            .map_err(|e| e.to_string())?;
        if inserted != 1 {
            return Err("MCP_REPLAY_OR_RECONCILIATION_REQUIRED".into());
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn verified(&mut self, effect: &str, request: &str) -> Result<(), String> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let changed = tx
            .execute(
                "UPDATE invocation SET state='verified',verified_at=?3
             WHERE effect_key=?1 AND request_digest=?2 AND state='uncertain'",
                params![effect, request, now()],
            )
            .map_err(|e| e.to_string())?;
        if changed != 1 {
            return Err("MCP_LEDGER_TRANSITION_DENIED".into());
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Persist signed response and exact authorized request atomically with
    /// the verified transition. Only the restricted gateway calls this.
    pub fn verified_work(
        &mut self,
        effect: &str,
        request: &str,
        binding: &str,
        call: &serde_json::Value,
        response: &serde_json::Value,
        verified_at: u64,
    ) -> Result<(), String> {
        if !digest(effect) || !digest(request) || !digest(binding) || verified_at > now() {
            return Err("MCP_WORK_EVIDENCE_INVALID".into());
        }
        let call = serde_json::to_string(call).map_err(|e| e.to_string())?;
        let response = serde_json::to_string(response).map_err(|e| e.to_string())?;
        if call.len() > 128 * 1024 || response.len() > 1024 * 1024 {
            return Err("MCP_WORK_EVIDENCE_TOO_LARGE".into());
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let count: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM work_evidence WHERE binding=?1",
                [binding],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if count >= 128 {
            return Err("MCP_WORK_EVIDENCE_LIMIT".into());
        }
        let changed=tx.execute("UPDATE invocation SET state='verified',verified_at=?3 WHERE effect_key=?1 AND request_digest=?2 AND state='uncertain' AND reserved_at<=?3",params![effect,request,verified_at]).map_err(|e|e.to_string())?;
        if changed != 1 {
            return Err("MCP_LEDGER_TRANSITION_DENIED".into());
        }
        tx.execute("INSERT INTO work_evidence(effect_key,binding,call_json,response_json) VALUES(?1,?2,?3,?4)",params![effect,binding,call,response]).map_err(|e|e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn work_evidence(&self, binding: &str) -> Result<Vec<WorkEvidence>, String> {
        if !digest(binding) {
            return Err("MCP_WORK_EVIDENCE_INVALID".into());
        }
        let mut statement=self.db.prepare("SELECT i.request_digest,i.verified_at,w.call_json,w.response_json FROM work_evidence w JOIN invocation i ON i.effect_key=w.effect_key WHERE w.binding=?1 AND i.state='verified' ORDER BY i.effect_key LIMIT 129").map_err(|e|e.to_string())?;
        let mut rows = statement.query([binding]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let call: String = row.get(2).map_err(|e| e.to_string())?;
            let response: String = row.get(3).map_err(|e| e.to_string())?;
            if out.len() >= 128 || call.len() > 128 * 1024 || response.len() > 1024 * 1024 {
                return Err("MCP_WORK_EVIDENCE_LIMIT".into());
            }
            out.push(WorkEvidence {
                request_digest: row.get(0).map_err(|e| e.to_string())?,
                verified_at: row.get(1).map_err(|e| e.to_string())?,
                call: serde_json::from_str(&call).map_err(|_| "MCP_WORK_EVIDENCE_INVALID")?,
                response: serde_json::from_str(&response)
                    .map_err(|_| "MCP_WORK_EVIDENCE_INVALID")?,
            });
        }
        Ok(out)
    }

    pub fn status(&self, effect: &str) -> Result<Option<String>, String> {
        self.db
            .query_row(
                "SELECT state FROM invocation WHERE effect_key=?1",
                [effect],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn crash_fence_and_concurrent_reservation() {
        let dir = crate::test_temp_dir("jani-mcp-fence");
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let mut ledger = Ledger::open(&dir).unwrap();
        ledger.reserve(&a, &b).unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir).unwrap();
        assert_eq!(ledger.status(&a).unwrap().as_deref(), Some("uncertain"));
        assert!(ledger.reserve(&a, &c).is_err());
        assert!(ledger.verified(&a, &c).is_err());
        ledger.verified(&a, &b).unwrap();
        assert_eq!(ledger.status(&a).unwrap().as_deref(), Some("verified"));
        assert!(ledger.reserve(&a, &b).is_err());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let dir = dir.clone();
            let barrier = barrier.clone();
            let b = b.clone();
            let c = c.clone();
            threads.push(std::thread::spawn(move || {
                let mut ledger = Ledger::open(&dir).unwrap();
                barrier.wait();
                ledger.reserve(&b, &c).is_ok()
            }));
        }
        let accepted: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(accepted.iter().filter(|v| **v).count(), 1);
        drop(ledger);
        fs::remove_dir_all(dir).unwrap();
    }
}
