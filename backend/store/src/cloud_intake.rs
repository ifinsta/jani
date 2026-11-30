//! Gateway-owned, single-host receipt inbox. Receipt acceptance is not task
//! admission, approval, or execution. Callers must resolve the principal.
use crate::{harden, now, safe};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

const MAX_RECEIPTS_PER_PRINCIPAL: i64 = 1000;
const MAX_RECEIPTS_TOTAL: i64 = 10_000;
const MAX_ENVELOPE_BYTES: usize = 128 * 1024;

pub struct ReceiptRequest<'a> {
    pub tenant: &'a str,
    pub principal: &'a str,
    pub source: &'a str,
    pub delivery: &'a str,
    pub digest: &'a str,
    pub envelope: &'a Value,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReceiptOutcome {
    Accepted(String),
    Duplicate(String),
    Conflict,
    Full,
}

pub struct Inbox {
    db: Connection,
}

fn valid_id(s: &str, limit: usize) -> bool {
    !s.is_empty()
        && s.len() <= limit
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn valid_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Inbox {
    /// The caller must provision a private, gateway-owned directory outside
    /// worker mounts. Never open this database in an agent-controlled path.
    pub fn open(dir: &Path) -> Result<Self, String> {
        safe(dir)?;
        if !fs::metadata(dir).map_err(|e| e.to_string())?.is_dir() {
            return Err("inbox directory required".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(dir)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o077
                != 0
            {
                return Err("inbox directory must be private".into());
            }
        }
        let path = dir.join("receipts.sqlite3");
        for suffix in ["", "-wal", "-shm", "-journal"] {
            safe(&dir.join(format!("receipts.sqlite3{suffix}")))?;
        }
        let db = Connection::open(&path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        harden(&db)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS receipt (
                tenant TEXT NOT NULL, principal TEXT NOT NULL,
                source TEXT NOT NULL, delivery TEXT NOT NULL,
                digest TEXT NOT NULL, receipt_id TEXT NOT NULL UNIQUE,
                envelope TEXT NOT NULL, received_at INTEGER NOT NULL,
                PRIMARY KEY(tenant, principal, source, delivery)
            );",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self { db })
    }

    /// Record one receipt in a FULL-synchronous SQLite transaction.
    /// Duplicate requests cannot reset a task or overwrite another envelope.
    pub fn accept(&mut self, r: ReceiptRequest<'_>) -> Result<ReceiptOutcome, String> {
        if !valid_id(r.tenant, 128)
            || !valid_digest(r.principal)
            || !valid_id(r.source, 64)
            || !valid_id(r.delivery, 96)
            || !valid_digest(r.digest)
            || !r.envelope.is_object()
        {
            return Err("invalid receipt identity".into());
        }
        let body = serde_json::to_string(r.envelope).map_err(|e| e.to_string())?;
        if body.len() > MAX_ENVELOPE_BYTES {
            return Err("receipt too large".into());
        }
        let key = serde_json::to_vec(&(r.tenant, r.principal, r.source, r.delivery))
            .map_err(|e| e.to_string())?;
        let receipt_id = format!("{:x}", Sha256::digest(key));
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT digest, receipt_id FROM receipt
             WHERE tenant=?1 AND principal=?2 AND source=?3 AND delivery=?4",
                params![r.tenant, r.principal, r.source, r.delivery],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if let Some((digest, id)) = existing {
            return Ok(if digest == r.digest {
                ReceiptOutcome::Duplicate(id)
            } else {
                ReceiptOutcome::Conflict
            });
        }
        let own: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM receipt WHERE tenant=?1 AND principal=?2",
                params![r.tenant, r.principal],
                |row| row.get(0),
            )
            .map_err(|e| e.to_string())?;
        let all: i64 = tx
            .query_row("SELECT COUNT(*) FROM receipt", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if own >= MAX_RECEIPTS_PER_PRINCIPAL || all >= MAX_RECEIPTS_TOTAL {
            return Ok(ReceiptOutcome::Full);
        }
        tx.execute(
            "INSERT INTO receipt(tenant, principal, source, delivery, digest, receipt_id, envelope, received_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![r.tenant, r.principal, r.source, r.delivery, r.digest, receipt_id, body, now()],
        ).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(ReceiptOutcome::Accepted(receipt_id))
    }

    /// Read only the server-selected principal's receipts, most recent first.
    pub fn list(&self, tenant: &str, principal: &str) -> Result<Vec<Value>, String> {
        if !valid_id(tenant, 128) || !valid_digest(principal) {
            return Err("invalid receipt scope".into());
        }
        let mut stmt = self
            .db
            .prepare(
                "SELECT receipt_id, envelope, received_at FROM receipt
             WHERE tenant=?1 AND principal=?2 ORDER BY received_at DESC, receipt_id LIMIT 50",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![tenant, principal], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        let mut result = Vec::new();
        for row in rows {
            let (id, body, at) = row.map_err(|e| e.to_string())?;
            let envelope: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
            result.push(json!({"receiptId":id,"receivedAt":at,"envelope":envelope,"executionEnabled":false}));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "jani-inbox-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn request<'a>(
        tenant: &'a str,
        principal: &'a str,
        digest: &'a str,
        body: &'a Value,
    ) -> ReceiptRequest<'a> {
        ReceiptRequest {
            tenant,
            principal,
            source: "fixture",
            delivery: "d1",
            digest,
            envelope: body,
        }
    }

    #[test]
    fn durable_receipt_scope_and_idempotency() {
        let temp = Temp::new();
        let principal = "a".repeat(64);
        let digest = "b".repeat(64);
        let other = "c".repeat(64);
        let body = json!({"prompt":"synthetic"});
        let mut db = Inbox::open(&temp.0).unwrap();
        let ReceiptOutcome::Accepted(id) = db
            .accept(request("org-a", &principal, &digest, &body))
            .unwrap()
        else {
            panic!("expected acceptance")
        };
        drop(db);
        let mut db = Inbox::open(&temp.0).unwrap();
        assert_eq!(
            db.accept(request("org-a", &principal, &digest, &body))
                .unwrap(),
            ReceiptOutcome::Duplicate(id.clone())
        );
        assert_eq!(
            db.accept(request("org-a", &principal, &other, &body))
                .unwrap(),
            ReceiptOutcome::Conflict
        );
        assert_eq!(db.list("org-a", &principal).unwrap()[0]["receiptId"], id);
        assert!(db.list("org-b", &principal).unwrap().is_empty());
        assert!(db.list("org-a", &other).unwrap().is_empty());
        assert!(matches!(
            db.accept(request("org-b", &principal, &digest, &body))
                .unwrap(),
            ReceiptOutcome::Accepted(_)
        ));
    }

    #[test]
    fn failed_insert_never_reports_acceptance() {
        let temp = Temp::new();
        let mut db = Inbox::open(&temp.0).unwrap();
        let principal = "a".repeat(64);
        let digest = "b".repeat(64);
        let body = json!({"fixture":true});
        db.db
            .execute_batch(
                "CREATE TEMP TRIGGER reject_receipt BEFORE INSERT ON receipt
            BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END;",
            )
            .unwrap();
        assert!(db
            .accept(request("org-a", &principal, &digest, &body))
            .is_err());
        assert!(db.list("org-a", &principal).unwrap().is_empty());
        db.db.execute_batch("DROP TRIGGER reject_receipt;").unwrap();
        assert!(matches!(
            db.accept(request("org-a", &principal, &digest, &body))
                .unwrap(),
            ReceiptOutcome::Accepted(_)
        ));
    }

    #[test]
    fn simultaneous_duplicate_has_one_acceptance() {
        let temp = Temp::new();
        let _initial = Inbox::open(&temp.0).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let path = temp.0.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                let mut db = Inbox::open(&path).unwrap();
                let principal = "a".repeat(64);
                let digest = "b".repeat(64);
                let body = json!({"fixture":true});
                barrier.wait();
                db.accept(request("org-a", &principal, &digest, &body))
                    .unwrap()
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, ReceiptOutcome::Accepted(_)))
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, ReceiptOutcome::Duplicate(_)))
                .count(),
            1
        );
    }
}
