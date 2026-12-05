//! Verified conversation copies. A branch has its own checkpoint and provenance.
use super::{now, TaskStore};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_ENTRIES: usize = 1_999;
const MAX_BYTES: usize = 2 * 1024 * 1024;

pub struct BranchRequest<'a> {
    pub tenant: &'a str,
    pub principal: &'a str,
    pub workspace: &'a str,
    pub purpose: &'a str,
    pub source: &'a str,
    pub position: i64,
    pub task_id: &'a str,
    pub title: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    source_task_id: String,
    source_position: i64,
    copied_through: i64,
    entry_count: usize,
    message_count: usize,
    retained_checkpoint: bool,
    digest: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchVerification {
    pub copy_matches: bool,
    pub source_matches: Option<bool>,
    pub digest: String,
}

impl TaskStore {
    /// The source read, the fork checkpoint, and its verified transcript commit together.
    pub fn branch_conversation(
        &mut self,
        request: BranchRequest<'_>,
        context: impl FnOnce(&[Value]) -> Result<Vec<Value>, String>,
    ) -> Result<Option<Value>, String> {
        let BranchRequest {
            tenant,
            principal,
            workspace,
            purpose,
            source,
            position,
            task_id,
            title,
        } = request;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if !Self::owns_conversation(&tx, tenant, source, principal, workspace)?
            || Self::restricted_marker(&tx, tenant, source)?
            || Self::load_checkpoint(&tx, tenant, source)?
                .as_ref()
                .is_some_and(Self::legacy_restricted)
        {
            return Ok(None);
        }
        let Some(prefix) = prefix(&tx, tenant, source, position)? else {
            return Ok(None);
        };
        if prefix.last().is_none_or(|entry| entry["kind"] != "jani") {
            return Ok(None);
        }
        let messages = context(&prefix)?;
        let encoded = serde_json::to_string(&messages).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO task_sessions(tenant,task_id,epoch,status,principal,purpose,workspace,messages_json,updated_at)
            VALUES(?1,?2,1,'ready',?3,?4,?5,?6,?7)", params![tenant,task_id,principal,purpose,workspace,encoded,now() as i64]).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO task_conversation_preferences(tenant,task_id,title) VALUES(?1,?2,?3)",
            params![tenant, task_id, title],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO task_conversation(tenant,task_id,entry_json)
            SELECT tenant,?3,entry_json FROM task_conversation WHERE tenant=?1 AND task_id=?2 AND position<=?4 ORDER BY position",
            params![tenant,source,task_id,position]).map_err(|e| e.to_string())?;
        let copied_through = tx.last_insert_rowid();
        let Some(copy) = self::prefix(&tx, tenant, task_id, copied_through)? else {
            return Err("The new conversation history could not be read back.".into());
        };
        if copy != prefix {
            return Err("The new conversation history did not match its source.".into());
        }
        let receipt = Receipt {
            source_task_id: source.into(),
            source_position: position,
            copied_through,
            entry_count: prefix.len(),
            message_count: messages.len(),
            retained_checkpoint: prefix.iter().any(|entry| entry["fromCheckpoint"] == true),
            digest: fingerprint(&prefix)?,
        };
        let encoded = serde_json::to_string(&receipt).map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO task_conversation_branches(tenant,task_id,receipt_json) VALUES(?1,?2,?3)",
            params![tenant, task_id, encoded],
        )
        .map_err(|e| e.to_string())?;
        let notice = json!({"kind":"branch","text":"Continued from an earlier reply.","at":now(),
            "sourceTaskId":source,"branchTaskId":task_id,"entryCount":receipt.entry_count,
            "messageCount":receipt.message_count,"retainedCheckpoint":receipt.retained_checkpoint});
        tx.execute(
            "INSERT INTO task_conversation(tenant,task_id,entry_json) VALUES(?1,?2,?3)",
            params![tenant, task_id, notice.to_string()],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(Some(
            json!({"taskId":task_id,"sourceTaskId":source,"digest":receipt.digest}),
        ))
    }

    pub fn is_conversation_branch(&self, tenant: &str, task_id: &str) -> Result<bool, String> {
        self.conn.query_row("SELECT EXISTS(SELECT 1 FROM task_conversation_branches WHERE tenant=?1 AND task_id=?2)",
            params![tenant,task_id], |r| r.get(0)).map_err(|e| e.to_string())
    }

    pub fn verify_conversation_branch(
        &self,
        tenant: &str,
        task_id: &str,
        principal: &str,
        workspace: &str,
    ) -> Result<Option<BranchVerification>, String> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| e.to_string())?;
        if !Self::owns_conversation(&tx, tenant, task_id, principal, workspace)? {
            return Ok(None);
        }
        let encoded: Option<String> = tx.query_row("SELECT receipt_json FROM task_conversation_branches WHERE tenant=?1 AND task_id=?2",
            params![tenant,task_id], |r| r.get(0)).optional().map_err(|e| e.to_string())?;
        let Some(encoded) = encoded else {
            return Ok(None);
        };
        let receipt: Receipt = serde_json::from_str(&encoded).map_err(|e| e.to_string())?;
        let check = |id, through| -> Result<bool, String> {
            let Some(entries) = prefix(&tx, tenant, id, through)? else {
                return Ok(false);
            };
            Ok(entries.len() == receipt.entry_count && fingerprint(&entries)? == receipt.digest)
        };
        let copy_matches = check(task_id, receipt.copied_through)?;
        let source_matches =
            if Self::owns_conversation(&tx, tenant, &receipt.source_task_id, principal, workspace)?
            {
                Some(check(&receipt.source_task_id, receipt.source_position)?)
            } else {
                None
            };
        Ok(Some(BranchVerification {
            copy_matches,
            source_matches,
            digest: receipt.digest,
        }))
    }
}

fn prefix(
    conn: &Connection,
    tenant: &str,
    task_id: &str,
    through: i64,
) -> Result<Option<Vec<Value>>, String> {
    let mut query = conn.prepare("SELECT position,entry_json FROM task_conversation WHERE tenant=?1 AND task_id=?2 AND position<=?3
        ORDER BY position LIMIT ?4").map_err(|e| e.to_string())?;
    let mut rows = query
        .query(params![tenant, task_id, through, MAX_ENTRIES + 1])
        .map_err(|e| e.to_string())?;
    let mut entries = Vec::new();
    let mut bytes = 0;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let position: i64 = row.get(0).map_err(|e| e.to_string())?;
        let entry: String = row.get(1).map_err(|e| e.to_string())?;
        bytes += entry.len();
        if bytes > MAX_BYTES || entries.len() == MAX_ENTRIES {
            return Ok(None);
        }
        entries.push(serde_json::from_str(&entry).map_err(|e| e.to_string())?);
        if position == through {
            return Ok(Some(entries));
        }
    }
    Ok(None)
}

fn fingerprint(entries: &[Value]) -> Result<String, String> {
    let bytes = serde_json::to_vec(entries).map_err(|e| e.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_detects_a_changed_copy() {
        let root = std::env::temp_dir().join(format!(
            "jani-branch-verification-{}-{}",
            std::process::id(),
            now()
        ));
        let mut store = TaskStore::open(&root).unwrap();
        store
            .checkpoint(
                "tenant",
                "source",
                1,
                "ready",
                None,
                None,
                "operator",
                "test",
                "/workspace",
                &[],
            )
            .unwrap();
        store
            .append_conversation(
                "tenant",
                "source",
                &json!({"kind":"you","text":"First question"}),
            )
            .unwrap();
        let position = store
            .append_conversation(
                "tenant",
                "source",
                &json!({"kind":"jani","text":"First answer"}),
            )
            .unwrap();
        let request = BranchRequest {
            tenant: "tenant",
            principal: "operator",
            workspace: "/workspace",
            purpose: "test",
            source: "source",
            position,
            task_id: "fork",
            title: "Continuation",
        };
        store
            .branch_conversation(request, |_| Ok(Vec::new()))
            .unwrap()
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE task_conversation SET entry_json=?1
             WHERE tenant='tenant' AND task_id='fork' AND json_extract(entry_json,'$.kind')='jani'",
                [json!({"kind":"jani","text":"Changed answer"}).to_string()],
            )
            .unwrap();
        let check = store
            .verify_conversation_branch("tenant", "fork", "operator", "/workspace")
            .unwrap()
            .unwrap();
        assert!(!check.copy_matches);
        assert_eq!(check.source_matches, Some(true));
        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
