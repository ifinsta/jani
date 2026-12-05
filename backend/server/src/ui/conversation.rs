//! The visible exchange, independent of the model's compacted checkpoint.
use super::{
    json_body, local_controls, server_error, task_of, Reply, Request, Shared, TRANSCRIPT_CAP,
};
use crate::config::JResult;
use crate::identity::{self, VerifiedIdentity};
use jani_store::tasks::{BranchRequest, TaskStore};
use serde_json::{json, Value};

pub(super) fn records(kind: &str) -> bool {
    matches!(
        kind,
        "you" | "jani" | "aside" | "goal" | "section-end" | "coverage"
    )
}

fn owned_task(shared: &Shared, task_id: &str) -> JResult<(TaskStore, VerifiedIdentity)> {
    let cfg = &shared.cfg;
    let id = identity::load(cfg)?;
    let store = TaskStore::open(&cfg.state_dir)?;
    if !store.task_belongs_to(
        &id.tenant,
        task_id,
        &id.principal,
        &cfg.root.to_string_lossy(),
    )? {
        return Err("This conversation is unavailable in this workspace.".into());
    }
    Ok((store, id))
}

pub(super) fn update(shared: &Shared, task_id: &str, title: Option<&str>) -> Reply {
    let identity = identity::load(&shared.cfg).map_err(server_error)?;
    let store = TaskStore::open(&shared.cfg.state_dir).map_err(server_error)?;
    if !store
        .update_conversation(
            &identity.tenant,
            task_id,
            &identity.principal,
            &shared.cfg.root.to_string_lossy(),
            title,
        )
        .map_err(server_error)?
    {
        return Err(unavailable());
    }
    Ok((200, json!({"taskId": task_id, "title": title})))
}

pub(super) fn unavailable() -> (u16, String) {
    (
        404,
        "This conversation is unavailable in this workspace.".into(),
    )
}

pub(super) fn append(shared: &Shared, task_id: &str, entry: Value) -> JResult<i64> {
    let (store, id) = owned_task(shared, task_id)?;
    let safe = crate::data::redact_checkpoint_messages(&[entry]);
    let entry = safe
        .first()
        .ok_or("conversation message could not be safely saved")?;
    store.append_conversation(&id.tenant, task_id, entry)
}

pub(super) fn branch(shared: &Shared, request: &Request) -> Reply {
    if !local_controls(&shared.cfg) {
        return Err((
            403,
            "Continuing from an earlier reply is available in a local workspace.".into(),
        ));
    }
    let body = json_body(request)?;
    let source = task_of(&body)?;
    let position = body["position"]
        .as_str()
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|&value| value > 0)
        .ok_or((400, "Choose a saved reply to continue from.".into()))?;
    let title = body["title"]
        .as_str()
        .map(str::trim)
        .filter(|title| {
            !title.is_empty()
                && title.chars().count() <= 120
                && !title.chars().any(char::is_control)
        })
        .ok_or((
            400,
            "Enter a single-line name of 1 to 120 characters.".into(),
        ))?;
    let cfg = &shared.cfg;
    let identity = identity::load(cfg).map_err(server_error)?;
    let mut store = TaskStore::open(&cfg.state_dir).map_err(server_error)?;
    let workspace = cfg.root.to_string_lossy();
    let task_id = crate::types::new_id("task");
    let request = BranchRequest {
        tenant: &identity.tenant,
        principal: &identity.principal,
        workspace: &workspace,
        purpose: &cfg.purpose,
        source: &source,
        position,
        task_id: &task_id,
        title,
    };
    let result = store
        .branch_conversation(request, visible_chat)
        .map_err(server_error)?
        .ok_or((
            404,
            "That reply is unavailable for a verified continuation.".into(),
        ))?;
    Ok((201, result))
}

fn visible_chat(entries: &[Value]) -> JResult<Vec<Value>> {
    let messages = entries
        .iter()
        .skip_while(|entry| entry["kind"] != "you")
        .filter_map(|entry| {
            let role = match entry["kind"].as_str()? {
                "you" => "user",
                "jani" => "assistant",
                _ => return None,
            };
            let text = entry["text"]
                .as_str()
                .filter(|text| !text.trim().is_empty())?;
            Some(json!({"role":role,"content":text}))
        })
        .collect::<Vec<_>>();
    if messages
        .first()
        .is_none_or(|message| message["role"] != "user")
        || messages
            .last()
            .is_none_or(|message| message["role"] != "assistant")
    {
        return Err("The saved history has no complete exchange at this reply.".into());
    }
    if crate::data::redact_checkpoint_messages(&messages) != messages {
        return Err(
            "The saved history needs redaction before it can be used for a continuation.".into(),
        );
    }
    Ok(messages)
}

pub(super) fn verify_branch(shared: &Shared, request: &Request) -> Reply {
    if !local_controls(&shared.cfg) {
        return Err((
            403,
            "Conversation verification is available in a local workspace.".into(),
        ));
    }
    let task_id = request
        .query
        .get("taskId")
        .ok_or((400, "taskId is required".into()))?;
    let cfg = &shared.cfg;
    let identity = identity::load(cfg).map_err(server_error)?;
    let store = TaskStore::open(&cfg.state_dir).map_err(server_error)?;
    let verification = store
        .verify_conversation_branch(
            &identity.tenant,
            task_id,
            &identity.principal,
            &cfg.root.to_string_lossy(),
        )
        .map_err(server_error)?
        .ok_or_else(unavailable)?;
    Ok((200, json!(verification)))
}

pub(super) fn restore(shared: &Shared, task_id: &str) -> JResult<(Vec<Value>, bool)> {
    let (mut store, id) = owned_task(shared, task_id)?;
    let durable = local_controls(&shared.cfg);
    if durable {
        let entries = store.conversation(&id.tenant, task_id, TRANSCRIPT_CAP + 1)?;
        if !entries.is_empty() {
            return Ok(recent(entries));
        }
    }
    let checkpoint = store
        .load(&id.tenant, task_id)?
        .ok_or("The saved conversation is unavailable.")?;
    let entries = checkpoint
        .messages
        .iter()
        .filter_map(checkpoint_entry)
        .collect::<Vec<_>>();
    if durable && !entries.is_empty() {
        store.seed_conversation(&id.tenant, task_id, &entries)?;
        return Ok(recent(store.conversation(
            &id.tenant,
            task_id,
            TRANSCRIPT_CAP + 1,
        )?));
    }
    Ok(recent(entries))
}

fn recent(mut entries: Vec<Value>) -> (Vec<Value>, bool) {
    let omitted = entries.len().saturating_sub(TRANSCRIPT_CAP);
    entries.drain(..omitted);
    (entries, omitted > 0)
}

fn checkpoint_entry(message: &Value) -> Option<Value> {
    let kind = match message["role"].as_str()? {
        "user" if message[crate::images::FROM_TOOL] != true => "you",
        "assistant"
            if message["tool_calls"]
                .as_array()
                .is_some_and(|calls| !calls.is_empty()) =>
        {
            "aside"
        }
        "assistant" => "jani",
        _ => return None,
    };
    let text = message["content"]
        .as_str()
        .filter(|text| !text.trim().is_empty())?;
    Some(json!({"kind":kind,"text":text,"fromCheckpoint":true}))
}
