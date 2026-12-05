use super::{json_body, local_controls, server_error, task_of, Reply, Request, Shared};
use crate::identity;
use jani_store::tasks::TaskStore;
use serde_json::json;

const MAX_MARKDOWN: usize = 48_000;

pub(super) fn route(shared: &Shared, request: &Request) -> Reply {
    let cfg = &shared.cfg;
    if !local_controls(cfg) {
        return Err((
            403,
            "Canvas is available in local unmanaged workspaces.".into(),
        ));
    }
    let id = identity::load(cfg).map_err(|_| (403, "Workspace identity is unavailable.".into()))?;
    let body = if request.method == "GET" {
        json!({"taskId": request.query.get("taskId")})
    } else {
        json_body(request)?
    };
    let task_id = task_of(&body)?;
    let tasks = TaskStore::open(&cfg.state_dir).map_err(server_error)?;
    if !tasks
        .task_belongs_to(
            &id.tenant,
            &task_id,
            &id.principal,
            &cfg.root.to_string_lossy(),
        )
        .map_err(server_error)?
    {
        return Err((
            404,
            "This canvas belongs to a different task or workspace.".into(),
        ));
    }
    if request.method == "GET" {
        let draft = tasks.canvas(&id.tenant, &task_id).map_err(server_error)?;
        return Ok((
            200,
            json!({"revision": draft.revision, "markdown": draft.markdown, "maxBytes": MAX_MARKDOWN}),
        ));
    }

    let revision = body["revision"]
        .as_i64()
        .filter(|revision| (0..i64::MAX).contains(revision))
        .ok_or_else(|| (400, "A valid canvas revision is required.".into()))?;
    let markdown = body["markdown"]
        .as_str()
        .filter(|markdown| markdown.len() <= MAX_MARKDOWN && !markdown.contains('\0'))
        .ok_or_else(|| {
            (
                400,
                format!("Canvas Markdown must be at most {MAX_MARKDOWN} bytes."),
            )
        })?;
    if !tasks
        .save_canvas(&id.tenant, &task_id, revision, markdown)
        .map_err(server_error)?
    {
        return Err((409, "This canvas was updated in another tab.".into()));
    }
    Ok((200, json!({"revision": revision + 1})))
}
