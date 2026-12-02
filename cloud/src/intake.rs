//! Opt-in local receipt inbox. No webhook service credential or execution grant.
use crate::{auth::MaybePerson, headers, proxy, App};
use anyhow::{bail, Context};
use axum::{
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use ifinsta_auth::AccountsClient;
use jani_store::cloud_intake::{Inbox, ReceiptOutcome, ReceiptRequest};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

pub fn configure(data_dir: &Path, uid_isolation: bool) -> anyhow::Result<Option<PathBuf>> {
    match std::env::var("JANI_CLOUD_INBOX_ENABLED").as_deref() {
        Ok("1") => {}
        Ok("0") | Err(_) => return Ok(None),
        Ok(_) => bail!("JANI_CLOUD_INBOX_ENABLED must be 0 or 1"),
    }
    if !uid_isolation {
        bail!("receipt inbox requires separate per-workspace Unix UIDs");
    }
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let uid = unsafe { libc::geteuid() };
    let parent = fs::symlink_metadata(data_dir).context("inspect gateway data directory")?;
    if !parent.is_dir() || parent.uid() != uid || parent.mode() & 0o022 != 0 {
        bail!("receipt inbox requires a gateway-owned data directory");
    }
    let dir = data_dir.join("receipt-inbox");
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        bail!("receipt inbox directory must be private and gateway-owned");
    }
    Inbox::open(&dir).map_err(anyhow::Error::msg)?;
    Ok(Some(dir))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Submission {
    user: String,
    source: String,
    event: String,
    reference: String,
    delivery_id: String,
    #[serde(default)]
    prompt: Option<String>,
}

fn reply(status: StatusCode, body: Value) -> Response {
    headers((status, Json(body)).into_response(), None)
}
fn denied() -> Response {
    reply(
        StatusCode::FORBIDDEN,
        json!({"error":"intake_scope_denied"}),
    )
}
fn unavailable() -> Response {
    reply(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error":"intake_unavailable"}),
    )
}
pub fn disabled() -> Response {
    reply(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error":"intake_temporarily_disabled"}),
    )
}
fn valid(payload: &Submission) -> bool {
    jani_core::types::valid_id(&payload.source, 64)
        && jani_core::types::valid_id(&payload.event, 64)
        && jani_core::types::valid_id(&payload.delivery_id, 96)
        && !payload.reference.trim().is_empty()
        && payload.reference.len() <= 2048
        && payload.prompt.as_ref().is_none_or(|p| p.len() <= 32 * 1024)
}
fn owns(session_sub: &str, claimed_sub: &str) -> bool {
    !session_sub.is_empty() && session_sub == claimed_sub
}

pub async fn submit(
    State(app): State<Arc<App>>,
    State(auth): State<Arc<AccountsClient>>,
    MaybePerson(person): MaybePerson,
    req: Request,
) -> Response {
    let Some(dir) = app.inbox_dir.clone() else {
        return disabled();
    };
    let Some(person) = person.filter(|p| !p.degraded) else {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    };
    if req.headers().get("x-ifinsta-auth").is_none_or(|v| v != "1")
        || proxy::same_origin(&app, req.headers()).is_err()
    {
        return denied();
    }
    if app.manager.is_halted()
        || !matches!(
            jani_core::kill::is_killed(&app.data_dir, &app.tenant),
            Ok(None)
        )
    {
        return unavailable();
    }
    let Ok(bytes) = axum::body::to_bytes(req.into_body(), 128 * 1024).await else {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_intake"}));
    };
    let Ok(payload) = serde_json::from_slice::<Submission>(&bytes) else {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_intake"}));
    };
    if !owns(&person.sub, &payload.user) {
        return denied();
    }
    if !valid(&payload) {
        return reply(StatusCode::BAD_REQUEST, json!({"error":"invalid_intake"}));
    }
    let Ok(principal) = jani_store::dispatch::principal_ref(
        &auth.config().issuer,
        &auth.config().client_id,
        &person.sub,
    ) else {
        return denied();
    };
    let digest = jani_core::types::sha256_hex(&bytes);
    let tenant = app.tenant.clone();
    let (reference, _) = jani_core::data::redact_text(&payload.reference);
    let (prompt, _) = jani_core::data::redact_text(payload.prompt.as_deref().unwrap_or(""));
    let envelope = json!({
        "source": payload.source, "event": payload.event, "deliveryId": payload.delivery_id,
        "reference": reference, "prompt": prompt, "provenance": "untrusted_user_submission"
    });
    let result = tokio::task::spawn_blocking(move || {
        Inbox::open(&dir)?.accept(ReceiptRequest {
            tenant: &tenant,
            principal: &principal,
            source: &payload.source,
            delivery: &payload.delivery_id,
            digest: &digest,
            envelope: &envelope,
        })
    })
    .await;
    match result {
        Ok(Ok(ReceiptOutcome::Accepted(id))) => reply(
            StatusCode::CREATED,
            json!({"receiptId":id,"received":true,"executionEnabled":false}),
        ),
        Ok(Ok(ReceiptOutcome::Duplicate(id))) => reply(
            StatusCode::OK,
            json!({"receiptId":id,"received":true,"deduplicated":true,"executionEnabled":false}),
        ),
        Ok(Ok(ReceiptOutcome::Conflict)) => {
            reply(StatusCode::CONFLICT, json!({"error":"delivery_conflict"}))
        }
        Ok(Ok(ReceiptOutcome::Full)) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"inbox_full"}),
        ),
        _ => unavailable(),
    }
}

pub async fn list(
    State(app): State<Arc<App>>,
    State(auth): State<Arc<AccountsClient>>,
    MaybePerson(person): MaybePerson,
) -> Response {
    let Some(dir) = app.inbox_dir.clone() else {
        return disabled();
    };
    let Some(person) = person.filter(|p| !p.degraded) else {
        return reply(
            StatusCode::UNAUTHORIZED,
            json!({"error":"fresh_session_required"}),
        );
    };
    let Ok(principal) = jani_store::dispatch::principal_ref(
        &auth.config().issuer,
        &auth.config().client_id,
        &person.sub,
    ) else {
        return denied();
    };
    let tenant = app.tenant.clone();
    match tokio::task::spawn_blocking(move || Inbox::open(&dir)?.list(&tenant, &principal)).await {
        Ok(Ok(rows)) => reply(
            StatusCode::OK,
            json!({"receipts":rows,"executionEnabled":false}),
        ),
        _ => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_owner_is_exact_authenticated_subject() {
        assert!(owns("subject-a", "subject-a"));
        assert!(!owns("subject-a", "subject-b"));
        assert!(!owns("subject-a", "Subject-a"));
        assert!(!owns("", ""));
    }
    #[test]
    fn strict_receipt_payload_refuses_unknown_scope_fields() {
        let body = json!({"user":"a","source":"fixture","event":"example","reference":"sample","deliveryId":"d1","tenant":"foreign"});
        assert!(serde_json::from_value::<Submission>(body).is_err());
    }
}
