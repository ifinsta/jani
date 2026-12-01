//! Independent completion certificate acceptance. The worker cannot certify
//! itself: the verifier root is separate and never a model capability.
use crate::config::{Config, JResult};
use crate::identity::VerifiedIdentity;
use crate::types::sha256_hex;
use jani_core::mcp_assignment::{CompletionContext, SignedCompletion};
use serde_json::{json, Value};

pub(crate) fn command(
    cfg: &Config,
    who: &VerifiedIdentity,
    binding: &str,
    evidence: &Value,
    accept: bool,
) -> JResult<Value> {
    if evidence["passed"] != true {
        return Err("MCP_COMPLETION_ACCEPTANCE_INCOMPLETE".into());
    }
    let assignment = crate::mcp_manager::read_grant(cfg)?.ok_or("MCP_ASSIGNMENT_REQUIRED")?;
    let task = cfg
        .task_id
        .as_deref()
        .ok_or("MCP_COMPLETION_TASK_REQUIRED")?;
    let digest = assignment.digest()?;
    let mut store = jani_store::tasks::TaskStore::open(&cfg.state_dir)?;
    let (epoch, checkpoint_digest) =
        store.mcp_completion_candidate(&who.tenant, task, &digest, binding)?;
    // Omit mutable task status; the frozen checkpoint and signed receipt set
    // remain identical when an already accepted certificate is rechecked.
    let evidence_digest = sha256_hex(&jani_core::crypto::canonical_json(&json!({
        "workContractDigest":evidence["workContractDigest"],"taskId":evidence["taskId"],
        "checks":evidence["checks"],"receiptDigests":evidence["receiptDigests"],"verifiedReads":evidence["verifiedReads"]
    }))?);
    let context = CompletionContext {
        tenant: who.tenant.clone(),
        task_id: task.into(),
        assignment_digest: digest,
        binding_digest: binding.into(),
        epoch,
        checkpoint_digest,
        evidence_digest,
    };
    if !accept {
        return Ok(json!({"context":context,"acceptance":evidence,"networkInvoked":false}));
    }
    let raw = crate::mcp::read_file(
        cfg.mcp_completion_path
            .as_deref()
            .ok_or("MCP_COMPLETION_CERTIFICATE_REQUIRED")?,
        64 * 1024,
    )?;
    let signed: SignedCompletion =
        serde_json::from_str(&raw).map_err(|_| "MCP_COMPLETION_CERTIFICATE_INVALID")?;
    signed.verify(
        &context,
        &assignment,
        &cfg.verifier_keys,
        &cfg.revoked_keys,
        crate::types::now_unix(),
    )?;
    let certificate =
        serde_json::to_value(&signed).map_err(|_| "MCP_COMPLETION_CERTIFICATE_INVALID")?;
    let newly = store.certify_mcp_completion(
        &who.tenant,
        task,
        &context.assignment_digest,
        binding,
        epoch,
        &context.checkpoint_digest,
        &certificate,
        signed.certificate.expires_at,
    )?;
    Ok(
        json!({"certified":true,"newlyCertified":newly,"taskStatus":"completed","context":context,"verifier":signed.certificate.verifier,"certificateDigest":sha256_hex(&jani_core::crypto::canonical_json(&certificate)?),"networkInvoked":false}),
    )
}
