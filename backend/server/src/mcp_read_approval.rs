//! Exact manager approval for policy-gated PUBLIC read operations.
use crate::config::{Config, JResult};
use crate::types::{ActionRequest, Classification, Decision, Effect, PolicyDecision};
use jani_core::mcp_assignment::{ApprovalContext, SignedReadApproval};
use jani_mcp::AuthorizedCall;

pub(crate) fn context(
    cfg: &Config,
    request: &ActionRequest,
    call: &AuthorizedCall,
    decision: &PolicyDecision,
) -> JResult<ApprovalContext> {
    let assignment =
        crate::mcp_manager::read_grant(cfg)?.ok_or("MCP_READ_APPROVAL_REQUIRES_ASSIGNMENT")?;
    context_for(&assignment, request, call, decision)
}

pub(crate) fn context_for(
    assignment: &jani_core::mcp_assignment::SignedGrant,
    request: &ActionRequest,
    call: &AuthorizedCall,
    decision: &PolicyDecision,
) -> JResult<ApprovalContext> {
    if decision.decision != Decision::RequireApproval
        || request.effect != Effect::Read
        || call.request_classification != Classification::Public
    {
        return Err("MCP_READ_APPROVAL_NOT_APPLICABLE".into());
    }
    Ok(ApprovalContext {
        assignment_digest: assignment.digest()?,
        tenant: request.tenant_id.clone(),
        task_id: request.task_id.clone(),
        action: request.action.clone(),
        resource: request.resource.clone(),
        request_digest: call.request_digest.clone(),
        arguments_digest: request.arguments_digest.clone(),
        approval_class: decision
            .constraints
            .approval_class
            .clone()
            .ok_or("MCP_READ_APPROVAL_CLASS_REQUIRED")?,
    })
}

fn load(cfg: &Config) -> JResult<Vec<SignedReadApproval>> {
    let Some(path) = cfg.mcp_read_approvals_path.as_ref() else {
        return Ok(vec![]);
    };
    let raw = crate::mcp::read_file(path, 512 * 1024)?;
    let approvals: Vec<SignedReadApproval> =
        serde_json::from_str(&raw).map_err(|_| "MCP_READ_APPROVAL_FILE_INVALID")?;
    if approvals.len() > 128 {
        return Err("MCP_READ_APPROVAL_LIMIT".into());
    }
    let mut nonces = std::collections::BTreeSet::new();
    if approvals.iter().any(|a| !nonces.insert(&a.approval.nonce)) {
        return Err("MCP_READ_APPROVAL_DUPLICATE_NONCE".into());
    }
    Ok(approvals)
}

pub(crate) fn available(cfg: &Config, request: &ActionRequest, decision: &PolicyDecision) -> bool {
    if cfg.mcp_assignment_path.is_none()
        || decision.decision != Decision::RequireApproval
        || request.effect != Effect::Read
    {
        return false;
    }
    let Ok(Some(assignment)) = crate::mcp_manager::read_grant(cfg) else {
        return false;
    };
    let Ok(approvals) = load(cfg) else {
        return false;
    };
    approvals.iter().any(|signed| {
        let c = &signed.approval.context;
        c.tenant == request.tenant_id
            && c.task_id == request.task_id
            && c.action == request.action
            && c.resource == request.resource
            && decision.constraints.approval_class.as_ref() == Some(&c.approval_class)
            && signed
                .verify(
                    c,
                    &assignment,
                    &cfg.mcp_assignment_keys,
                    &cfg.revoked_keys,
                    crate::types::now_unix(),
                )
                .is_ok()
    })
}

pub(crate) fn select(
    cfg: &Config,
    expected: &ApprovalContext,
    assignment: &jani_core::mcp_assignment::SignedGrant,
) -> JResult<SignedReadApproval> {
    let mut matches = load(cfg)?
        .into_iter()
        .filter(|a| &a.approval.context == expected);
    let signed = matches.next().ok_or("MCP_READ_APPROVAL_REQUIRED")?;
    if matches.next().is_some() {
        return Err("MCP_READ_APPROVAL_AMBIGUOUS".into());
    }
    signed.verify(
        expected,
        assignment,
        &cfg.mcp_assignment_keys,
        &cfg.revoked_keys,
        crate::types::now_unix(),
    )?;
    Ok(signed)
}

pub(crate) fn verify_historical(
    cfg: &Config,
    expected: &ApprovalContext,
    raw: serde_json::Value,
    verified_at: u64,
) -> JResult<()> {
    let signed: SignedReadApproval =
        serde_json::from_value(raw).map_err(|_| "MCP_READ_APPROVAL_INVALID")?;
    let assignment =
        crate::mcp_manager::read_grant(cfg)?.ok_or("MCP_READ_APPROVAL_REQUIRES_ASSIGNMENT")?;
    signed.verify(
        expected,
        &assignment,
        &cfg.mcp_assignment_keys,
        &cfg.revoked_keys,
        verified_at,
    )
}
