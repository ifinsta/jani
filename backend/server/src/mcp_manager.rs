//! Manager-signed assignment admission and task-scoped revocation.
//! No manager envelope may grant an MCP capability or override policy.
use crate::config::{Config, JResult};
use crate::identity::VerifiedIdentity;
use crate::policy::PolicyEngine;
use crate::types::sha256_hex;
use jani_core::mcp_assignment::{Context, SignedGrant, SignedRevocation};
use jani_mcp::{Delegation, McpContract};
use serde_json::{json, Value};

fn trusted_domains(cfg: &Config) -> JResult<()> {
    let mut verifiers = std::collections::BTreeSet::new();
    for spec in &cfg.verifier_keys {
        let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
        if !verifiers.insert(key.to_bytes()) {
            return Err("MCP_COMPLETION_KEY_REUSE".into());
        }
    }
    for domain in [
        &cfg.identity_keys,
        &cfg.policy_keys,
        &cfg.mcp_contract_keys,
        &cfg.mcp_delegation_keys,
        &cfg.mcp_receipt_keys,
    ] {
        for spec in domain {
            let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
            if verifiers.contains(&key.to_bytes()) {
                return Err("MCP_COMPLETION_KEY_REUSE".into());
            }
        }
    }
    let mut manager = std::collections::BTreeSet::new();
    for spec in &cfg.mcp_assignment_keys {
        let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
        if !manager.insert(key.to_bytes()) {
            return Err("MCP_ASSIGNMENT_KEY_REUSE".into());
        }
    }
    for domain in [
        &cfg.identity_keys,
        &cfg.policy_keys,
        &cfg.mcp_contract_keys,
        &cfg.mcp_delegation_keys,
        &cfg.mcp_receipt_keys,
        &cfg.verifier_keys,
    ] {
        for spec in domain {
            let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
            if manager.contains(&key.to_bytes()) {
                return Err("MCP_ASSIGNMENT_KEY_REUSE".into());
            }
        }
    }
    Ok(())
}

pub(crate) fn read_grant(cfg: &Config) -> JResult<Option<SignedGrant>> {
    let Some(path) = cfg.mcp_assignment_path.as_ref() else {
        return Ok(None);
    };
    trusted_domains(cfg)?;
    let raw = crate::mcp::read_file(path, 64 * 1024)?;
    let signed = serde_json::from_str(&raw).map_err(|_| "MCP_ASSIGNMENT_INVALID")?;
    Ok(Some(signed))
}

pub(crate) fn verify(
    cfg: &Config,
    who: &VerifiedIdentity,
    engine: &PolicyEngine,
    contract: &McpContract,
    delegation: &Delegation,
    work_digest: Option<&str>,
) -> JResult<Option<SignedGrant>> {
    let contract_digest = contract.digest()?;
    let delegation_digest = delegation.digest()?;
    let (contract_pin, delegation_pin, expiry) = match &cfg.mcp_federation_member {
        Some(member) => (
            member.contract_set_digest.as_str(),
            member.delegation_set_digest.as_str(),
            member.expires_at.min(delegation.expires_at),
        ),
        None => (
            contract_digest.as_str(),
            delegation_digest.as_str(),
            delegation.expires_at,
        ),
    };
    verify_context(
        cfg,
        who,
        engine,
        work_digest,
        contract_pin,
        delegation_pin,
        expiry,
    )
}

pub(crate) fn verify_context(
    cfg: &Config,
    who: &VerifiedIdentity,
    engine: &PolicyEngine,
    work_digest: Option<&str>,
    contract_digest: &str,
    delegation_digest: &str,
    source_expiry: u64,
) -> JResult<Option<SignedGrant>> {
    let task = cfg
        .task_id
        .as_deref()
        .ok_or("MCP_ASSIGNMENT_TASK_REQUIRED")?;
    if cfg.mcp_assignment_path.is_some() && cfg.verifier_keys.is_empty() {
        return Err("MCP_COMPLETION_TRUST_REQUIRED".into());
    }
    let signed = read_grant(cfg)?;
    let digest = if let Some(signed) = signed.as_ref() {
        let bundle = engine
            .effective
            .bundle
            .as_ref()
            .ok_or("MCP_ASSIGNMENT_POLICY_REQUIRED")?;
        let expected = Context {
            tenant: who.tenant.clone(),
            principal: who.principal.clone(),
            task_id: task.into(),
            workspace: cfg.root.display().to_string(),
            purpose: cfg.purpose.clone(),
            agent: cfg.mcp_agent.clone(),
            work_contract_digest: work_digest.ok_or("MCP_WORK_CONTRACT_REQUIRED")?.into(),
            policy_digest: sha256_hex(&bundle.signing_bytes()?),
            mcp_contract_digest: contract_digest.into(),
            delegation_digest: delegation_digest.into(),
        };
        let expiry = who
            .expires_at
            .ok_or("MCP_ASSIGNMENT_IDENTITY_REQUIRED")?
            .min(
                bundle
                    .metadata
                    .expires_at
                    .ok_or("MCP_ASSIGNMENT_POLICY_EXPIRY_REQUIRED")?,
            )
            .min(source_expiry);
        let prompt = if cfg.command == "run" {
            Some(
                cfg.prompt
                    .as_deref()
                    .ok_or("MCP_ASSIGNMENT_PROMPT_REQUIRED")?,
            )
        } else {
            None
        };
        signed.verify(
            &expected,
            prompt,
            &cfg.mcp_assignment_keys,
            &cfg.revoked_keys,
            crate::types::now_unix(),
            expiry,
        )?;
        Some(signed.digest()?)
    } else {
        None
    };
    if cfg
        .mcp_assignment_expected_digest
        .as_ref()
        .is_some_and(|pin| Some(pin) != digest.as_ref())
    {
        return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
    }
    jani_store::tasks::TaskStore::open(&cfg.state_dir)?.check_mcp_assignment(
        &who.tenant,
        task,
        digest.as_deref(),
    )?;
    Ok(signed)
}

/// Return the already validated envelope's admission identifiers. Compare the
/// fresh full binding immediately before reading them at session admission.
pub(crate) fn admission(
    cfg: &Config,
    who: &VerifiedIdentity,
    engine: &PolicyEngine,
    expected_binding: &str,
) -> JResult<Option<(String, String, u64)>> {
    if cfg.mcp_assignment_path.is_none() {
        return Ok(None);
    }
    if crate::mcp::recovery_binding(cfg, who, engine)? != expected_binding {
        return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
    }
    let Some(signed) = read_grant(cfg)? else {
        return Ok(None);
    };
    // Prevent a file replacement between binding check and admission. The
    // second full check uses this exact envelope digest as an additional pin.
    let digest = signed.digest()?;
    let mut pinned = cfg.clone();
    pinned.mcp_assignment_expected_digest = Some(digest.clone());
    if crate::mcp::recovery_binding(&pinned, who, engine)? != expected_binding {
        return Err("MCP_ASSIGNMENT_BINDING_MISMATCH".into());
    }
    Ok(Some((digest, signed.grant.nonce, signed.grant.expires_at)))
}

pub(crate) fn revoke(cfg: &Config) -> JResult<Value> {
    let signed = read_grant(cfg)?.ok_or("MCP_ASSIGNMENT_REQUIRED")?;
    let raw = crate::mcp::read_file(
        cfg.mcp_assignment_revocation_path
            .as_deref()
            .ok_or("MCP_ASSIGNMENT_REVOCATION_REQUIRED")?,
        64 * 1024,
    )?;
    let rev: SignedRevocation =
        serde_json::from_str(&raw).map_err(|_| "MCP_ASSIGNMENT_REVOCATION_INVALID")?;
    let task = cfg
        .task_id
        .as_deref()
        .ok_or("MCP_ASSIGNMENT_TASK_REQUIRED")?;
    if cfg.tenant != rev.revocation.tenant || task != rev.revocation.task_id {
        return Err("MCP_ASSIGNMENT_REVOCATION_SCOPE_MISMATCH".into());
    }
    rev.verify(
        &signed,
        &cfg.mcp_assignment_keys,
        &cfg.revoked_keys,
        crate::types::now_unix(),
    )?;
    let digest = signed.digest()?;
    let inserted = jani_store::tasks::TaskStore::open(&cfg.state_dir)?.revoke_mcp_assignment(
        &cfg.tenant,
        task,
        &digest,
    )?;
    Ok(
        json!({"revoked":true,"newlyRevoked":inserted,"tenant":cfg.tenant,"taskId":task,"assignmentDigest":digest,"networkInvoked":false}),
    )
}
