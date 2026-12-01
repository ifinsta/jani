//! Operator-pinned federation registry for restricted PUBLIC read sessions.
use crate::config::{Config, JResult};
use crate::identity::VerifiedIdentity;
use crate::policy::PolicyEngine;
use crate::types::{now_unix, sha256_hex, valid_id};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::PathBuf};

const MAX_SOURCES: usize = 4;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    version: u32,
    sources: Vec<Member>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Member {
    id: String,
    contract: PathBuf,
    contract_digest: String,
    delegation: PathBuf,
    delegation_digest: String,
    token_file: PathBuf,
    contract_keys: Vec<String>,
    delegation_keys: Vec<String>,
    receipt_keys: Vec<String>,
}
pub(crate) struct Source {
    pub id: String,
    pub cfg: Config,
}
pub(crate) struct Registry {
    pub sources: Vec<Source>,
    pub binding: String,
    pub expires_at: u64,
}
fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn load(
    cfg: &Config,
    who: &VerifiedIdentity,
    policy: &PolicyEngine,
) -> JResult<Registry> {
    if cfg.contract_path.is_some()
        || cfg.mcp_assignment_path.is_some()
        || cfg.allow_write
        || cfg.allow_exec
    {
        return Err("MCP_FEDERATION_RESTRICTED_READ_ONLY".into());
    }
    if !who.verified || who.subject_type != "human" || who.tenant != cfg.tenant {
        return Err("MCP_FEDERATION_IDENTITY_REQUIRED".into());
    }
    policy
        .authority_window(Some(who))
        .require_current()
        .map_err(|e| e.to_string())?;
    let path = cfg
        .mcp_federation_path
        .as_deref()
        .ok_or("MCP_FEDERATION_REQUIRED")?;
    let pin = cfg
        .mcp_federation_digest
        .as_deref()
        .ok_or("MCP_FEDERATION_PIN_REQUIRED")?;
    if !path.is_absolute() || !digest(pin) {
        return Err("MCP_FEDERATION_PIN_INVALID".into());
    }
    let raw = crate::mcp::read_bounded(path, 128 * 1024, true)?;
    if sha256_hex(raw.as_bytes()) != pin {
        return Err("MCP_FEDERATION_MANIFEST_CHANGED".into());
    }
    let mut manifest: Manifest =
        serde_json::from_str(&raw).map_err(|_| "MCP_FEDERATION_MANIFEST_INVALID")?;
    if manifest.version != 1 || !(2..=MAX_SOURCES).contains(&manifest.sources.len()) {
        return Err("MCP_FEDERATION_SOURCE_LIMIT_OR_VERSION".into());
    }
    manifest.sources.sort_by(|a, b| a.id.cmp(&b.id));
    let mut ids = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut audiences = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut token_digests = BTreeSet::new();
    let mut tokens = BTreeSet::new();
    for domain in [&cfg.identity_keys, &cfg.policy_keys, &cfg.verifier_keys] {
        for spec in domain {
            let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
            keys.insert(key.to_bytes());
        }
    }
    let mut sources = Vec::new();
    let mut bindings = Vec::new();
    let bundle = policy
        .effective
        .bundle
        .as_ref()
        .ok_or("MCP_FEDERATION_POLICY_REQUIRED")?;
    let mut expires_at = who
        .expires_at
        .ok_or("MCP_FEDERATION_IDENTITY_REQUIRED")?
        .min(
            bundle
                .metadata
                .expires_at
                .ok_or("MCP_FEDERATION_POLICY_EXPIRY_REQUIRED")?,
        );
    for member in manifest.sources {
        if !valid_id(&member.id, 128)
            || !ids.insert(member.id.clone())
            || !digest(&member.contract_digest)
            || !digest(&member.delegation_digest)
            || [&member.contract, &member.delegation, &member.token_file]
                .iter()
                .any(|p| !p.is_absolute())
        {
            return Err("MCP_FEDERATION_MEMBER_INVALID".into());
        }
        for domain in [
            &member.contract_keys,
            &member.delegation_keys,
            &member.receipt_keys,
        ] {
            if domain.is_empty() || domain.len() > 8 {
                return Err("MCP_FEDERATION_TRUST_ROOT_LIMIT".into());
            }
            for spec in domain {
                let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
                if !keys.insert(key.to_bytes()) {
                    return Err("MCP_FEDERATION_TRUST_KEY_REUSE".into());
                }
            }
        }
        if !tokens.insert(member.token_file.clone()) {
            return Err("MCP_FEDERATION_TOKEN_REUSE".into());
        }
        let token = crate::mcp::token_file(&member.token_file)?;
        if !token_digests.insert(sha256_hex(token.as_bytes())) {
            return Err("MCP_FEDERATION_TOKEN_REUSE".into());
        }
        let mut local = cfg.clone();
        local.mcp_federation_path = None;
        local.mcp_federation_digest = None;
        local.mcp_session_binding = None;
        local.mcp_contract_path = Some(member.contract);
        local.mcp_contract_digest = Some(member.contract_digest);
        local.mcp_delegation_path = Some(member.delegation);
        local.mcp_delegation_digest = Some(member.delegation_digest);
        local.mcp_token_path = Some(member.token_file);
        local.mcp_contract_keys = member.contract_keys;
        local.mcp_delegation_keys = member.delegation_keys;
        local.mcp_receipt_keys = member.receipt_keys;
        let (contract, grant, binding) = crate::mcp::verified_source(&local, who, policy)?;
        if contract.server.id != member.id
            || !endpoints.insert(contract.server.endpoint.clone())
            || !audiences.insert(contract.server.audience.clone())
        {
            return Err("MCP_FEDERATION_SOURCE_ID_ENDPOINT_OR_AUDIENCE_COLLISION".into());
        }
        if !local.mcp_receipt_keys.iter().any(|s| {
            jani_core::crypto::parse_key_spec(s)
                .is_ok_and(|(id, _)| id == contract.server.receipt_key_id)
        }) || cfg.revoked_keys.contains(&contract.server.receipt_key_id)
        {
            return Err("MCP_FEDERATION_RECEIPT_ROOT_DENIED".into());
        }
        expires_at = expires_at.min(grant.expires_at);
        local.mcp_session_binding = Some(binding.clone());
        bindings.push(json!({"id":member.id,"binding":binding}));
        sources.push(Source {
            id: member.id,
            cfg: local,
        });
    }
    if expires_at <= now_unix() {
        return Err("MCP_FEDERATION_EXPIRED".into());
    }
    let binding = sha256_hex(&jani_core::crypto::canonical_json(
        &json!({"domain":"jani.mcp-federation/v1","manifestDigest":pin,"sources":bindings}),
    )?);
    Ok(Registry {
        sources,
        binding,
        expires_at,
    })
}
pub(crate) fn inspect(cfg: &Config) -> JResult<Value> {
    let who = crate::identity::load(cfg)?;
    let policy = PolicyEngine::load(cfg)?;
    let registry = load(cfg, &who, &policy)?;
    match cfg.sub.as_deref() {
        Some("federation-verify") => Ok(
            json!({"valid":true,"bindingDigest":registry.binding,"expiresAt":registry.expires_at,
            "sources":registry.sources.iter().map(|s|json!({"id":s.id,"contractDigest":s.cfg.mcp_contract_digest,"delegationDigest":s.cfg.mcp_delegation_digest})).collect::<Vec<_>>(),"networkInvoked":false}),
        ),
        Some("recovery-status") => jani_store::tasks::TaskStore::open(&cfg.state_dir)?
            .restricted_mcp_recovery_status(
                &who.tenant,
                cfg.task_id
                    .as_deref()
                    .ok_or("MCP_FEDERATION_TASK_REQUIRED")?,
                &who.principal,
                &cfg.purpose,
                &cfg.root.display().to_string(),
                &registry.binding,
            ),
        _ => Err("MCP_FEDERATION_COMMAND_DENIED".into()),
    }
}
