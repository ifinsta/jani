//! Operator-pinned federation registry for restricted PUBLIC read sessions.
use crate::config::{Config, FederationMemberBinding, JResult};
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
    #[serde(default)]
    tls_ca_file: Option<PathBuf>,
    #[serde(default)]
    tls_ca_digest: Option<String>,
}
pub(crate) struct Source {
    pub id: String,
    pub cfg: Config,
    pub contract: jani_mcp::McpContract,
    pub grant: jani_mcp::Delegation,
}
pub(crate) struct Registry {
    pub sources: Vec<Source>,
    pub binding: String,
    pub expires_at: u64,
    pub contract_set_digest: String,
    pub delegation_set_digest: String,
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
    if cfg.contract_path.is_some() != cfg.mcp_work_contract_digest.is_some()
        || (cfg.mcp_assignment_path.is_some() && cfg.contract_path.is_none())
        || cfg.mcp_federation_member.is_some()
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
    let contract_set_digest = sha256_hex(&jani_core::crypto::canonical_json(
        &json!({"domain":"jani.mcp-federation/contracts/v1","manifestDigest":pin,"members":manifest.sources.iter().map(|m|json!({"id":m.id,"digest":m.contract_digest})).collect::<Vec<_>>()}),
    )?);
    let delegation_set_digest = sha256_hex(&jani_core::crypto::canonical_json(
        &json!({"domain":"jani.mcp-federation/delegations/v1","manifestDigest":pin,"members":manifest.sources.iter().map(|m|json!({"id":m.id,"digest":m.delegation_digest})).collect::<Vec<_>>()}),
    )?);
    let work = crate::mcp_work::Scope::load(cfg, who)?;

    let mut ids = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut audiences = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut token_digests = BTreeSet::new();
    let mut tokens = BTreeSet::new();
    for domain in [
        &cfg.identity_keys,
        &cfg.policy_keys,
        &cfg.verifier_keys,
        &cfg.mcp_assignment_keys,
    ] {
        for spec in domain {
            let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
            keys.insert(key.to_bytes());
        }
    }
    let mut sources = Vec::new();
    let mut bindings = Vec::new();
    let mut tls_roots = std::collections::BTreeMap::new();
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
        let tls = match (member.tls_ca_file, member.tls_ca_digest) {
            (None, None) => None,
            (Some(path), Some(pin)) if path.is_absolute() && digest(&pin) => {
                crate::mcp::pinned_tls_ca(&path, &pin)?;
                Some((path, pin))
            }
            _ => return Err("MCP_FEDERATION_TLS_CA_PIN_REQUIRED".into()),
        };
        tls_roots.insert(member.id.clone(), tls);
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
        let (contract, grant) = crate::mcp::read_verified_source(&local, who)?;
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
        if let Some(scope) = work.as_ref() {
            scope.validate_member(&contract, &grant, true)?;
        }
        sources.push(Source {
            id: member.id,
            cfg: local,
            contract,
            grant,
        });
    }
    if let Some(scope) = work.as_ref() {
        for cap in &scope.contract.spec.capabilities {
            let (_, resource) = cap
                .split_once(":mcp:")
                .ok_or("MCP_WORK_EXACT_CAPABILITY_REQUIRED")?;
            if sources
                .iter()
                .filter(|s| resource.starts_with(&format!("{}:", s.id)))
                .count()
                != 1
            {
                return Err("MCP_FEDERATION_UNKNOWN_WORK_SOURCE".into());
            }
        }
    }
    let assignment = crate::mcp_manager::verify_context(
        cfg,
        who,
        policy,
        work.as_ref().map(|w| w.digest.as_str()),
        &contract_set_digest,
        &delegation_set_digest,
        expires_at,
    )?;
    if let Some(signed) = assignment.as_ref() {
        expires_at = expires_at.min(signed.grant.expires_at);
    }
    for source in &mut sources {
        source.cfg.mcp_federation_member = Some(FederationMemberBinding {
            contract_set_digest: contract_set_digest.clone(),
            delegation_set_digest: delegation_set_digest.clone(),
            expires_at,
            evidence_binding: None,
            tls_ca: tls_roots.remove(&source.id).flatten(),
        });
        if let Some(signed) = assignment.as_ref() {
            source.cfg.mcp_assignment_expected_digest = Some(signed.digest()?);
        }
        let binding =
            crate::mcp::binding_digest(&source.cfg, who, policy, &source.contract, &source.grant)?;
        source.cfg.mcp_session_binding = Some(binding.clone());
        bindings.push(json!({"id":source.id,"binding":binding}));
    }
    if expires_at <= now_unix() {
        return Err("MCP_FEDERATION_EXPIRED".into());
    }
    let binding = sha256_hex(&jani_core::crypto::canonical_json(
        &json!({"domain":"jani.mcp-federation/v1","manifestDigest":pin,"sources":bindings}),
    )?);
    for source in &mut sources {
        source
            .cfg
            .mcp_federation_member
            .as_mut()
            .ok_or("MCP_FEDERATION_MEMBER_BINDING_MISSING")?
            .evidence_binding = Some(binding.clone());
    }
    Ok(Registry {
        sources,
        binding,
        expires_at,
        contract_set_digest,
        delegation_set_digest,
    })
}
pub(crate) fn inspect(cfg: &Config) -> JResult<Value> {
    let who = crate::identity::load(cfg)?;
    let policy = PolicyEngine::load(cfg)?;
    let registry = load(cfg, &who, &policy)?;
    if cfg
        .mcp_session_binding
        .as_deref()
        .is_some_and(|pin| pin != registry.binding)
    {
        return Err("MCP_FEDERATION_BINDING_MISMATCH".into());
    }
    match cfg.sub.as_deref() {
        Some("federation-verify") => {
            crate::mcp::audit(
                cfg,
                "mcp.federation.verify",
                true,
                "MCP_FEDERATION_REGISTRY_VERIFIED",
            )?;
            Ok(
                json!({"valid":true,"bindingDigest":registry.binding,"expiresAt":registry.expires_at,"contractSetDigest":registry.contract_set_digest,"delegationSetDigest":registry.delegation_set_digest,
            "sources":registry.sources.iter().map(|s|json!({"id":s.id,"contractDigest":s.cfg.mcp_contract_digest,"delegationDigest":s.cfg.mcp_delegation_digest})).collect::<Vec<_>>(),"networkInvoked":false}),
            )
        }
        Some("recovery-status") => {
            let result = jani_store::tasks::TaskStore::open(&cfg.state_dir)?
                .restricted_mcp_recovery_status(
                    &who.tenant,
                    cfg.task_id
                        .as_deref()
                        .ok_or("MCP_FEDERATION_TASK_REQUIRED")?,
                    &who.principal,
                    &cfg.purpose,
                    &cfg.root.display().to_string(),
                    &registry.binding,
                )?;
            crate::mcp::audit(
                cfg,
                "mcp.federation.recovery",
                true,
                "MCP_FEDERATION_RECOVERY_INSPECTED",
            )?;
            Ok(result)
        }
        Some("approval-context") => {
            if cfg.positional.len() != 3 {
                return Err("MCP_FEDERATION_APPROVAL_REQUIRES_SOURCE_OPERATION_RESOURCE".into());
            }
            let mut local = registry
                .sources
                .into_iter()
                .find(|s| s.id == cfg.positional[0])
                .ok_or("MCP_FEDERATION_UNKNOWN_SOURCE")?
                .cfg;
            local.positional = cfg.positional[1..].to_vec();
            crate::mcp::command(&local)
        }
        Some("work-verify" | "certification-context" | "certify") => {
            let scope =
                crate::mcp_work::Scope::load(cfg, &who)?.ok_or("MCP_WORK_CONTRACT_REQUIRED")?;
            let sources = registry
                .sources
                .iter()
                .map(|s| (&s.cfg, &s.contract, &s.grant))
                .collect::<Vec<_>>();
            let result = crate::mcp_work::evaluate_sources(
                cfg,
                &scope,
                &who,
                &policy,
                &sources,
                &registry.binding,
            )?;
            let fresh_policy = PolicyEngine::load(cfg)?;
            if load(cfg, &who, &fresh_policy)?.binding != registry.binding {
                return Err("MCP_FEDERATION_BINDING_MISMATCH".into());
            }
            if cfg.sub.as_deref() == Some("work-verify") {
                crate::mcp::audit(
                    cfg,
                    "mcp.federation.work.verify",
                    result["passed"] == true,
                    "MCP_FEDERATION_ACCEPTANCE_EVALUATED",
                )?;
                return Ok(result);
            }
            let result = crate::mcp_certification::command(
                cfg,
                &who,
                &registry.binding,
                &result,
                cfg.sub.as_deref() == Some("certify"),
            )?;
            crate::mcp::audit(
                cfg,
                "mcp.federation.certification",
                true,
                "MCP_FEDERATION_CERTIFICATION_EVALUATED",
            )?;
            Ok(result)
        }
        _ => Err("MCP_FEDERATION_COMMAND_DENIED".into()),
    }
}
