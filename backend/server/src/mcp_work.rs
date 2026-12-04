//! Operator-pinned work contract as an additional ceiling on restricted MCP.
use crate::config::{Config, JResult};
use crate::identity::VerifiedIdentity;
use crate::types::RuntimeMode;
use crate::types::{sha256_hex, Classification, WorkContract};
use jani_mcp::{AuthorizedCall, Delegation, McpContract, Mode};
use serde_json::{json, Value};

pub(crate) struct Scope {
    pub contract: WorkContract,
    pub digest: String,
}

impl Scope {
    pub(crate) fn load(cfg: &Config, who: &VerifiedIdentity) -> JResult<Option<Self>> {
        let Some(path) = cfg.contract_path.as_ref() else {
            if cfg.mcp_work_contract_digest.is_some() {
                return Err("MCP_WORK_CONTRACT_REQUIRED".into());
            }
            return Ok(None);
        };
        let expected = cfg
            .mcp_work_contract_digest
            .as_ref()
            .ok_or("MCP_WORK_CONTRACT_PIN_REQUIRED")?;
        if cfg.mode != RuntimeMode::Enterprise || !who.verified || who.subject_type != "human" {
            return Err("MCP_WORK_ENTERPRISE_IDENTITY_REQUIRED".into());
        }
        let raw = crate::mcp::read_file(path, 128 * 1024)?;
        let contract: WorkContract =
            serde_json::from_str(&raw).map_err(|_| "MCP_WORK_CONTRACT_INVALID")?;
        let digest = sha256_hex(&jani_core::crypto::canonical_serialize(&contract)?);
        if &digest != expected {
            return Err("MCP_WORK_CONTRACT_DIGEST_MISMATCH".into());
        }
        if contract.api_version != "jani.dev/v1alpha1"
            || contract.kind != "WorkContract"
            || contract.metadata.task_id.is_empty()
            || Some(contract.metadata.task_id.as_str()) != cfg.task_id.as_deref()
            || contract.metadata.tenant != who.tenant
            || contract.metadata.principal != who.principal
            || contract.metadata.workspace != cfg.root.display().to_string()
            || contract.spec.purpose != cfg.purpose
            || contract.spec.data_classification != Some(Classification::Public)
            || !contract.spec.write_paths.is_empty()
            || cfg.allow_write
            || cfg.allow_exec
            || !cfg.write_paths.is_empty()
            || !cfg.approval_ids.is_empty()
        {
            return Err("MCP_WORK_SCOPE_MISMATCH_OR_UNSUPPORTED".into());
        }
        // Explicit finite ceilings. No wildcard or resource-only grants.
        let spec = &contract.spec;
        if !spec
            .budget
            .max_tool_calls
            .is_some_and(|n| (1..=128).contains(&n))
            || spec.budget.deadline_seconds.is_none_or(|n| n == 0)
            || !spec.acceptance.is_empty()
        {
            return Err("MCP_WORK_BOUNDS_REQUIRED".into());
        }
        // Exact capabilities and acceptance: the same profile a mission template is validated against.
        jani_core::mcp_profile::validate_scope(&spec.capabilities, &spec.acceptance_checks)?;
        // Acceptance scopes may enter model context; reject detected sensitive
        // metadata rather than redacting it into a different authorization.
        let scanner = crate::data::Governance::new(
            crate::policy::DataPolicySpec {
                source_default: Classification::Public,
                redact_secrets: false,
                ..Default::default()
            },
            who.tenant.clone(),
            who.principal.clone(),
            cfg.purpose.clone(),
        );
        let metadata = json!({"capabilities":spec.capabilities,"checks":spec.acceptance_checks});
        let classified = scanner.classify(
            &crate::types::Provenance {
                kind: "mcp-work".into(),
                resource: "acceptance-scope".into(),
                revision: None,
            },
            &metadata.to_string(),
        );
        if classified.original != Classification::Public || classified.secrets_found > 0 {
            return Err("MCP_WORK_PUBLIC_SCOPE_REQUIRED".into());
        }
        Ok(Some(Self { contract, digest }))
    }

    pub(crate) fn permits(&self, action: &str, resource: &str) -> bool {
        self.contract
            .spec
            .capabilities
            .iter()
            .any(|c| c == &format!("{action}:{resource}"))
    }

    pub(crate) fn validate_source(
        &self,
        contract: &McpContract,
        grant: &Delegation,
    ) -> JResult<()> {
        self.validate_member(contract, grant, false)
    }

    pub(crate) fn validate_member(
        &self,
        contract: &McpContract,
        grant: &Delegation,
        allow_other_sources: bool,
    ) -> JResult<()> {
        let prefix = format!("mcp:{}:", contract.server.id);
        for cap in &self.contract.spec.capabilities {
            let (action, resource) = cap
                .split_once(":mcp:")
                .ok_or("MCP_WORK_EXACT_CAPABILITY_REQUIRED")?;
            let full = format!("mcp:{resource}");
            let Some(resource) = full.strip_prefix(&prefix) else {
                if allow_other_sources {
                    continue;
                }
                return Err("MCP_WORK_SOURCE_MISMATCH".into());
            };
            if action == "mcp.tools.list" && resource == "catalogue" {
                continue;
            }
            let op = action
                .strip_prefix("mcp.")
                .ok_or("MCP_WORK_OPERATION_INVALID")?;
            if !contract
                .operations
                .get(op)
                .is_some_and(|op| op.is_public_read())
                || !grant.operations.iter().any(|g| g == op)
                || !grant.resources.iter().any(|g| g == resource)
            {
                return Err("MCP_WORK_SOURCE_SCOPE_DENIED".into());
            }
        }
        Ok(())
    }
}

/// Re-evaluate acceptance from independently signed source responses retained
/// by the invocation ledger, not from a model's text or claimed tool result.
pub(crate) fn evaluate(
    cfg: &Config,
    scope: &Scope,
    who: &VerifiedIdentity,
    policy: &crate::policy::PolicyEngine,
    contract: &McpContract,
    grant: &Delegation,
    binding: &str,
) -> JResult<Value> {
    evaluate_sources(cfg, scope, who, policy, &[(cfg, contract, grant)], binding)
}

/// All retained records are routed by the signed call's server ID; foreign
/// records are errors, not ignored. Acceptance is evaluated once globally.
pub(crate) fn evaluate_sources(
    cfg: &Config,
    scope: &Scope,
    who: &VerifiedIdentity,
    policy: &crate::policy::PolicyEngine,
    sources: &[(&Config, &McpContract, &Delegation)],
    binding: &str,
) -> JResult<Value> {
    let task_id = cfg.task_id.as_deref().ok_or("MCP_WORK_TASK_REQUIRED")?;
    let status = jani_store::tasks::TaskStore::open(&cfg.state_dir)?
        .restricted_mcp_recovery_status(
            &who.tenant,
            task_id,
            &who.principal,
            &cfg.purpose,
            &cfg.root.display().to_string(),
            binding,
        )?;
    let safe = status["recoveryState"] == "safe"
        && matches!(
            status["taskStatus"].as_str(),
            Some("running" | "paused" | "completed" | "awaiting_certification")
        );
    let ledger = jani_store::mcp_ledger::Ledger::open(&cfg.state_dir)?;
    let records = ledger.work_evidence(binding)?;
    let governance = crate::data::Governance::new(
        policy.data_policy(),
        who.tenant.clone(),
        who.principal.clone(),
        cfg.purpose.clone(),
    );
    let mut observed = Vec::new();
    let mut receipt_digests = Vec::new();
    for record in records {
        let call: AuthorizedCall =
            serde_json::from_value(record.call).map_err(|_| "MCP_WORK_EVIDENCE_INVALID")?;
        let (cfg, contract, grant) = sources
            .iter()
            .copied()
            .find(|(_, contract, _)| contract.server.id == call.server_id)
            .ok_or("MCP_WORK_EVIDENCE_FOREIGN_SOURCE")?;
        let resource = format!("mcp:{}:{}", contract.server.id, call.resource);
        let action = format!("mcp.{}", call.operation);
        if call.request_classification != Classification::Public
            || !scope.permits(&action, &resource)
            || call.server_id != contract.server.id
            || record.verified_at > jani_core::types::now_unix()
        {
            return Err("MCP_WORK_EVIDENCE_SCOPE_MISMATCH".into());
        }
        let ctx = jani_mcp::Context {
            tenant: &who.tenant,
            initiator: &who.principal,
            agent: &cfg.mcp_agent,
            task_id: cfg.task_id.as_deref().ok_or("MCP_WORK_TASK_REQUIRED")?,
            purpose: &cfg.purpose,
            now: record.verified_at,
            contract_keys: &cfg.mcp_contract_keys,
            delegation_keys: &cfg.mcp_delegation_keys,
        };
        let authorized = jani_mcp::authorize(
            contract,
            grant,
            &ctx,
            &call.operation,
            &call.resource,
            call.arguments.clone(),
            Classification::Public,
        )?;
        if authorized.request_digest != call.request_digest
            || record.request_digest != call.request_digest
            || jani_core::crypto::canonical_serialize(&authorized)?
                != jani_core::crypto::canonical_serialize(&call)?
            || !contract
                .operations
                .get(&call.operation)
                .is_some_and(|spec| spec.mode == Mode::Read && spec.is_public_read())
        {
            return Err("MCP_WORK_EVIDENCE_REQUEST_MISMATCH".into());
        }
        let request = crate::types::ActionRequest {
            task_id: task_id.into(),
            invocation_id: crate::types::new_id("mcp-work-verify"),
            tenant_id: who.tenant.clone(),
            principal_id: who.principal.clone(),
            action: action.clone(),
            resource: resource.clone(),
            effect: crate::types::Effect::Read,
            risk: crate::types::RiskTier::R1,
            arguments_digest: sha256_hex(&jani_core::crypto::canonical_json(&call.arguments)?),
            idempotency_key: None,
        };
        let decision = policy.evaluate_with_identity(cfg, Some(who), &request);
        let approval_digest = match decision.decision {
            crate::types::Decision::Permit if record.approval.is_none() => None,
            crate::types::Decision::RequireApproval => {
                let expected = crate::mcp_read_approval::context(cfg, &request, &call, &decision)?;
                let approval = record
                    .approval
                    .ok_or("MCP_WORK_EVIDENCE_APPROVAL_MISSING")?;
                crate::mcp_read_approval::verify_historical(
                    cfg,
                    &expected,
                    approval.clone(),
                    record.verified_at,
                )?;
                Some(sha256_hex(&jani_core::crypto::canonical_json(&approval)?))
            }
            _ => return Err("MCP_WORK_EVIDENCE_POLICY_DENIED".into()),
        };
        crate::mcp::verify_receipt_not_revoked(cfg, &record.response)?;
        let result = crate::mcp::verified_release_at(
            &governance,
            contract,
            grant,
            &call,
            &record.response,
            &cfg.mcp_receipt_keys,
            record.verified_at,
        )?;
        if result["classification"] != json!(Classification::Public) {
            return Err("MCP_WORK_EVIDENCE_NOT_PUBLIC".into());
        }
        let mut evidence = json!({"requestDigest":record.request_digest,"verifiedAt":record.verified_at,"response":record.response});
        if let Some(digest) = approval_digest {
            evidence["approvalDigest"] = json!(digest);
        }
        receipt_digests.push(sha256_hex(&jani_core::crypto::canonical_json(&evidence)?));
        observed.push((action, resource, call.request_digest));
    }
    let after = jani_store::tasks::TaskStore::open(&cfg.state_dir)?
        .restricted_mcp_recovery_status(
            &who.tenant,
            task_id,
            &who.principal,
            &cfg.purpose,
            &cfg.root.display().to_string(),
            binding,
        )?;
    if status != after {
        return Err("MCP_WORK_TASK_CHANGED_DURING_VERIFICATION".into());
    }
    let checks=scope.contract.spec.acceptance_checks.iter().map(|check|{
        let matched=observed.iter().find(|(action,resource,_)|check.pattern.as_ref()==Some(action) && check.path.as_ref()==Some(resource));
        json!({"id":check.id,"kind":check.kind,"passed":matched.is_some(),"requestDigest":matched.map(|(_,_,digest)|digest)})
    }).collect::<Vec<_>>();
    Ok(
        json!({"workContractDigest":scope.digest,"taskId":scope.contract.metadata.task_id,"passed":safe && checks.iter().all(|c|c["passed"]==true),"taskStatus":status["taskStatus"],"recoveryState":status["recoveryState"],"checks":checks,"verifiedReads":observed.len(),"receiptDigests":receipt_digests,"networkInvoked":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use jani_core::types::now_unix;
    use jani_store::mcp_ledger::Ledger;
    use jani_store::tasks::{TaskCheckpoint, TaskStore};
    use std::fs;

    fn key(seed: u8, id: &str) -> String {
        let k = SigningKey::from_bytes(&[seed; 32]);
        format!("{id}:{}", hex::encode(k.verifying_key().to_bytes()))
    }
    fn sign(seed: u8, id: &str, bytes: &[u8]) -> jani_mcp::Signature {
        let k = SigningKey::from_bytes(&[seed; 32]);
        jani_mcp::Signature {
            key_id: id.into(),
            value: hex::encode(k.sign(bytes).to_bytes()),
        }
    }

    #[test]
    fn independently_rechecks_signed_work_evidence_and_rejects_tampering() {
        let root = std::env::temp_dir().join(crate::types::new_id("jani-mcp-work-test"));
        fs::create_dir_all(&root).unwrap();
        let now = now_unix();
        let mut cfg = Config::baseline();
        cfg.mode = RuntimeMode::Enterprise;
        cfg.tenant = "org".into();
        cfg.principal = "human".into();
        cfg.task_id = Some("task".into());
        cfg.root = root.clone();
        cfg.state_dir = root.join("state");
        let who = VerifiedIdentity {
            tenant: "org".into(),
            principal: "human".into(),
            subject_type: "human".into(),
            issuer: "issuer".into(),
            roles: vec![],
            groups: vec![],
            approval_scopes: vec![],
            verified: true,
            expires_at: Some(now + 240),
        };
        let mut assertion = crate::identity::IdentityAssertion {
            api_version: "jani.dev/v1alpha1".into(),
            kind: "IdentityAssertion".into(),
            principal: who.principal.clone(),
            tenant: who.tenant.clone(),
            subject_type: who.subject_type.clone(),
            issuer: who.issuer.clone(),
            roles: who.roles.clone(),
            groups: who.groups.clone(),
            approval_scopes: who.approval_scopes.clone(),
            issued_at: now - 1,
            expires_at: now + 240,
            nonce: "identity-fixture".into(),
            signature: None,
        };
        let sig = sign(1, "identity", &assertion.signing_bytes().unwrap());
        assertion.signature = Some(crate::identity::IdentitySignature {
            key_id: sig.key_id,
            value: sig.value,
        });
        let id_path = root.join("identity.json");
        fs::write(&id_path, serde_json::to_vec(&assertion).unwrap()).unwrap();
        cfg.identity_path = Some(id_path);
        cfg.identity_keys = vec![key(1, "identity")];
        let work:WorkContract=serde_json::from_value(json!({
            "apiVersion":"jani.dev/v1alpha1","kind":"WorkContract",
            "metadata":{"taskId":"task","tenant":"org","principal":"human","workspace":root},
            "spec":{"purpose":cfg.purpose,"dataClassification":"PUBLIC",
                "capabilities":["mcp.news.read:mcp:source:news","mcp.tools.list:mcp:source:catalogue"],
                "budget":{"maxToolCalls":5,"deadlineSeconds":120},
                "acceptanceChecks":[{"id":"read-news","kind":"mcp_verified_read","pattern":"mcp.news.read","path":"mcp:source:news"}]}
        })).unwrap();
        let work_path = root.join("work.json");
        fs::write(&work_path, serde_json::to_vec(&work).unwrap()).unwrap();
        cfg.contract_path = Some(work_path);
        cfg.mcp_work_contract_digest = Some(sha256_hex(
            &jani_core::crypto::canonical_serialize(&work).unwrap(),
        ));
        let scope = Scope::load(&cfg, &who).unwrap().unwrap();
        assert!(scope.permits("mcp.news.read", "mcp:source:news"));
        assert!(!scope.permits("mcp.news.read", "mcp:source:other"));
        let mut contract: McpContract=serde_json::from_value(json!({
            "apiVersion":jani_mcp::PROTOCOL,"kind":"McpGovernanceContract","server":{"id":"source","endpoint":"https://source.example.com/mcp","audience":"https://source.example.com/mcp","authorizationIssuer":"https://auth.example.com","receiptKeyId":"receipt"},
            "operations":{"news.read":{"tool":"read_news","mode":"read","requiredRoles":["employee"],"requiredEntitlements":["news.read"],"inputSchema":{"type":"object","properties":{"resource":{"type":"string"}},"required":["resource"],"additionalProperties":false},"maxRequestClassification":"PUBLIC","maxResponseClassification":"PUBLIC"}}
        })).unwrap();
        contract.signature = Some(sign(2, "contract", &contract.signing_bytes().unwrap()));
        let mut grant:Delegation=serde_json::from_value(json!({
            "apiVersion":jani_mcp::PROTOCOL,"kind":"McpDelegation","serverId":"source","audience":"https://source.example.com/mcp",
            "tenant":"org","initiator":"human","agent":cfg.mcp_agent,"taskId":"task","purpose":cfg.purpose,"issuedAt":now-1,"expiresAt":now+240,
            "roles":["employee"],"entitlements":["news.read"],"resources":["news"],"operations":["news.read"],"maxClassification":"PUBLIC"
        })).unwrap();
        grant.signature = Some(sign(3, "grant", &grant.signing_bytes().unwrap()));
        cfg.mcp_contract_keys = vec![key(2, "contract")];
        cfg.mcp_delegation_keys = vec![key(3, "grant")];
        cfg.mcp_receipt_keys = vec![key(4, "receipt")];
        let cp = root.join("source.json");
        fs::write(&cp, serde_json::to_vec(&contract).unwrap()).unwrap();
        cfg.mcp_contract_path = Some(cp);
        let gp = root.join("grant.json");
        fs::write(&gp, serde_json::to_vec(&grant).unwrap()).unwrap();
        cfg.mcp_delegation_path = Some(gp);
        let mut policy:jani_core::policy::PolicyBundle=serde_json::from_value(json!({
            "apiVersion":"jani.dev/v1alpha1","kind":"OrganizationPolicy","metadata":{"organization":"org","tenant":"org","issuer":"issuer","revision":"work-test","issuedAt":now-1,"expiresAt":now+240},
            "spec":{"data":{"sourceDefault":"PUBLIC"},"rules":[{"action":"mcp.news.read","resource":"mcp:source:news","effect":"read","approval":"manager"}]}
        })).unwrap();
        let signature = sign(5, "policy", &policy.signing_bytes().unwrap());
        policy.signature = Some(jani_core::policy::PolicySignature {
            key_id: signature.key_id,
            value: signature.value,
        });
        let pp = root.join("policy.json");
        fs::write(&pp, serde_json::to_vec(&policy).unwrap()).unwrap();
        cfg.policy_path = Some(pp);
        cfg.policy_keys = vec![key(5, "policy")];
        let engine = crate::policy::PolicyEngine::load(&cfg).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let private = |path: &std::path::Path, raw: &[u8]| {
                fs::write(path, raw).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            };
            let mut federation = cfg.clone();
            federation.contract_path = None;
            federation.mcp_work_contract_digest = None;
            federation.mcp_contract_path = None;
            federation.mcp_delegation_path = None;
            federation.mcp_contract_keys.clear();
            federation.mcp_delegation_keys.clear();
            federation.mcp_receipt_keys.clear();
            let mut members = Vec::new();
            for (id, seed) in [("alpha", 20u8), ("beta", 30u8)] {
                let mut source = contract.clone();
                source.server.id = id.into();
                source.server.endpoint = format!("https://{id}.example.com/mcp");
                source.server.audience = source.server.endpoint.clone();
                source.server.receipt_key_id = format!("{id}-receipt");
                source.signature = Some(sign(
                    seed,
                    &format!("{id}-contract"),
                    &source.signing_bytes().unwrap(),
                ));
                let mut delegation = grant.clone();
                delegation.server_id = id.into();
                delegation.audience = source.server.audience.clone();
                delegation.signature = Some(sign(
                    seed + 1,
                    &format!("{id}-grant"),
                    &delegation.signing_bytes().unwrap(),
                ));
                let cp = root.join(format!("{id}-contract.json"));
                let gp = root.join(format!("{id}-grant.json"));
                let tp = root.join(format!("{id}-credential"));
                private(&cp, &serde_json::to_vec(&source).unwrap());
                private(&gp, &serde_json::to_vec(&delegation).unwrap());
                private(&tp, crate::types::new_id(id).as_bytes());
                members.push(json!({"id":id,"contract":cp,"contractDigest":source.digest().unwrap(),"delegation":gp,
                    "delegationDigest":delegation.digest().unwrap(),"tokenFile":tp,"contractKeys":[key(seed,&format!("{id}-contract"))],
                    "delegationKeys":[key(seed+1,&format!("{id}-grant"))],"receiptKeys":[key(seed+2,&format!("{id}-receipt"))]}));
            }
            let manifest = json!({"version":1,"sources":members});
            let path = root.join("federation.json");
            let write = |cfg: &mut Config, value: &Value| {
                let raw = serde_json::to_vec(value).unwrap();
                private(&path, &raw);
                cfg.mcp_federation_path = Some(path.clone());
                cfg.mcp_federation_digest = Some(sha256_hex(&raw));
            };
            write(&mut federation, &manifest);
            let registry = crate::mcp_federation::load(&federation, &who, &engine).unwrap();
            assert_eq!(registry.sources.len(), 2);
            assert_ne!(
                registry.sources[0].cfg.mcp_session_binding,
                registry.sources[1].cfg.mcp_session_binding
            );
            assert_ne!(
                registry.sources[0].cfg.mcp_token_path,
                registry.sources[1].cfg.mcp_token_path
            );
            let binding = registry.binding;
            federation.command = "mcp".into();
            federation.sub = Some("federation-verify".into());
            assert_eq!(
                crate::mcp::command(&federation).unwrap()["bindingDigest"],
                binding
            );
            federation.mcp_session_binding = Some(binding.clone());
            federation.mcp_agent_only = true;
            let governance = crate::data::Governance::new(
                engine.data_policy(),
                "org",
                "human",
                &federation.purpose,
            );
            let catalogue = crate::http::legacy_block_on(crate::mcp::AgentCatalogue::discover(
                &federation,
                &governance,
                || std::future::ready(Ok(())),
            ))
            .unwrap();
            assert!(catalogue.specs().is_empty());
            let mut wrong_binding = federation.clone();
            wrong_binding.mcp_session_binding = Some("a".repeat(64));
            assert!(
                crate::http::legacy_block_on(crate::mcp::AgentCatalogue::discover(
                    &wrong_binding,
                    &governance,
                    || std::future::ready(Ok(()))
                ))
                .is_err()
            );
            for (field, value) in [
                ("id", json!("alpha")),
                (
                    "contractKeys",
                    manifest["sources"][0]["contractKeys"].clone(),
                ),
                ("tokenFile", manifest["sources"][0]["tokenFile"].clone()),
                ("contractDigest", json!("f".repeat(64))),
                ("delegationDigest", json!("e".repeat(64))),
                ("receiptKeys", json!([key(1, "identity-alias")])),
                ("unexpected", json!(true)),
            ] {
                let mut invalid = manifest.clone();
                invalid["sources"][1][field] = value;
                write(&mut federation, &invalid);
                assert!(
                    crate::mcp_federation::load(&federation, &who, &engine).is_err(),
                    "{field}"
                );
            }
            let previous = federation.mcp_federation_digest.clone();
            write(&mut federation, &manifest);
            let correct = federation.mcp_federation_digest.clone();
            federation.mcp_federation_digest = previous;
            assert!(crate::mcp_federation::load(&federation, &who, &engine).is_err());
            federation.mcp_federation_digest = correct;
            federation.revoked_keys.push("beta-receipt".into());
            assert!(crate::mcp_federation::load(&federation, &who, &engine).is_err());
            federation.revoked_keys.clear();
            federation.state_dir = root.join("federation-state");
            let mut store = jani_store::tasks::TaskStore::open(&federation.state_dir).unwrap();
            let checkpoint = TaskCheckpoint {
                tenant: who.tenant.clone(),
                task_id: "task".into(),
                epoch: 1,
                status: "running".into(),
                run_id: Some("run".into()),
                approval_id: None,
                principal: who.principal.clone(),
                purpose: federation.purpose.clone(),
                workspace: root.display().to_string(),
                messages: vec![
                    json!({"role":"system","content":"You are Jani in restricted public MCP mode."}),
                    json!({"role":"user","content":"Read from both sources."}),
                ],
                updated_at: 0,
            };
            store.start_restricted_mcp(&checkpoint).unwrap();
            store
                .checkpoint(
                    "org",
                    "task",
                    1,
                    "running",
                    Some("run"),
                    None,
                    "human",
                    &federation.purpose,
                    &root.display().to_string(),
                    &checkpoint.messages,
                )
                .unwrap();
            store.mcp_boundary(&checkpoint, &binding, true).unwrap();
            federation.sub = Some("recovery-status".into());
            assert_eq!(
                crate::mcp::command(&federation).unwrap()["recoverable"],
                true
            );
            let raw = fs::read(&path).unwrap();
            let mut changed = raw.clone();
            changed.push(b' ');
            private(&path, &changed);
            federation.mcp_federation_digest = Some(sha256_hex(&changed));
            assert!(crate::mcp::command(&federation)
                .unwrap_err()
                .contains("MCP_FEDERATION_BINDING_MISMATCH"));
            private(&path, &raw);
            federation.mcp_federation_digest = Some(sha256_hex(&raw));
            let resumed = store
                .claim_restricted_mcp(
                    "org",
                    "task",
                    "human",
                    &federation.purpose,
                    &root.display().to_string(),
                    &binding,
                )
                .unwrap();
            assert_eq!(resumed.epoch, 2);
            assert_eq!(resumed.messages, checkpoint.messages);
            drop(store);

            // An independently signed policy grants these two fixture reads.
            // Exercise the actual gateway preparation and durable replay fence,
            // never transport to the example endpoints.
            let mut value = serde_json::to_value(&policy).unwrap();
            value["spec"]["rules"] = json!([
                {"action":"mcp.news.read","resource":"mcp:alpha:news","effect":"read"},
                {"action":"mcp.news.read","resource":"mcp:beta:news","effect":"read"}
            ]);
            let mut allowed: jani_core::policy::PolicyBundle =
                serde_json::from_value(value).unwrap();
            let sig = sign(5, "policy", &allowed.signing_bytes().unwrap());
            allowed.signature = Some(jani_core::policy::PolicySignature {
                key_id: sig.key_id,
                value: sig.value,
            });
            let allowed_path = root.join("federation-policy.json");
            private(&allowed_path, &serde_json::to_vec(&allowed).unwrap());
            federation.policy_path = Some(allowed_path);
            federation.state_dir = root.join("federation-preparation-state");
            let allowed_engine = crate::policy::PolicyEngine::load(&federation).unwrap();
            let registry = crate::mcp_federation::load(&federation, &who, &allowed_engine).unwrap();
            for source in registry.sources {
                let mut route = source.cfg;
                route.sub = Some("call-agent".into());
                route.positional = vec!["news.read".into(), "news".into()];
                assert!(
                    crate::mcp::reserve_test_read(&route, json!({"resource":"other"})).is_err()
                );
                crate::mcp::reserve_test_read(&route, json!({"resource":"news"})).unwrap();
                assert!(crate::mcp::reserve_test_read(&route, json!({"resource":"news"})).is_err());
            }
            // Managed federation: one work contract, aggregate signed grant,
            // distinct exact-read approvals, two receipts and one certificate.
            use jani_core::mcp_assignment::{
                ApprovalContext, CompletionCertificate, CompletionContext, Context, Grant,
                ReadApproval, SignedCompletion, SignedGrant, SignedReadApproval,
            };
            federation.state_dir = root.join("federation-managed-state");
            federation.mcp_session_binding = None;
            federation.sub = Some("federation-verify".into());
            let mut value = serde_json::to_value(&work).unwrap();
            value["spec"]["capabilities"] = json!([
                "mcp.news.read:mcp:alpha:news",
                "mcp.news.read:mcp:beta:news"
            ]);
            value["spec"]["acceptanceChecks"] = json!([
                {"id":"alpha-read","kind":"mcp_verified_read","pattern":"mcp.news.read","path":"mcp:alpha:news"},
                {"id":"beta-read","kind":"mcp_verified_read","pattern":"mcp.news.read","path":"mcp:beta:news"}
            ]);
            let work: WorkContract = serde_json::from_value(value.clone()).unwrap();
            let wp = root.join("federation-work.json");
            private(&wp, &serde_json::to_vec(&work).unwrap());
            federation.contract_path = Some(wp.clone());
            federation.mcp_work_contract_digest = Some(sha256_hex(
                &jani_core::crypto::canonical_serialize(&work).unwrap(),
            ));
            let mut invalid = value.clone();
            invalid["spec"]["capabilities"]
                .as_array_mut()
                .unwrap()
                .push(json!("mcp.news.read:mcp:foreign:news"));
            let foreign: WorkContract = serde_json::from_value(invalid).unwrap();
            let mut bad = federation.clone();
            bad.mcp_work_contract_digest = Some(sha256_hex(
                &jani_core::crypto::canonical_serialize(&foreign).unwrap(),
            ));
            private(&wp, &serde_json::to_vec(&foreign).unwrap());
            assert!(crate::mcp::command(&bad)
                .unwrap_err()
                .contains("MCP_FEDERATION_UNKNOWN_WORK_SOURCE"));
            private(&wp, &serde_json::to_vec(&work).unwrap());
            let mut approval_policy = serde_json::to_value(&allowed).unwrap();
            for rule in approval_policy["spec"]["rules"].as_array_mut().unwrap() {
                rule["approval"] = json!("manager");
            }
            let mut approval_policy: jani_core::policy::PolicyBundle =
                serde_json::from_value(approval_policy).unwrap();
            let sig = sign(5, "policy", &approval_policy.signing_bytes().unwrap());
            approval_policy.signature = Some(jani_core::policy::PolicySignature {
                key_id: sig.key_id,
                value: sig.value,
            });
            private(
                federation.policy_path.as_ref().unwrap(),
                &serde_json::to_vec(&approval_policy).unwrap(),
            );
            let engine = crate::policy::PolicyEngine::load(&federation).unwrap();
            let pins = crate::mcp::command(&federation).unwrap();
            let assignment = Grant {
                context: Context {
                    tenant: "org".into(),
                    principal: "human".into(),
                    task_id: "task".into(),
                    workspace: root.display().to_string(),
                    purpose: federation.purpose.clone(),
                    agent: federation.mcp_agent.clone(),
                    work_contract_digest: federation.mcp_work_contract_digest.clone().unwrap(),
                    policy_digest: sha256_hex(&approval_policy.signing_bytes().unwrap()),
                    mcp_contract_digest: pins["contractSetDigest"].as_str().unwrap().into(),
                    delegation_digest: pins["delegationSetDigest"].as_str().unwrap().into(),
                },
                manager: "manager".into(),
                nonce: "federation-assignment".into(),
                prompt_digest: sha256_hex(b"Read both sources."),
                issued_at: now - 1,
                expires_at: now + 180,
            };
            let sig = sign(6, "manager", &assignment.signing_bytes().unwrap());
            let signed = SignedGrant {
                grant: assignment,
                key_id: sig.key_id,
                signature: sig.value,
            };
            let ap = root.join("federation-assignment.json");
            private(&ap, &serde_json::to_vec(&signed).unwrap());
            federation.mcp_assignment_path = Some(ap.clone());
            federation.mcp_assignment_keys = vec![key(6, "manager")];
            federation.verifier_keys = vec![key(7, "verifier")];
            let registry = crate::mcp_federation::load(&federation, &who, &engine).unwrap();
            let binding = registry.binding.clone();
            federation.mcp_session_binding = Some(binding.clone());
            // A signed single-source pin cannot replace the aggregate pin.
            let mut wrong = signed.clone();
            wrong.grant.context.mcp_contract_digest =
                registry.sources[0].contract.digest().unwrap();
            wrong.signature = sign(6, "manager", &wrong.grant.signing_bytes().unwrap()).value;
            private(&ap, &serde_json::to_vec(&wrong).unwrap());
            assert!(crate::mcp::command(&federation).is_err());
            private(&ap, &serde_json::to_vec(&signed).unwrap());
            let mut store = jani_store::tasks::TaskStore::open(&federation.state_dir).unwrap();
            let mut queued = jani_store::tasks::McpDispatchItem {
                tenant: "org".into(),
                task_id: "task".into(),
                profile: "federated".into(),
                profile_digest: "b".repeat(64),
                binding: binding.clone(),
                assignment_digest: signed.digest().unwrap(),
                nonce: signed.grant.nonce.clone(),
                status: "queued".into(),
                attempt: 0,
            };
            assert!(store.enqueue_mcp_dispatch(&queued).unwrap());
            assert_eq!(store.claim_mcp_dispatch(&queued).unwrap(), 1);
            queued.status = "running".into();
            queued.attempt = 1;
            store
                .start_restricted_mcp_dispatched(
                    &checkpoint,
                    Some((&queued.assignment_digest, &queued.nonce)),
                    Some(1),
                )
                .unwrap();
            store
                .checkpoint(
                    "org",
                    "task",
                    1,
                    "running",
                    Some("run"),
                    None,
                    "human",
                    &federation.purpose,
                    &root.display().to_string(),
                    &checkpoint.messages,
                )
                .unwrap();
            store.mcp_boundary(&checkpoint, &binding, true).unwrap();
            let mut ledger = Ledger::open(&federation.state_dir).unwrap();
            let args_path = root.join("federation-arguments.json");
            private(
                &args_path,
                &serde_json::to_vec(&json!({"resource":"news"})).unwrap(),
            );
            federation.sub = Some("approval-context".into());
            federation.mcp_input_path = Some(args_path);
            let mut approvals = Vec::new();
            for source in &registry.sources {
                federation.positional = vec![source.id.clone(), "news.read".into(), "news".into()];
                let context = crate::mcp::command(&federation).unwrap();
                let context: ApprovalContext =
                    serde_json::from_value(context["context"].clone()).unwrap();
                assert_eq!(context.resource, format!("mcp:{}:news", source.id));
                let approval = ReadApproval {
                    context,
                    nonce: format!("approval-{}", source.id),
                    issued_at: now - 1,
                    expires_at: now + 120,
                };
                let sig = sign(6, "manager", &approval.signing_bytes().unwrap());
                approvals.push(SignedReadApproval {
                    approval,
                    key_id: sig.key_id,
                    signature: sig.value,
                });
            }
            let approvals_path = root.join("federation-approvals.json");
            private(
                &approvals_path,
                &serde_json::to_vec(&approvals[..1]).unwrap(),
            );
            let mut beta = registry.sources[1].cfg.clone();
            beta.sub = Some("call-agent".into());
            beta.positional = vec!["news.read".into(), "news".into()];
            beta.mcp_read_approvals_path = Some(approvals_path.clone());
            assert!(crate::mcp::reserve_test_read(&beta, json!({"resource":"news"})).is_err());
            private(&approvals_path, &serde_json::to_vec(&approvals).unwrap());
            federation.sub = Some("work-verify".into());
            federation.positional.clear();
            assert_eq!(crate::mcp::command(&federation).unwrap()["passed"], false);
            for (index, source) in registry.sources.iter().enumerate() {
                let mut route = source.cfg.clone();
                route.sub = Some("call-agent".into());
                route.positional = vec!["news.read".into(), "news".into()];
                route.mcp_read_approvals_path = Some(approvals_path.clone());
                let ctx = jani_mcp::Context {
                    tenant: "org",
                    initiator: "human",
                    agent: &route.mcp_agent,
                    task_id: "task",
                    purpose: &route.purpose,
                    now: now_unix(),
                    contract_keys: &route.mcp_contract_keys,
                    delegation_keys: &route.mcp_delegation_keys,
                };
                let call = jani_mcp::authorize(
                    &source.contract,
                    &source.grant,
                    &ctx,
                    "news.read",
                    "news",
                    json!({"resource":"news"}),
                    Classification::Public,
                )
                .unwrap();
                crate::mcp::reserve_test_read(&route, call.arguments.clone()).unwrap();
                let payload = json!({"resultType":"complete","content":[{"type":"text","text":"Public news"}]});
                let mut receipt = jani_mcp::ResponseReceipt {
                    request_digest: call.request_digest.clone(),
                    result_digest: sha256_hex(
                        &jani_core::crypto::canonical_json(&payload).unwrap(),
                    ),
                    tenant: call.tenant.clone(),
                    initiator: call.initiator.clone(),
                    agent: call.agent.clone(),
                    task_id: call.task_id.clone(),
                    operation: call.operation.clone(),
                    resource: call.resource.clone(),
                    purpose: call.purpose.clone(),
                    role: call.role.clone(),
                    entitlements: call.entitlements.clone(),
                    classification: Classification::Public,
                    filtered: true,
                    expires_at: now + 120,
                    signature: None,
                };
                receipt.signature = Some(sign(
                    if index == 0 { 22 } else { 32 },
                    &source.contract.server.receipt_key_id,
                    &receipt.signing_bytes().unwrap(),
                ));
                let mut response = json!({"jsonrpc":"2.0","result":payload});
                response["result"]["_meta"] = json!({(jani_mcp::RECEIPT_META):receipt});
                let effect=sha256_hex(&jani_core::crypto::canonical_json(&json!({"tenant":call.tenant,"task":call.task_id,"server":call.server_id,"audience":source.contract.server.audience,"operation":call.operation,"resource":call.resource,"arguments":call.arguments})).unwrap());
                assert_eq!(
                    route
                        .mcp_federation_member
                        .as_ref()
                        .unwrap()
                        .evidence_binding
                        .as_deref(),
                    Some(binding.as_str())
                );
                ledger
                    .verified_work(
                        &effect,
                        &call.request_digest,
                        &binding,
                        &serde_json::to_value(&call).unwrap(),
                        &response,
                        now_unix(),
                    )
                    .unwrap();
                let result = crate::mcp::command(&federation).unwrap();
                assert_eq!(result["verifiedReads"], index + 1);
                assert_eq!(result["passed"], index == 1);
            }
            fs::remove_file(approvals_path).unwrap();
            federation.sub = Some("certification-context".into());
            assert!(crate::mcp::command(&federation).is_err());
            store
                .checkpoint(
                    "org",
                    "task",
                    1,
                    "awaiting_certification",
                    Some("run"),
                    None,
                    "human",
                    &federation.purpose,
                    &root.display().to_string(),
                    &checkpoint.messages,
                )
                .unwrap();
            store
                .finish_mcp_dispatch(&queued, "awaiting_certification")
                .unwrap();
            queued.status = "awaiting_certification".into();
            assert!(store.finish_mcp_dispatch(&queued, "completed").is_err());
            let result = crate::mcp::command(&federation).unwrap();
            let context: CompletionContext =
                serde_json::from_value(result["context"].clone()).unwrap();
            let cert = CompletionCertificate {
                context,
                verifier: "reviewer".into(),
                issued_at: now_unix(),
                expires_at: now + 120,
            };
            let sig = sign(7, "verifier", &cert.signing_bytes().unwrap());
            let signed = SignedCompletion {
                certificate: cert,
                key_id: sig.key_id,
                signature: sig.value,
            };
            let cp = root.join("federation-certificate.json");
            private(&cp, &serde_json::to_vec(&signed).unwrap());
            federation.mcp_completion_path = Some(cp);
            federation.sub = Some("certify".into());
            assert_eq!(crate::mcp::command(&federation).unwrap()["certified"], true);
            store.finish_mcp_dispatch(&queued, "completed").unwrap();
            assert_eq!(
                store.list_mcp_dispatch("org", false).unwrap()[0].status,
                "completed"
            );
            assert_eq!(
                crate::mcp::command(&federation).unwrap()["newlyCertified"],
                false
            );
        }
        use jani_core::mcp_assignment::{
            CompletionCertificate, CompletionContext, Context, Grant, SignedCompletion, SignedGrant,
        };
        let assignment = Grant {
            context: Context {
                tenant: "org".into(),
                principal: "human".into(),
                task_id: "task".into(),
                workspace: root.display().to_string(),
                purpose: cfg.purpose.clone(),
                agent: cfg.mcp_agent.clone(),
                work_contract_digest: scope.digest.clone(),
                policy_digest: sha256_hex(&policy.signing_bytes().unwrap()),
                mcp_contract_digest: contract.digest().unwrap(),
                delegation_digest: grant.digest().unwrap(),
            },
            manager: "manager".into(),
            nonce: "assignment-nonce".into(),
            prompt_digest: sha256_hex(b"read news"),
            issued_at: now - 1,
            expires_at: now + 180,
        };
        let sig = sign(6, "manager", &assignment.signing_bytes().unwrap());
        let signed = SignedGrant {
            grant: assignment,
            key_id: sig.key_id,
            signature: sig.value,
        };
        let assignment_path = root.join("assignment.json");
        fs::write(&assignment_path, serde_json::to_vec(&signed).unwrap()).unwrap();
        cfg.mcp_assignment_path = Some(assignment_path);
        cfg.mcp_assignment_keys = vec![key(6, "manager")];
        cfg.verifier_keys = vec![key(7, "verifier")];
        let binding = crate::mcp::recovery_binding(&cfg, &who, &engine).unwrap();
        let checkpoint = TaskCheckpoint {
            tenant: "org".into(),
            task_id: "task".into(),
            epoch: 1,
            status: "running".into(),
            run_id: Some("run".into()),
            approval_id: None,
            principal: "human".into(),
            purpose: cfg.purpose.clone(),
            workspace: root.display().to_string(),
            messages: vec![
                json!({"role":"system","content":"You are Jani in restricted public MCP mode."}),
                json!({"role":"user","content":"read news"}),
            ],
            updated_at: 0,
        };
        let mut tasks = TaskStore::open(&cfg.state_dir).unwrap();
        tasks
            .start_restricted_mcp_assigned(
                &checkpoint,
                Some((&signed.digest().unwrap(), &signed.grant.nonce)),
            )
            .unwrap();
        tasks
            .checkpoint(
                "org",
                "task",
                1,
                "running",
                Some("run"),
                None,
                "human",
                &cfg.purpose,
                &root.display().to_string(),
                &checkpoint.messages,
            )
            .unwrap();
        tasks.mcp_boundary(&checkpoint, &binding, true).unwrap();
        let check =
            |cfg: &Config| evaluate(cfg, &scope, &who, &engine, &contract, &grant, &binding);
        assert_eq!(check(&cfg).unwrap()["passed"], false);
        let ctx = jani_mcp::Context {
            tenant: "org",
            initiator: "human",
            agent: &cfg.mcp_agent,
            task_id: "task",
            purpose: &cfg.purpose,
            now,
            contract_keys: &cfg.mcp_contract_keys,
            delegation_keys: &cfg.mcp_delegation_keys,
        };
        let call = jani_mcp::authorize(
            &contract,
            &grant,
            &ctx,
            "news.read",
            "news",
            json!({"resource":"news"}),
            Classification::Public,
        )
        .unwrap();
        let payload =
            json!({"resultType":"complete","content":[{"type":"text","text":"Public news"}]});
        let mut receipt = jani_mcp::ResponseReceipt {
            request_digest: call.request_digest.clone(),
            result_digest: sha256_hex(&jani_core::crypto::canonical_json(&payload).unwrap()),
            tenant: "org".into(),
            initiator: "human".into(),
            agent: cfg.mcp_agent.clone(),
            task_id: "task".into(),
            operation: "news.read".into(),
            resource: "news".into(),
            purpose: cfg.purpose.clone(),
            role: "employee".into(),
            entitlements: vec!["news.read".into()],
            classification: Classification::Public,
            filtered: true,
            expires_at: now + 120,
            signature: None,
        };
        receipt.signature = Some(sign(4, "receipt", &receipt.signing_bytes().unwrap()));
        let mut response = json!({"jsonrpc":"2.0","result":payload});
        response["result"]["_meta"] = json!({(jani_mcp::RECEIPT_META):receipt});
        let mut ledger = Ledger::open(&cfg.state_dir).unwrap();
        use jani_core::mcp_assignment::{ApprovalContext, ReadApproval, SignedReadApproval};
        let args_path = root.join("arguments.json");
        fs::write(&args_path, serde_json::to_vec(&call.arguments).unwrap()).unwrap();
        let mut approval_cfg = cfg.clone();
        approval_cfg.command = "mcp".into();
        approval_cfg.sub = Some("approval-context".into());
        approval_cfg.positional = vec!["news.read".into(), "news".into()];
        approval_cfg.mcp_input_path = Some(args_path);
        approval_cfg.mcp_contract_digest = Some(contract.digest().unwrap());
        approval_cfg.mcp_delegation_digest = Some(grant.digest().unwrap());
        let context = crate::mcp::command(&approval_cfg).unwrap();
        let context: ApprovalContext = serde_json::from_value(context["context"].clone()).unwrap();
        assert_eq!(context.request_digest, call.request_digest);
        assert_eq!(context.approval_class, "manager");
        let approval = ReadApproval {
            context,
            nonce: "approved-nonce".into(),
            issued_at: now - 1,
            expires_at: now + 120,
        };
        let sig = sign(6, "manager", &approval.signing_bytes().unwrap());
        let approved = SignedReadApproval {
            approval,
            key_id: sig.key_id,
            signature: sig.value,
        };
        let approval_path = root.join("approvals.json");
        let write = |a: &SignedReadApproval| {
            fs::write(&approval_path, serde_json::to_vec(&vec![a]).unwrap()).unwrap()
        };
        write(&approved);
        let mut execute = approval_cfg.clone();
        execute.command = "resume".into();
        execute.sub = Some("call-agent".into());
        execute.mcp_agent_only = true;
        execute.mcp_session_binding = Some(binding.clone());
        let token_path = root.join("token");
        fs::write(&token_path, "synthetic-token").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        execute.mcp_token_path = Some(token_path);
        assert!(
            crate::mcp::reserve_test_read(&execute, call.arguments.clone())
                .unwrap_err()
                .contains("MCP_READ_APPROVAL_REQUIRED")
        );
        execute.mcp_read_approvals_path = Some(approval_path.clone());
        let mut forged = approved.clone();
        forged.signature = "00".repeat(64);
        write(&forged);
        assert!(
            crate::mcp::reserve_test_read(&execute, call.arguments.clone())
                .unwrap_err()
                .contains("MCP_READ_APPROVAL_SIGNATURE_DENIED")
        );
        let mut expired = approved.clone();
        expired.approval.expires_at = now;
        expired.signature = sign(6, "manager", &expired.approval.signing_bytes().unwrap()).value;
        write(&expired);
        assert!(crate::mcp::reserve_test_read(&execute, call.arguments.clone()).is_err());
        let mut changed = approved.clone();
        changed.approval.context.arguments_digest = "b".repeat(64);
        changed.signature = sign(6, "manager", &changed.approval.signing_bytes().unwrap()).value;
        write(&changed);
        assert!(crate::mcp::reserve_test_read(&execute, call.arguments.clone()).is_err());
        write(&approved);
        let mut discovery = approval_cfg.clone();
        discovery.sub = Some("discover-agent".into());
        discovery.positional.clear();
        assert_eq!(
            crate::mcp::command(&discovery).unwrap()["capabilities"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        discovery.mcp_read_approvals_path = Some(approval_path.clone());
        assert_eq!(
            crate::mcp::command(&discovery).unwrap()["capabilities"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let effect=sha256_hex(&jani_core::crypto::canonical_json(&json!({"tenant":call.tenant,"task":call.task_id,"server":call.server_id,"audience":contract.server.audience,"operation":call.operation,"resource":call.resource,"arguments":call.arguments})).unwrap());
        assert!(ledger.status(&effect).unwrap().is_none());
        // The production Windows token reader deliberately fails closed until
        // ACL ownership can be proved. Assert that boundary, rather than
        // expecting the Unix-only token admission path to succeed.
        if cfg!(windows) {
            assert_eq!(
                crate::mcp::reserve_test_read(&execute, call.arguments.clone())
                    .unwrap_err()
                    .to_string(),
                "MCP_TOKEN_FILE_ACL_UNVERIFIED"
            );
            assert!(ledger.status(&effect).unwrap().is_none());
            return;
        }
        crate::mcp::reserve_test_read(&execute, call.arguments.clone()).unwrap();
        assert_eq!(
            ledger.status(&effect).unwrap().as_deref(),
            Some("uncertain")
        );
        assert!(crate::mcp::reserve_test_read(&execute, call.arguments.clone()).is_err());
        // Historical acceptance needs the consumed approval, not a current file.
        fs::remove_file(&approval_path).unwrap();
        assert_eq!(check(&cfg).unwrap()["passed"], false);
        ledger
            .verified_work(
                &effect,
                &call.request_digest,
                &binding,
                &serde_json::to_value(&call).unwrap(),
                &response,
                now_unix(),
            )
            .unwrap();
        assert_eq!(check(&cfg).unwrap()["passed"], true);
        assert_eq!(
            check(&cfg).unwrap()["checks"][0]["requestDigest"],
            call.request_digest
        );
        let evidence = check(&cfg).unwrap();
        assert!(crate::mcp_certification::command(&cfg, &who, &binding, &evidence, false).is_err());
        assert!(tasks
            .checkpoint(
                "org",
                "task",
                1,
                "completed",
                Some("run"),
                None,
                "human",
                &cfg.purpose,
                &root.display().to_string(),
                &checkpoint.messages
            )
            .is_err());
        tasks
            .checkpoint(
                "org",
                "task",
                1,
                "awaiting_certification",
                Some("run"),
                None,
                "human",
                &cfg.purpose,
                &root.display().to_string(),
                &checkpoint.messages,
            )
            .unwrap();
        assert!(tasks
            .checkpoint(
                "org",
                "task",
                1,
                "running",
                Some("run"),
                None,
                "human",
                &cfg.purpose,
                &root.display().to_string(),
                &checkpoint.messages
            )
            .is_err());
        assert!(tasks
            .claim_restricted_mcp(
                "org",
                "task",
                "human",
                &cfg.purpose,
                &root.display().to_string(),
                &binding
            )
            .is_err());
        let evidence = check(&cfg).unwrap();
        assert_eq!(evidence["taskStatus"], "awaiting_certification");
        let context =
            crate::mcp_certification::command(&cfg, &who, &binding, &evidence, false).unwrap();
        let mut verify_cfg = cfg.clone();
        verify_cfg.command = "mcp".into();
        verify_cfg.sub = Some("certification-context".into());
        assert_eq!(
            crate::mcp::command(&verify_cfg).unwrap()["context"],
            context["context"]
        );
        let context: CompletionContext =
            serde_json::from_value(context["context"].clone()).unwrap();
        let certificate = CompletionCertificate {
            context,
            verifier: "independent-reviewer".into(),
            issued_at: now_unix(),
            expires_at: now + 120,
        };
        let sig = sign(7, "verifier", &certificate.signing_bytes().unwrap());
        let valid = SignedCompletion {
            certificate,
            key_id: sig.key_id,
            signature: sig.value,
        };
        let cert_path = root.join("completion.json");
        cfg.mcp_completion_path = Some(cert_path.clone());
        let write = |cert: &SignedCompletion| {
            fs::write(&cert_path, serde_json::to_vec(cert).unwrap()).unwrap()
        };
        for field in [
            "checkpointDigest",
            "evidenceDigest",
            "assignmentDigest",
            "bindingDigest",
            "taskId",
            "tenant",
            "epoch",
        ] {
            let mut data = serde_json::to_value(&valid).unwrap();
            data["certificate"]["context"][field] = if field == "epoch" {
                json!(2)
            } else {
                json!("e".repeat(64))
            };
            let mut wrong: SignedCompletion = serde_json::from_value(data).unwrap();
            wrong.signature =
                sign(7, "verifier", &wrong.certificate.signing_bytes().unwrap()).value;
            write(&wrong);
            assert!(
                crate::mcp_certification::command(&cfg, &who, &binding, &evidence, true).is_err(),
                "{field}"
            );
        }
        for verifier in ["manager", "human"] {
            let mut wrong = valid.clone();
            wrong.certificate.verifier = verifier.into();
            wrong.signature =
                sign(7, "verifier", &wrong.certificate.signing_bytes().unwrap()).value;
            write(&wrong);
            assert!(
                crate::mcp_certification::command(&cfg, &who, &binding, &evidence, true).is_err()
            );
        }
        let mut wrong = valid.clone();
        wrong.key_id = "manager".into();
        wrong.signature = sign(6, "manager", &wrong.certificate.signing_bytes().unwrap()).value;
        write(&wrong);
        assert!(crate::mcp_certification::command(&cfg, &who, &binding, &evidence, true).is_err());
        write(&valid);
        let mut revoked_verifier = cfg.clone();
        revoked_verifier.revoked_keys.push("verifier".into());
        assert!(crate::mcp_certification::command(
            &revoked_verifier,
            &who,
            &binding,
            &evidence,
            true
        )
        .is_err());
        assert_eq!(
            tasks.load("org", "task").unwrap().unwrap().status,
            "awaiting_certification"
        );
        verify_cfg.sub = Some("certify".into());
        verify_cfg.mcp_completion_path = cfg.mcp_completion_path.clone();
        let result = crate::mcp::command(&verify_cfg).unwrap();
        assert_eq!(result["newlyCertified"], true);
        assert_eq!(
            tasks.load("org", "task").unwrap().unwrap().status,
            "completed"
        );
        let evidence = check(&cfg).unwrap();
        assert_eq!(
            crate::mcp_certification::command(&cfg, &who, &binding, &evidence, true).unwrap()
                ["newlyCertified"],
            false
        );
        let mut changed = valid.clone();
        changed.certificate.verifier = "other-reviewer".into();
        changed.signature =
            sign(7, "verifier", &changed.certificate.signing_bytes().unwrap()).value;
        write(&changed);
        assert!(crate::mcp_certification::command(&cfg, &who, &binding, &evidence, true).is_err());
        write(&valid);
        let mut revoked = cfg.clone();
        revoked.revoked_keys.push("receipt".into());
        assert!(check(&revoked).is_err());
        // Deliberately insert unapproved corrupt evidence via the lower-level
        // store: acceptance must reject it, not count a forged successful read.
        let effect = "b".repeat(64);
        ledger.reserve(&effect, &call.request_digest).unwrap();
        response["result"]["content"][0]["text"] = json!("Changed news");
        let governance = crate::data::Governance::new(
            engine.data_policy(),
            who.tenant.clone(),
            who.principal.clone(),
            cfg.purpose.clone(),
        );
        assert!(crate::mcp::verified_release_at(
            &governance,
            &contract,
            &grant,
            &call,
            &response,
            &cfg.mcp_receipt_keys,
            now_unix()
        )
        .is_err());
        ledger
            .verified_work(
                &effect,
                &call.request_digest,
                &binding,
                &serde_json::to_value(&call).unwrap(),
                &response,
                now_unix(),
            )
            .unwrap();
        assert!(check(&cfg)
            .unwrap_err()
            .contains("MCP_WORK_EVIDENCE_APPROVAL_MISSING"));
        tasks
            .revoke_mcp_assignment("org", "task", &signed.digest().unwrap())
            .unwrap();
        assert!(crate::mcp_certification::command(&cfg, &who, &binding, &evidence, true).is_err());
        drop(ledger);
        drop(tasks);
        fs::remove_dir_all(root).unwrap();
    }

    /// End to end for a mission template: reviewed bytes in the store -> two materialized runs ->
    /// the existing restricted-MCP loader -> a signed binding attached to the assignment grant.
    #[test]
    fn mission_template_runs_load_through_the_existing_restricted_profile_and_bind_to_the_grant() {
        use jani_core::mcp_assignment::{Context as GrantContext, Grant, SignedGrant};
        use jani_core::mission_run::{
            grant_context_digest, MissionRunBinding, MissionRunContext, SignedMissionRunBinding,
        };
        use jani_core::mission_template::{MissionTemplate, RunRequest};
        use jani_store::dispatch::{DispatchStore, MissionDraft, Role};
        use std::collections::BTreeMap;

        let root = std::env::temp_dir().join(crate::types::new_id("jani-mission-e2e"));
        fs::create_dir_all(&root).unwrap();
        let workspace = root.display().to_string();
        let now = now_unix();

        // 1. A manager registers the template; an independent reviewer publishes the exact digest.
        let mut db = DispatchStore::open(std::path::Path::new(":memory:")).unwrap();
        let mut enroll = |subject, role| {
            db.enroll_identity(
                "org",
                "research",
                ("https://issuer.test", "jani", subject),
                role,
            )
            .unwrap()
        };
        let manager = enroll("owner", Role::Manager);
        let reviewer = enroll("reviewer", Role::Reviewer);
        let operator = enroll("operator", Role::Operator);
        let approver = enroll("approver", Role::Manager);
        let raw = json!({
            "apiVersion":"jani.dev/mission-template/v1","kind":"MissionTemplate",
            "metadata":{"tenant":"org","department":"research","mission":"news-brief","owner":manager,"revision":1},
            "spec":{
                "purpose":"news-brief",
                "parameters":[
                    {"name":"sources","kind":{"type":"select","options":["one","both"]}},
                    {"name":"calls","kind":{"type":"limit","target":"max_tool_calls","min":1,"max":8}}],
                "capabilities":[
                    {"capability":"mcp.news.read:mcp:source:news"},
                    {"capability":"mcp.wire.read:mcp:source:wire","when":{"parameter":"sources","equals":"both"}}],
                "acceptanceChecks":[
                    {"check":{"id":"news","kind":"mcp_verified_read","pattern":"mcp.news.read","path":"mcp:source:news"}},
                    {"check":{"id":"wire","kind":"mcp_verified_read","pattern":"mcp.wire.read","path":"mcp:source:wire"},
                     "when":{"parameter":"sources","equals":"both"}}],
                "classifications":["PUBLIC"],
                "budget":{"maxToolCalls":8,"deadlineSeconds":600},
                "dependencies":{"policyDigest":"1".repeat(64),"mcpContractDigest":"2".repeat(64),"delegationDigest":"3".repeat(64)}
            }
        });
        let template =
            MissionTemplate::from_authoring_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
        let canonical = template.canonical_bytes().unwrap();
        MissionTemplate::parse_canonical(&canonical).unwrap();
        let pinned = template.digest().unwrap();
        let draft = MissionDraft {
            tenant: "org",
            department: "research",
            mission: "news-brief",
            revision: 1,
            contract_digest: &pinned,
        };
        assert!(db
            .published_template("org", "research", "news-brief", 1)
            .unwrap()
            .is_none());
        db.draft_mission_template(&manager, &draft, &canonical)
            .unwrap();
        db.publish_mission(&reviewer, &draft).unwrap();
        let stored = db
            .published_template("org", "research", "news-brief", 1)
            .unwrap()
            .unwrap();
        let loaded = MissionTemplate::parse_canonical(&stored).unwrap();
        // The store and core compute the same domain-separated digest.
        assert_eq!(loaded.digest().unwrap(), pinned);

        // 2. Two invocations of one published template give distinct, task-bound contracts.
        let params = BTreeMap::from([
            ("sources".to_string(), json!("both")),
            ("calls".to_string(), json!(5)),
        ]);
        let run = |task: &str| {
            loaded
                .materialize(&RunRequest {
                    tenant: "org",
                    principal: "human",
                    task_id: task,
                    workspace: &workspace,
                    parameters: &params,
                })
                .unwrap()
        };
        let first = run("task");
        let second = run("task-2");
        assert_ne!(first.contract_digest, second.contract_digest);

        // 3. The existing loader accepts the materialized contract only for its own task and pin.
        let mut cfg = Config::baseline();
        cfg.mode = RuntimeMode::Enterprise;
        cfg.tenant = "org".into();
        cfg.principal = "human".into();
        cfg.task_id = Some("task".into());
        cfg.purpose = "news-brief".into();
        cfg.root = root.clone();
        cfg.state_dir = root.join("state");
        let who = VerifiedIdentity {
            tenant: "org".into(),
            principal: "human".into(),
            subject_type: "human".into(),
            issuer: "issuer".into(),
            roles: vec![],
            groups: vec![],
            approval_scopes: vec![],
            verified: true,
            expires_at: Some(now + 240),
        };
        let write = |name: &str, m: &jani_core::mission_template::Materialized| {
            let path = root.join(name);
            fs::write(&path, serde_json::to_vec(&m.contract).unwrap()).unwrap();
            path
        };
        cfg.contract_path = Some(write("first.json", &first));
        cfg.mcp_work_contract_digest = Some(first.contract_digest.clone());
        let scope = Scope::load(&cfg, &who).unwrap().unwrap();
        assert_eq!(scope.digest, first.contract_digest);
        assert!(scope.permits("mcp.wire.read", "mcp:source:wire"));
        assert!(!scope.permits("mcp.other.read", "mcp:source:news"));
        // Another run's contract, even with its own correct pin, is the wrong task.
        cfg.contract_path = Some(write("second.json", &second));
        cfg.mcp_work_contract_digest = Some(second.contract_digest.clone());
        assert_eq!(
            Scope::load(&cfg, &who).err().unwrap(),
            "MCP_WORK_SCOPE_MISMATCH_OR_UNSUPPORTED"
        );
        // A contract with an extra capability does not match the reviewed pin.
        let mut widened = first.contract.clone();
        widened
            .spec
            .capabilities
            .push("mcp.extra.read:mcp:source:extra".into());
        let widened_path = root.join("widened.json");
        fs::write(&widened_path, serde_json::to_vec(&widened).unwrap()).unwrap();
        cfg.contract_path = Some(widened_path);
        cfg.mcp_work_contract_digest = Some(first.contract_digest.clone());
        assert_eq!(
            Scope::load(&cfg, &who).err().unwrap(),
            "MCP_WORK_CONTRACT_DIGEST_MISMATCH"
        );

        // 4. A detached manager binding ties the run to the exact assignment grant.
        let grant_context = GrantContext {
            tenant: "org".into(),
            principal: "human".into(),
            task_id: "task".into(),
            workspace: workspace.clone(),
            purpose: "news-brief".into(),
            agent: "jani".into(),
            work_contract_digest: first.contract_digest.clone(),
            policy_digest: "1".repeat(64),
            mcp_contract_digest: "2".repeat(64),
            delegation_digest: "3".repeat(64),
        };
        let grant = Grant {
            context: grant_context.clone(),
            manager: "approver".into(),
            nonce: "grant-1".into(),
            prompt_digest: sha256_hex(b"brief"),
            issued_at: now - 10,
            expires_at: now + 600,
        };
        let seed = "44".repeat(32);
        let signed_grant = SignedGrant {
            signature: jani_core::crypto::sign_hex(&seed, &grant.signing_bytes().unwrap()).unwrap(),
            key_id: "grant-key".into(),
            grant,
        };
        let context = MissionRunContext {
            tenant: "org".into(),
            department: "research".into(),
            mission: "news-brief".into(),
            revision: 1,
            template_digest: pinned.clone(),
            task_id: "task".into(),
            initiator: "human".into(),
            input_digest: first.input_digest.clone(),
            work_contract_digest: first.contract_digest.clone(),
            policy_digest: "1".repeat(64),
            mcp_contract_digest: "2".repeat(64),
            delegation_digest: "3".repeat(64),
            grant_context_digest: grant_context_digest(&grant_context).unwrap(),
        };
        let binding = MissionRunBinding {
            context: context.clone(),
            manager: "approver".into(),
            nonce: "run-1".into(),
            issued_at: now - 5,
            expires_at: now + 300,
        };
        let binding_seed = "55".repeat(32);
        let signed = SignedMissionRunBinding {
            signature: jani_core::crypto::sign_hex(
                &binding_seed,
                &binding.signing_bytes().unwrap(),
            )
            .unwrap(),
            key_id: "binding-key".into(),
            binding,
        };
        let keys = vec![format!(
            "binding-key:{}",
            jani_core::crypto::public_key_hex(&binding_seed).unwrap()
        )];
        signed
            .verify(&context, &signed_grant, &keys, &[], now)
            .unwrap();
        // The other run's contract, a stale revision, or a different input cannot reuse this binding.
        for (field, value) in [
            ("workContractDigest", second.contract_digest.clone()),
            ("inputDigest", second.input_digest.clone()),
            ("taskId", "task-2".into()),
        ] {
            let mut v = serde_json::to_value(&context).unwrap();
            v[field] = json!(value);
            let other: MissionRunContext = serde_json::from_value(v).unwrap();
            assert!(
                signed
                    .verify(&other, &signed_grant, &keys, &[], now)
                    .is_err(),
                "{field}"
            );
        }
        let mut stale = context.clone();
        stale.revision = 2;
        assert!(signed
            .verify(&stale, &signed_grant, &keys, &[], now)
            .is_err());

        // 4b. Independent completion: the verifier's certificate binds the run binding, the exact
        // acceptance checks of the materialized contract, one evidence digest per check, and the v1
        // completion. An agent that claims success without evidence for every check gets nothing.
        {
            use jani_core::mcp_assignment::{
                CompletionCertificate, CompletionContext, SignedCompletion,
            };
            use jani_core::mission_completion::{
                evidence_digest, EvidenceItem, Keys, MissionCompletion, SignedMissionCompletion,
                Subject,
            };
            let checks = &first.contract.spec.acceptance_checks;
            assert_eq!(checks.len(), 2);
            let evidence: Vec<EvidenceItem> = checks
                .iter()
                .enumerate()
                .map(|(i, c)| EvidenceItem {
                    check_id: c.id.clone(),
                    receipt_digest: sha256_hex(format!("receipt-{i}").as_bytes()),
                })
                .collect();
            assert!(evidence_digest(checks, &evidence[..1]).is_err());
            let v1_context = CompletionContext {
                tenant: "org".into(),
                task_id: "task".into(),
                assignment_digest: signed_grant.digest().unwrap(),
                binding_digest: signed.digest().unwrap(),
                epoch: 1,
                checkpoint_digest: sha256_hex(b"checkpoint"),
                evidence_digest: evidence_digest(checks, &evidence).unwrap(),
            };
            let v1_cert = CompletionCertificate {
                context: v1_context.clone(),
                verifier: "independent-verifier".into(),
                issued_at: now - 3,
                expires_at: now + 200,
            };
            let v1_seed = "66".repeat(32);
            let v1 = SignedCompletion {
                signature: jani_core::crypto::sign_hex(&v1_seed, &v1_cert.signing_bytes().unwrap())
                    .unwrap(),
                key_id: "v1-key".into(),
                certificate: v1_cert,
            };
            let subject = Subject {
                run: &context,
                binding: &signed,
                grant: &signed_grant,
                v1_context: &v1_context,
                v1_completion: &v1,
                checks,
                evidence: &evidence,
            };
            let certificate = MissionCompletion {
                context: subject.expected().unwrap(),
                verifier: "independent-verifier".into(),
                nonce: "completion-1".into(),
                issued_at: now - 2,
                expires_at: now + 100,
            };
            let mission_seed = "77".repeat(32);
            let completion = SignedMissionCompletion {
                signature: jani_core::crypto::sign_hex(
                    &mission_seed,
                    &certificate.signing_bytes().unwrap(),
                )
                .unwrap(),
                key_id: "mission-completion-key".into(),
                completion: certificate,
            };
            let grant_keys = vec![format!(
                "grant-key:{}",
                jani_core::crypto::public_key_hex(&seed).unwrap()
            )];
            let v1_keys = vec![format!(
                "v1-key:{}",
                jani_core::crypto::public_key_hex(&v1_seed).unwrap()
            )];
            let mission_keys = vec![format!(
                "mission-completion-key:{}",
                jani_core::crypto::public_key_hex(&mission_seed).unwrap()
            )];
            let trust = Keys {
                grant: &grant_keys,
                binding: &keys,
                v1_completion: &v1_keys,
                mission_completion: &mission_keys,
                revoked: &[],
            };
            completion.verify(&subject, &trust, now).unwrap();
            // The second run's context cannot reuse it.
            let mut other_run = context.clone();
            other_run.task_id = "task-2".into();
            let other = Subject {
                run: &other_run,
                ..subject
            };
            assert!(completion.verify(&other, &trust, now).is_err());
        }

        // 5. Admission binds the request to that exact per-run contract digest. Approval is by an
        // independent manager, the change and its outbox event commit together, and the consumer must
        // pass the readiness recheck before it would enqueue anything.
        use jani_store::dispatch::AdmissionRequest;
        let request = AdmissionRequest {
            tenant: "org",
            department: "research",
            mission: "news-brief",
            revision: 1,
            idempotency_key: "request-1",
            request_digest: &first.contract_digest,
            task_id: "task",
        };
        db.admit_mission_run(&operator, &request, 4).unwrap();
        assert!(db.admission_ready("org", "request-1").is_err());
        // The other run's digest cannot be approved under this request.
        assert_eq!(
            db.approve_admission(&approver, "org", "request-1", &second.contract_digest)
                .unwrap_err(),
            "ADMISSION_REQUEST_MISMATCH"
        );
        db.approve_admission(&approver, "org", "request-1", &first.contract_digest)
            .unwrap();
        let ready = db.admission_ready("org", "request-1").unwrap();
        assert_eq!(ready.request_digest, first.contract_digest);
        assert_eq!(ready.request_digest, scope.digest);
        assert_eq!(
            db.pending_outbox(10)
                .unwrap()
                .iter()
                .map(|e| e.kind.as_str())
                .collect::<Vec<_>>(),
            ["mission.requested", "mission.approved"]
        );
        // Retiring the revision stops the run before it is enqueued.
        db.retire_mission(&manager, &draft).unwrap();
        assert_eq!(
            db.admission_ready("org", "request-1").unwrap_err(),
            "ADMISSION_REVISION_NOT_CURRENT"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
