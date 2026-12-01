//! Authorized Jani MCP gateway command. The agent cannot acquire commit rights.
//! Only signed grants, signed contracts and signed result receipts are accepted.
use crate::config::{Config, JResult};
use crate::data::{json_strings, Governance};
use crate::identity;
use crate::journal::{EventInput, Journal};
use crate::policy::PolicyEngine;
use crate::types::{
    new_id, now_unix, sha256_hex, ActionRequest, Classification, Decision, Effect, Provenance,
    RiskTier,
};
use jani_mcp::{
    authorize, discover, verify_response, Context, Delegation, McpContract, Mode, MCP_VERSION,
    PROTOCOL,
};
use reqwest::header;
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    time::Duration,
};

const MAX_JSON: u64 = 1_048_576;
const MAX_ARGS: u64 = 65_536;
const MAX_TOKEN_BYTES: u64 = 8192;
const AUDIT_RUN_ID: &str = "mcp-gateway";
const AUDIT_POLICY_REVISION: &str = "mcp-governance-v1";
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

fn read_bounded(path: &Path, limit: u64, secret: bool) -> JResult<String> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.open(path).map_err(|_| "MCP_FILE_UNAVAILABLE")?;
    let meta = file.metadata().map_err(|_| "MCP_FILE_UNAVAILABLE")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit {
        return Err("MCP_FILE_UNSAFE_OR_TOO_LARGE".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if secret
            && (meta.permissions().mode() & 0o077 != 0
                || meta.nlink() != 1
                || meta.uid() != unsafe { libc::geteuid() })
        {
            return Err("MCP_TOKEN_FILE_MUST_BE_PRIVATE_AND_OWNED".into());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("MCP_FILE_REPARSE_POINT_DENIED".into());
        }
        // No ACL ownership proof is implemented on this platform.
        if secret {
            return Err("MCP_TOKEN_FILE_ACL_UNVERIFIED".into());
        }
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "MCP_FILE_UNAVAILABLE")?;
    if bytes.len() as u64 > limit {
        return Err("MCP_FILE_UNSAFE_OR_TOO_LARGE".into());
    }
    String::from_utf8(bytes).map_err(|_| "MCP_FILE_INVALID_UTF8".into())
}

fn read_file(path: &Path, limit: u64) -> JResult<String> {
    read_bounded(path, limit, false)
}

fn json_file(path: &Path, limit: u64) -> JResult<Value> {
    serde_json::from_str(&read_file(path, limit)?).map_err(|_| "MCP_INVALID_JSON".into())
}

fn audit(cfg: &Config, action: &str, allowed: bool, code: &str) -> JResult<()> {
    // Only non-sensitive codes and digests are journaled, never request bodies,
    // role credentials, bearer tokens or MCP response contents.
    let mut journal = Journal::open(&cfg.state_dir)?;
    let d = sha256_hex(format!("{action}:{code}").as_bytes());
    journal.record(EventInput {
        tenant_id: &cfg.tenant,
        task_id: cfg.task_id.as_deref().unwrap_or(AUDIT_RUN_ID),
        run_id: AUDIT_RUN_ID,
        invocation_id: AUDIT_RUN_ID,
        actor_id: &cfg.principal,
        worker_id: &cfg.mcp_agent,
        action,
        resource_digest: &d,
        decision: if allowed {
            crate::journal::decision::PERMIT
        } else {
            crate::journal::decision::DENY
        },
        reason_code: code,
        policy_revision: AUDIT_POLICY_REVISION,
        approval_id: None,
        sandbox_receipt_id: None,
        data_classification: Classification::Internal,
    })?;
    Ok(())
}

fn token_file(path: &Path) -> JResult<String> {
    let token = read_bounded(path, MAX_TOKEN_BYTES, true)?;
    let token = token.trim();
    if token.is_empty() || token.chars().any(char::is_whitespace) {
        return Err("MCP_TOKEN_INVALID".into());
    }
    Ok(token.into())
}

fn parse_reply(body: &str, mime: &str, rpc_id: &Value) -> JResult<Value> {
    if mime.starts_with("application/json") {
        let reply: Value = serde_json::from_str(body).map_err(|_| "MCP_RPC_RESPONSE_INVALID")?;
        if reply.get("id") != Some(rpc_id) {
            return Err("MCP_RPC_ID_MISMATCH".into());
        }
        return Ok(reply);
    }
    if !mime.starts_with("text/event-stream") {
        return Err("MCP_RPC_UNSUPPORTED_RESPONSE_TYPE".into());
    }
    let normalized = body.replace("\r\n", "\n");
    for block in normalized.split("\n\n") {
        let mut payload = String::new();
        for line in block.lines() {
            if let Some(data) = line.strip_prefix("data:") {
                payload.push_str(data.trim_start());
            }
        }
        if let Ok(value) = serde_json::from_str::<Value>(&payload) {
            if value.get("id") == Some(rpc_id) {
                return Ok(value);
            }
        }
    }
    Err("MCP_RPC_MISSING_FINAL_RESPONSE".into())
}

async fn send(
    contract: &McpContract,
    grant: &Delegation,
    call: &jani_mcp::AuthorizedCall,
    token: &str,
) -> JResult<Value> {
    // Never use caller-selected endpoints or cross-host redirects.
    // No automatic retries: a timeout after prepare is ambiguous.
    let client = crate::http::async_client_builder()
        .no_proxy()
        .retry(reqwest::retry::never())
        .timeout(RPC_TIMEOUT)
        .build()
        .map_err(|_| "MCP_HTTP_CLIENT_UNAVAILABLE")?;
    let rpc_id = json!(new_id("mcp-rpc"));
    let body = json!({
        "jsonrpc":"2.0","id":rpc_id,"method":"tools/call",
        "params":{
            "name":call.tool,"arguments":call.arguments,
            "_meta":{
                "io.modelcontextprotocol/protocolVersion": MCP_VERSION,
                "io.modelcontextprotocol/clientInfo":{"name":"jani","version":env!("CARGO_PKG_VERSION")},
                "io.modelcontextprotocol/clientCapabilities":{},
                "com.ifinsta.jani/delegation":grant,
                "com.ifinsta.jani/contractDigest":call.contract_digest,
                "com.ifinsta.jani/requestDigest":call.request_digest
            }
        }
    });
    let mut resp = client
        .post(&contract.server.endpoint)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header("MCP-Protocol-Version", MCP_VERSION)
        .header("Mcp-Method", "tools/call")
        .header("Mcp-Name", &call.tool)
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .map_err(|_| "MCP_HTTP_REQUEST_FAILED_OR_UNCERTAIN")?;
    if !resp.status().is_success() {
        // Don't include untrusted server response bodies in security logs.
        return Err(format!("MCP_HTTP_STATUS_{}", resp.status().as_u16()));
    }
    let mime = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut buffer = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| "MCP_RESPONSE_READ_FAILED")? {
        if (buffer.len() as u64).saturating_add(chunk.len() as u64) > MAX_JSON {
            return Err("MCP_RESPONSE_TOO_LARGE".into());
        }
        buffer.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(buffer).map_err(|_| "MCP_RESPONSE_NOT_UTF8")?;
    parse_reply(&text, &mime, &rpc_id)
}

fn verified_release(
    governance: &Governance,
    contract: &McpContract,
    delegation: &Delegation,
    call: &jani_mcp::AuthorizedCall,
    response: &Value,
    receipt_keys: &[String],
) -> JResult<Value> {
    let verified = verify_response(
        contract,
        delegation,
        call,
        response,
        receipt_keys,
        now_unix(),
    )?;
    // The server's signed label is authoritative as a floor. Independently
    // inspect visible response content for obvious secrets/PII; never allow the
    // server to label detected sensitive content more permissively.
    let mut local_policy = governance.policy.clone();
    local_policy.source_default = Classification::Public;
    local_policy.redact_secrets = false;
    let inspector = Governance::new(
        local_policy,
        call.tenant.clone(),
        call.initiator.clone(),
        call.purpose.clone(),
    );
    let raw = json_strings(&verified["result"]);
    let scan = inspector.classify(
        &Provenance {
            kind: "mcp-result".into(),
            resource: call.resource.clone(),
            revision: None,
        },
        &raw,
    );
    let label: Classification = serde_json::from_value(verified["classification"].clone())
        .map_err(|_| "DATA_CLASSIFICATION_MISSING")?;
    if scan.secrets_found > 0 || scan.original > label {
        return Err("DATA_CLASSIFICATION_MISMATCH_OR_SECRET".into());
    }
    Ok(verified)
}

// Trust domains are independently provisioned. Reject key-material reuse
// across contract, delegation and receipt domains, even under another ID.
fn verify_signing_domains(cfg: &Config, contract: &McpContract, grant: &Delegation) -> JResult<()> {
    let mut keys = std::collections::BTreeSet::new();
    for domain in [
        &cfg.mcp_contract_keys,
        &cfg.mcp_delegation_keys,
        &cfg.mcp_receipt_keys,
    ] {
        for spec in domain {
            let (_, key) = jani_core::crypto::parse_key_spec(spec)?;
            if !keys.insert(key.to_bytes()) {
                return Err("MCP_TRUST_DOMAIN_KEY_REUSE".into());
            }
        }
    }
    let contract_sig = contract
        .signature
        .as_ref()
        .ok_or("CONTRACT_SIGNATURE_MISSING")?;
    let grant_sig = grant
        .signature
        .as_ref()
        .ok_or("DELEGATION_SIGNATURE_MISSING")?;
    jani_core::crypto::verify_signature_with_revoked(
        &cfg.mcp_contract_keys,
        &cfg.revoked_keys,
        &contract_sig.key_id,
        &contract.signing_bytes()?,
        &contract_sig.value,
    )?;
    jani_core::crypto::verify_signature_with_revoked(
        &cfg.mcp_delegation_keys,
        &cfg.revoked_keys,
        &grant_sig.key_id,
        &grant.signing_bytes()?,
        &grant_sig.value,
    )?;
    Ok(())
}

fn verify_receipt_not_revoked(cfg: &Config, response: &Value) -> JResult<()> {
    let receipt: jani_mcp::ResponseReceipt =
        serde_json::from_value(response["result"]["_meta"][jani_mcp::RECEIPT_META].clone())
            .map_err(|_| "MCP_RECEIPT_MALFORMED")?;
    let sig = receipt.signature.as_ref().ok_or("MCP_RECEIPT_UNSIGNED")?;
    jani_core::crypto::verify_signature_with_revoked(
        &cfg.mcp_receipt_keys,
        &cfg.revoked_keys,
        &sig.key_id,
        &receipt.signing_bytes()?,
        &sig.value,
    )
}

fn require_live_authority(
    cfg: &Config,
    who: &identity::VerifiedIdentity,
    grant: &Delegation,
) -> JResult<()> {
    let now = now_unix();
    if who.expires_at.is_none_or(|expiry| expiry <= now) || grant.expires_at <= now {
        return Err("MCP_AUTHORITY_EXPIRED".into());
    }
    if !matches!(
        jani_core::kill::is_killed(&cfg.state_dir, &who.tenant),
        Ok(None)
    ) {
        return Err("MCP_EXECUTION_HALTED".into());
    }
    Ok(())
}

fn invocation_key(contract: &McpContract, call: &jani_mcp::AuthorizedCall) -> JResult<String> {
    // Exclude renewable credentials, agent labels and contract revisions:
    // rotating those cannot reset a logical task's exact request fence.
    let value = json!({
        "tenant":call.tenant,"task":call.task_id,"server":call.server_id,
        "audience":contract.server.audience,"operation":call.operation,
        "resource":call.resource,"arguments":call.arguments,
    });
    Ok(sha256_hex(&jani_core::crypto::canonical_json(&value)?))
}

pub fn command(cfg: &Config) -> JResult<Value> {
    let result = command_inner(cfg);
    if let Err(error) = &result {
        // Denials are best-effort audited; an unverified request never reaches the network.
        let code = error.split(':').next().unwrap_or("MCP_DENIED");
        let _ = audit(cfg, "mcp.denied", false, code);
    }
    result
}

fn command_inner(cfg: &Config) -> JResult<Value> {
    let sub = cfg.sub.as_deref().ok_or("MCP subcommand required")?;
    if matches!(sub, "review-verify" | "review-accept") {
        return verify_review_clearance(cfg, sub == "review-accept");
    }
    if !matches!(
        sub,
        "verify" | "discover" | "authorize" | "call" | "validate-response"
    ) {
        return Err("CONTRACT_UNSUPPORTED_OPERATION".into());
    }
    let identity = identity::load(cfg)?;
    if !identity.verified || identity.subject_type != "human" {
        return Err("AUTH_CONTEXT_MISSING: verified initiating human required".into());
    }
    let task_id = cfg
        .task_id
        .as_deref()
        .ok_or("AUTH_CONTEXT_MISSING: --task required")?;
    let contract_file = cfg
        .mcp_contract_path
        .as_deref()
        .ok_or("CONTRACT_MISSING: --mcp-contract")?;
    let delegation_file = cfg
        .mcp_delegation_path
        .as_deref()
        .ok_or("ENTITLEMENT_PROOF_MISSING: --mcp-delegation")?;
    let contract: McpContract = serde_json::from_value(json_file(contract_file, MAX_JSON)?)
        .map_err(|_| "CONTRACT_MALFORMED")?;
    let delegation: Delegation = serde_json::from_value(json_file(delegation_file, MAX_JSON)?)
        .map_err(|_| "DELEGATION_MALFORMED")?;
    let ctx = Context {
        tenant: &identity.tenant,
        initiator: &identity.principal,
        agent: &cfg.mcp_agent,
        task_id,
        purpose: &cfg.purpose,
        now: now_unix(),
        contract_keys: &cfg.mcp_contract_keys,
        delegation_keys: &cfg.mcp_delegation_keys,
    };
    contract.verify(ctx.contract_keys)?;
    delegation.verify(&ctx, &contract.server)?;
    verify_signing_domains(cfg, &contract, &delegation)?;
    // Pin only verified signed objects. A changed contract or delegation must
    // be rediscovered by the caller rather than silently rebound.
    let contract_digest = contract.digest()?;
    let delegation_digest = delegation.digest()?;
    if cfg
        .mcp_contract_digest
        .as_ref()
        .is_some_and(|expected| expected != &contract_digest)
    {
        return Err("MCP_CONTRACT_VERSION_MISMATCH".into());
    }
    if cfg
        .mcp_delegation_digest
        .as_ref()
        .is_some_and(|expected| expected != &delegation_digest)
    {
        return Err("MCP_DELEGATION_VERSION_MISMATCH".into());
    }

    if sub == "verify" {
        return Ok(json!({
            "valid":true,"server":contract.server.id,"operations":contract.operations.keys().collect::<Vec<_>>(),
            "initiator":identity.principal,"agent":ctx.agent,"taskId":task_id,
            "purpose":ctx.purpose,"protocol":PROTOCOL
        }));
    }
    if sub == "discover" {
        require_live_authority(cfg, &identity, &delegation)?;
        let engine = PolicyEngine::load(cfg)?;
        engine
            .authority_window(Some(&identity))
            .require_current()
            .map_err(|e| e.to_string())?;
        if !engine
            .data_policy()
            .allowed_purposes
            .iter()
            .any(|p| p == "*" || p == &cfg.purpose)
        {
            return Err("DATA_PURPOSE_DENIED".into());
        }
        let capabilities = discover(&contract, &delegation, &ctx, |name, mode, resource| {
            let Some(spec) = contract.operations.get(name) else {
                return false;
            };
            let floor = engine.data_policy().source_default;
            if floor == Classification::Secret
                || floor > spec.max_request_classification
                || floor > delegation.max_classification
            {
                return false;
            }

            let request = ActionRequest {
                task_id: task_id.into(),
                invocation_id: new_id("mcp-discovery"),
                tenant_id: identity.tenant.clone(),
                principal_id: identity.principal.clone(),
                action: format!("mcp.{name}"),
                resource: format!("mcp:{}:{resource}", contract.server.id),
                effect: if mode == Mode::Read {
                    Effect::Read
                } else {
                    Effect::Control
                },
                risk: if mode == Mode::Read {
                    RiskTier::R1
                } else {
                    RiskTier::R2
                },
                arguments_digest: String::new(),
                idempotency_key: None,
            };
            // Keep identical policy semantics to the actual CLI call path.
            engine
                .evaluate_with_identity(cfg, Some(&identity), &request)
                .decision
                == Decision::Permit
        })?;
        require_live_authority(cfg, &identity, &delegation)?;
        engine
            .authority_window(Some(&identity))
            .require_current()
            .map_err(|e| e.to_string())?;
        audit(cfg, "mcp.discover", true, "MCP_SCOPED_CATALOGUE")?;
        return Ok(json!({
            "serverId": contract.server.id, "protocol": PROTOCOL,
            "contractDigest": contract_digest, "delegationDigest": delegation_digest,
            "expiresAt": delegation.expires_at.min(identity.expires_at.unwrap_or(0)),
            "capabilities": capabilities, "networkInvoked": false,
            "invocationAuthorizationRequired": true,
        }));
    }
    let op = cfg
        .positional
        .first()
        .ok_or("CONTRACT_UNSUPPORTED_OPERATION: operation required")?;
    let resource = cfg.positional.get(1).ok_or("CONTRACT_RESOURCE_MISSING")?;
    if !op
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err("CONTRACT_UNSUPPORTED_OPERATION".into());
    }
    let spec = contract
        .operations
        .get(op)
        .ok_or("CONTRACT_UNSUPPORTED_OPERATION")?;
    if spec.mode == Mode::UserCommit {
        return Err("USER_COMMIT_REQUIRED: final submission cannot be performed by Jani".into());
    }
    let args = json_file(
        cfg.mcp_input_path
            .as_deref()
            .ok_or("CONTRACT_ARGUMENTS_MISSING: --mcp-arguments")?,
        MAX_ARGS,
    )?;
    let engine = PolicyEngine::load(cfg)?;
    let policy_authority = engine.authority_window(Some(&identity));
    policy_authority
        .require_current()
        .map_err(|e| e.to_string())?;
    let effect = if spec.mode == Mode::Read {
        Effect::Read
    } else {
        Effect::Control
    };
    let action = format!("mcp.{op}");
    let request = ActionRequest {
        task_id: task_id.into(),
        invocation_id: new_id("mcp"),
        tenant_id: identity.tenant.clone(),
        principal_id: identity.principal.clone(),
        action: action.clone(),
        resource: format!("mcp:{}:{resource}", contract.server.id),
        effect,
        risk: if spec.mode == Mode::Read {
            RiskTier::R1
        } else {
            RiskTier::R2
        },
        arguments_digest: sha256_hex(&jani_core::crypto::canonical_json(&args)?),
        idempotency_key: None,
    };
    if engine
        .evaluate_with_identity(cfg, Some(&identity), &request)
        .decision
        != Decision::Permit
    {
        return Err(
            "PERMISSION_DENIED: organization policy did not authorize MCP operation".into(),
        );
    }
    // No secrets can enter the MCP request through arguments. An organizational
    // source classification is a floor; detected PII may elevate it.
    let data_policy = engine.data_policy();
    if !data_policy
        .allowed_purposes
        .iter()
        .any(|p| p == "*" || p == &cfg.purpose)
    {
        return Err("DATA_PURPOSE_DENIED".into());
    }
    let governance = Governance::new(
        data_policy,
        identity.tenant.clone(),
        identity.principal.clone(),
        cfg.purpose.clone(),
    );
    let raw = serde_json::to_string(&args).map_err(|e| e.to_string())?;
    let class = governance.classify(
        &Provenance {
            kind: "mcp-input".into(),
            resource: resource.to_string(),
            revision: None,
        },
        &raw,
    );
    if class.secrets_found > 0 {
        return Err("DATA_CLASSIFICATION_DENIED: request arguments contain secrets".into());
    }
    let call = authorize(
        &contract,
        &delegation,
        &ctx,
        op,
        resource,
        args,
        class.effective,
    )?;
    if sub == "authorize" {
        audit(cfg, &action, true, "MCP_AUTHORIZED_NO_NETWORK")?;
        return Ok(json!({
            "authorized":true, "serverId":call.server_id, "operation":call.operation,
            "resource":call.resource, "role":call.role,
            "entitlements":call.entitlements, "requestDigest":call.request_digest,
            "mode":spec.mode, "networkInvoked":false,
        }));
    }
    if sub == "validate-response" {
        let response = json_file(
            cfg.mcp_response_path
                .as_deref()
                .ok_or("CONTRACT_RESPONSE_MISSING: --mcp-response")?,
            MAX_JSON,
        )?;
        require_live_authority(cfg, &identity, &delegation)?;
        verify_receipt_not_revoked(cfg, &response)?;
        let result = verified_release(
            &governance,
            &contract,
            &delegation,
            &call,
            &response,
            &cfg.mcp_receipt_keys,
        )?;
        audit(cfg, &action, true, "MCP_RESPONSE_VERIFIED_OFFLINE")?;
        return Ok(result);
    }
    let token = token_file(
        cfg.mcp_token_path
            .as_deref()
            .ok_or("MCP_OAUTH_TOKEN_REQUIRED: --mcp-token-file")?,
    )?;
    // Reserve the logical invocation before transport. No automatic retry,
    // even after a timeout or a differently signed delegation for the same effect.
    let effect_key = invocation_key(&contract, &call)?;
    require_live_authority(cfg, &identity, &delegation)?;
    audit(cfg, &action, true, "MCP_REQUEST_AUTHORIZED_INTENT")?;
    let mut ledger = jani_store::mcp_ledger::Ledger::open(&cfg.state_dir)?;
    ledger.reserve(&effect_key, &call.request_digest)?;
    require_live_authority(cfg, &identity, &delegation)?;
    policy_authority
        .require_current()
        .map_err(|e| e.to_string())?;
    let response = crate::http::legacy_block_on(send(&contract, &delegation, &call, &token))?;
    policy_authority
        .require_current()
        .map_err(|e| e.to_string())?;
    require_live_authority(cfg, &identity, &delegation)?;
    verify_receipt_not_revoked(cfg, &response)?;
    let result = verified_release(
        &governance,
        &contract,
        &delegation,
        &call,
        &response,
        &cfg.mcp_receipt_keys,
    )?;
    audit(cfg, &action, true, "MCP_RESPONSE_VERIFIED")?;
    ledger.verified(&effect_key, &call.request_digest)?;
    Ok(result)
}

/// Offline, explicitly human-initiated verification; no network access,
/// user-only commit or automatic approval. The trusted key specifications must
/// come from the operator's protected Jani configuration, not an agent prompt.
/// Accept each distinct signed clearance at most once, atomically, in the
/// protected local state directory. No receipt may be accepted twice even if
/// two independent agents race. A torn write blocks retries until supervised
/// reconciliation rather than silently accepting a replay.
fn consume_review_once(
    state_dir: &Path,
    tenant: &str,
    task: &str,
    nonce: &str,
    digest: &str,
) -> JResult<()> {
    let target = state_dir.join("review-clearance");
    for p in [state_dir, target.as_path()] {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err("REVIEW_STATE_SYMLINK_DENIED".into());
            }
        }
    }
    fs::create_dir_all(&target).map_err(|_| "REVIEW_STATE_UNAVAILABLE")?;
    let key = sha256_hex(format!("{tenant}\0{task}\0{nonce}").as_bytes());
    let path = target.join(format!("{key}.json"));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|_| "REVIEW_REPLAY_OR_STATE_FAILURE")?;
    let record = json!({
        "schemaVersion":1,
        "nonceSha256":key,
        "tenant":tenant,
        "taskId":task,
        "clearanceDigest":digest,
        "acceptedAt":now_unix()
    });
    file.write_all(&serde_json::to_vec(&record).map_err(|_| "REVIEW_RECORD_INVALID")?)
        .map_err(|_| "REVIEW_STATE_WRITE_FAILED")?;
    file.sync_all().map_err(|_| "REVIEW_STATE_SYNC_FAILED")?;
    #[cfg(unix)]
    fs::File::open(&target)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| "REVIEW_STATE_SYNC_FAILED")?;
    Ok(())
}

/// Verify is repeatable/read-only; accept additionally reserves the nonce
/// exactly once and requires explicit organization control authorization.
fn verify_review_clearance(cfg: &Config, accept: bool) -> JResult<Value> {
    let identity = identity::load(cfg)?;
    if !identity.verified || identity.subject_type != "human" {
        return Err("REVIEW_VERIFIED_HUMAN_REQUIRED".into());
    }
    let task = cfg.task_id.as_deref().ok_or("REVIEW_TASK_REQUIRED")?;
    let expected = json_file(
        cfg.mcp_input_path
            .as_deref()
            .ok_or("REVIEW_EXPECTED_CONTEXT_REQUIRED")?,
        MAX_ARGS,
    )?;
    let receipt_value = json_file(
        cfg.mcp_response_path
            .as_deref()
            .ok_or("REVIEW_RECEIPT_REQUIRED")?,
        MAX_JSON,
    )?;
    let receipt: jani_mcp::review::Clearance =
        serde_json::from_value(receipt_value).map_err(|_| "REVIEW_RECEIPT_MALFORMED")?;
    let required = |name: &str| -> JResult<&str> {
        expected
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("REVIEW_EXPECTED_{name}_REQUIRED"))
    };
    let expected_tenant = required("tenant")?;
    let expected_task = required("taskId")?;
    if expected_tenant != identity.tenant || expected_task != task {
        return Err("REVIEW_IDENTITY_SCOPE_MISMATCH".into());
    }
    if cfg.mcp_receipt_keys.is_empty() {
        return Err("REVIEW_TRUST_KEYS_REQUIRED".into());
    }
    let engine = PolicyEngine::load(cfg)?;
    let digest = sha256_hex(
        serde_json::to_string(&expected)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    );
    let request = ActionRequest {
        task_id: task.into(),
        invocation_id: new_id("review-verify"),
        tenant_id: identity.tenant.clone(),
        principal_id: identity.principal.clone(),
        action: if accept {
            "mcp.review-clearance.accept".into()
        } else {
            "mcp.review-clearance.verify".into()
        },
        resource: format!("mcp:review:{task}"),
        effect: if accept {
            Effect::Control
        } else {
            Effect::Read
        },
        risk: if accept { RiskTier::R2 } else { RiskTier::R1 },
        arguments_digest: digest,
        idempotency_key: None,
    };
    if engine
        .evaluate_with_identity(cfg, Some(&identity), &request)
        .decision
        != Decision::Permit
    {
        return Err("REVIEW_POLICY_DENIED".into());
    }
    // A separate authenticated human accepts clearance, never the author.
    // The signing reviewer is also distinct from the accepting human.
    if accept && (identity.principal == receipt.author || identity.principal == receipt.reviewer) {
        return Err("REVIEW_INDEPENDENT_ACCEPTOR_REQUIRED".into());
    }
    if identity
        .expires_at
        .is_none_or(|expiry| expiry <= now_unix())
        || !matches!(
            jani_core::kill::is_killed(&cfg.state_dir, &identity.tenant),
            Ok(None)
        )
    {
        return Err("REVIEW_AUTHORITY_EXPIRED_OR_HALTED".into());
    }
    let sig = receipt
        .signature
        .as_ref()
        .ok_or("REVIEW_SIGNATURE_MISSING")?;
    jani_core::crypto::verify_signature_with_revoked(
        &cfg.mcp_receipt_keys,
        &cfg.revoked_keys,
        &sig.key_id,
        &jani_mcp::review::signing_bytes(&receipt)?,
        &sig.value,
    )?;
    let evidence_digest = jani_mcp::review::verify(
        &receipt,
        &jani_mcp::review::Expected {
            tenant: expected_tenant,
            task_id: expected_task,
            author: required("author")?,
            base_commit: required("baseCommit")?,
            head_commit: required("headCommit")?,
            policy_sha256: required("policySha256")?,
            catalog_sha256: required("catalogSha256")?,
            review_sha256: required("reviewSha256")?,
            runtime_sha256: required("runtimeSha256")?,
            regression_sha256: required("regressionSha256")?,
            now: now_unix(),
            trusted_keys: &cfg.mcp_receipt_keys,
        },
    )?;
    audit(
        cfg,
        "mcp.review-clearance.verify",
        true,
        "REVIEW_SIGNATURE_VERIFIED",
    )?;
    if accept {
        if identity
            .expires_at
            .is_none_or(|expiry| expiry <= now_unix())
            || receipt.expires_at <= now_unix()
            || !matches!(
                jani_core::kill::is_killed(&cfg.state_dir, &identity.tenant),
                Ok(None)
            )
        {
            return Err("REVIEW_AUTHORITY_EXPIRED_OR_HALTED".into());
        }
        consume_review_once(
            &cfg.state_dir,
            &receipt.tenant,
            &receipt.task_id,
            &receipt.nonce,
            &evidence_digest,
        )?;
        audit(
            cfg,
            "mcp.review-clearance.accept",
            true,
            "REVIEW_NONCE_CONSUMED",
        )?;
    }
    Ok(json!({
        "signatureVerified":true,
        "receiptDigest":evidence_digest,
        "taskId":task,
        "headCommit":receipt.head_commit,
        "tenant":identity.tenant,
        "finalActionPerformed":false,
        "replayLedgerUpdated":accept,
        "humanCommitRequired":true,
        "artifactEvidenceVerified":false,
        "outcomeVerified":false
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn review_receipt_can_only_be_accepted_once_per_tenant_task_nonce() {
        let temp = std::env::temp_dir().join(format!(
            "jani-review-ledger-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        consume_review_once(&temp, "tenant-a", "task-a", "nonce-a", "digest-a").unwrap();
        assert!(consume_review_once(&temp, "tenant-a", "task-a", "nonce-a", "digest-a").is_err());
        assert!(consume_review_once(&temp, "tenant-a", "task-a", "nonce-a", "different").is_err());
        consume_review_once(&temp, "tenant-a", "task-a", "nonce-b", "digest-b").unwrap();
        let paths = fs::read_dir(temp.join("review-clearance")).unwrap().count();
        assert_eq!(paths, 2);
        fs::remove_dir_all(temp).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn credential_reader_refuses_symlink_hardlink_and_public_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!(
            "jani-mcp-token-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("token");
        fs::write(&path, "fixture-token").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(token_file(&path).unwrap(), "fixture-token");
        symlink(&path, dir.join("link")).unwrap();
        assert!(token_file(&dir.join("link")).is_err());
        fs::hard_link(&path, dir.join("hard")).unwrap();
        assert!(token_file(&path).is_err());
        fs::remove_file(dir.join("hard")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(token_file(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn jsonrpc_sse_parser_refuses_missing_matching_response() {
        let id = json!("x");
        let body = "event: notification\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n\
                    data: {\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"resultType\":\"complete\"}}\n\n";
        assert!(parse_reply(body, "text/event-stream", &id).is_ok());
        assert!(parse_reply(body, "text/event-stream", &json!("other")).is_err());
        assert!(parse_reply("{\"id\":\"no\"}", "application/json", &id).is_err());
    }
}
