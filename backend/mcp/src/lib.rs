//! Jani MCP Governance Contract v1.
//! Fail-closed signed contracts, initiator delegation and response attestations.
//! MCP transport/OAuth are separate from this authority kernel.
pub mod review;
use jani_core::crypto;
use jani_core::types::{sha256_hex, Classification};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const PROTOCOL: &str = "jani.mcp.governance/v1";
pub const MCP_VERSION: &str = "2026-07-28";
pub const RECEIPT_META: &str = "com.ifinsta.jani/governance";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Signature {
    pub key_id: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Server {
    pub id: String,
    pub endpoint: String,
    pub audience: String,
    pub authorization_issuer: String,
    pub receipt_key_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Read,
    Prepare,
    UserCommit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Operation {
    pub tool: String,
    pub mode: Mode,
    pub required_roles: Vec<String>,
    pub required_entitlements: Vec<String>,
    pub input_schema: Value,
    pub max_request_classification: Classification,
    pub max_response_classification: Classification,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpContract {
    pub api_version: String,
    pub kind: String,
    pub server: Server,
    pub operations: BTreeMap<String, Operation>,
    pub signature: Option<Signature>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Delegation {
    pub api_version: String,
    pub kind: String,
    pub server_id: String,
    pub audience: String,
    pub tenant: String,
    pub initiator: String,
    pub agent: String,
    pub task_id: String,
    pub purpose: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub roles: Vec<String>,
    pub entitlements: Vec<String>,
    pub resources: Vec<String>,
    pub operations: Vec<String>,
    pub max_classification: Classification,
    pub signature: Option<Signature>,
}

#[derive(Clone, Debug)]
pub struct Context<'a> {
    pub tenant: &'a str,
    pub initiator: &'a str,
    pub agent: &'a str,
    pub task_id: &'a str,
    pub purpose: &'a str,
    pub now: u64,
    pub contract_keys: &'a [String],
    pub delegation_keys: &'a [String],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuthorizedCall {
    pub version: String,
    pub server_id: String,
    pub tool: String,
    pub operation: String,
    pub resource: String,
    pub tenant: String,
    pub initiator: String,
    pub agent: String,
    pub task_id: String,
    pub purpose: String,
    pub role: String,
    pub entitlements: Vec<String>,
    pub contract_digest: String,
    pub delegation_digest: String,
    pub arguments: Value,
    pub request_classification: Classification,
    pub request_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResponseReceipt {
    pub request_digest: String,
    pub result_digest: String,
    pub tenant: String,
    pub initiator: String,
    pub agent: String,
    pub task_id: String,
    pub operation: String,
    pub resource: String,
    pub purpose: String,
    pub role: String,
    pub entitlements: Vec<String>,
    pub classification: Classification,
    pub filtered: bool,
    pub expires_at: u64,
    pub signature: Option<Signature>,
}

const CONTRACT_DOMAIN: &[u8] = b"jani.mcp-contract/v1\0";
const DELEGATION_DOMAIN: &[u8] = b"jani.mcp-delegation/v1\0";
const RECEIPT_DOMAIN: &[u8] = b"jani.mcp-receipt/v1\0";

fn unsigned<T: Clone + Serialize>(
    domain: &[u8],
    value: &T,
    strip: impl FnOnce(&mut T),
) -> Result<Vec<u8>, String> {
    let mut clone = value.clone();
    strip(&mut clone);
    let mut out = domain.to_vec();
    out.extend(crypto::canonical_serialize(&clone)?);
    Ok(out)
}

impl McpContract {
    pub fn verify(&self, keys: &[String]) -> Result<(), String> {
        if self.api_version != PROTOCOL || self.kind != "McpGovernanceContract" {
            return Err("CONTRACT_VERSION_UNSUPPORTED".into());
        }
        if self.server.id.is_empty()
            || self.server.audience.is_empty()
            || self.server.receipt_key_id.is_empty()
            || self.server.authorization_issuer.is_empty()
        {
            return Err("CONTRACT_MISSING_SERVER_TRUST".into());
        }
        let url = reqwest::Url::parse(&self.server.endpoint)
            .map_err(|_| "CONTRACT_ENDPOINT_INVALID".to_string())?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || url.username() != ""
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query().is_some()
        {
            return Err("CONTRACT_ENDPOINT_MUST_USE_HTTPS".into());
        }
        if self.server.audience != self.server.endpoint {
            return Err("CONTRACT_AUDIENCE_MISMATCH".into());
        }
        if self.operations.is_empty() || self.operations.len() > 128 {
            return Err("CONTRACT_OPERATIONS_INVALID".into());
        }
        let mut tools = std::collections::BTreeSet::new();
        for (name, operation) in &self.operations {
            if !tools.insert(&operation.tool)
                || !identifier(name)
                || !identifier(&operation.tool)
                || operation.required_roles.is_empty()
                || operation.required_entitlements.is_empty()
                || operation.required_roles.iter().any(|x| !identifier(x))
                || operation
                    .required_entitlements
                    .iter()
                    .any(|x| !identifier(x))
                || !schema_is_closed(&operation.input_schema, 0)
                || operation.input_schema.get("type").and_then(Value::as_str) != Some("object")
                || operation.input_schema.get("additionalProperties") != Some(&Value::Bool(false))
                || operation
                    .input_schema
                    .pointer("/properties/resource/type")
                    .and_then(Value::as_str)
                    != Some("string")
                || !operation
                    .input_schema
                    .get("required")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("resource")))
            {
                return Err(format!("CONTRACT_UNSUPPORTED_OPERATION: {name}"));
            }
        }
        let sig = self
            .signature
            .as_ref()
            .ok_or("CONTRACT_SIGNATURE_MISSING")?;
        crypto::verify_signature(keys, &sig.key_id, &self.signing_bytes()?, &sig.value)
            .map_err(|_| "CONTRACT_SIGNATURE_INVALID".into())
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        unsigned(CONTRACT_DOMAIN, self, |x| x.signature = None)
    }

    pub fn digest(&self) -> Result<String, String> {
        Ok(sha256_hex(&crypto::canonical_serialize(self)?))
    }
}

impl Delegation {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        unsigned(DELEGATION_DOMAIN, self, |x| x.signature = None)
    }
    pub fn verify(&self, context: &Context<'_>, server: &Server) -> Result<(), String> {
        if self.api_version != PROTOCOL || self.kind != "McpDelegation" {
            return Err("DELEGATION_VERSION_UNSUPPORTED".into());
        }
        if self.server_id != server.id || self.audience != server.audience {
            return Err("DELEGATION_SERVER_BINDING_MISMATCH".into());
        }
        if self.tenant != context.tenant
            || self.initiator != context.initiator
            || self.agent != context.agent
            || self.task_id != context.task_id
            || self.purpose != context.purpose
        {
            return Err("DELEGATION_BINDING_MISMATCH".into());
        }
        if self.issued_at > context.now.saturating_add(30)
            || self.expires_at <= context.now
            || self.expires_at <= self.issued_at
            || self.expires_at.saturating_sub(self.issued_at) > 3600
        {
            return Err("DELEGATION_EXPIRED_OR_INVALID".into());
        }
        if self.roles.is_empty()
            || self.entitlements.is_empty()
            || self.resources.is_empty()
            || self.operations.is_empty()
            || [
                self.roles.len(),
                self.entitlements.len(),
                self.resources.len(),
                self.operations.len(),
            ]
            .iter()
            .any(|count| *count > 128)
            || self.roles.iter().any(|x| !identifier(x))
            || self.entitlements.iter().any(|x| !identifier(x))
            || self.resources.iter().any(|x| {
                x.is_empty() || x.len() > 180 || x.contains('*') || x.chars().any(char::is_control)
            })
            || self.operations.iter().any(|x| !identifier(x))
        {
            return Err("DELEGATION_ENTITLEMENT_PROOF_MISSING".into());
        }
        let sig = self
            .signature
            .as_ref()
            .ok_or("DELEGATION_SIGNATURE_MISSING")?;
        crypto::verify_signature(
            context.delegation_keys,
            &sig.key_id,
            &self.signing_bytes()?,
            &sig.value,
        )
        .map_err(|_| "DELEGATION_SIGNATURE_INVALID".into())
    }

    pub fn digest(&self) -> Result<String, String> {
        Ok(sha256_hex(&crypto::canonical_serialize(self)?))
    }
}

fn schema_is_closed(value: &Value, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let Some(obj) = value.as_object() else {
        return false;
    };
    let Some(kind) = obj.get("type").and_then(Value::as_str) else {
        return false;
    };
    let allowed = match kind {
        "object" => &[
            "type",
            "properties",
            "required",
            "additionalProperties",
            "enum",
        ][..],
        "array" => &["type", "items", "enum"][..],
        "integer" | "number" => &["type", "minimum", "maximum", "enum"][..],
        "string" | "boolean" | "null" => &["type", "enum"][..],
        _ => return false,
    };
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return false;
    }
    if let Some(values) = obj.get("enum") {
        let Some(values) = values.as_array() else {
            return false;
        };
        if values.is_empty() || values.len() > 128 {
            return false;
        }
        let mut typed = value.clone();
        typed.as_object_mut().unwrap().remove("enum");
        if values
            .iter()
            .any(|v| jani_core::schema::validate(v, &typed).is_err())
        {
            return false;
        }
    }
    match kind {
        "object" => {
            let Some(props) = obj.get("properties").and_then(Value::as_object) else {
                return false;
            };
            if obj.get("additionalProperties") != Some(&Value::Bool(false))
                || props.len() > 64
                || props.values().any(|v| !schema_is_closed(v, depth + 1))
            {
                return false;
            }
            if let Some(required) = obj.get("required") {
                let Some(required) = required.as_array() else {
                    return false;
                };
                let mut seen = std::collections::BTreeSet::new();
                if required.iter().any(|v| {
                    v.as_str()
                        .is_none_or(|s| !props.contains_key(s) || !seen.insert(s))
                }) {
                    return false;
                }
            }
        }
        "array"
            if !obj
                .get("items")
                .is_some_and(|v| schema_is_closed(v, depth + 1)) =>
        {
            return false;
        }
        "integer" | "number" => {
            for name in ["minimum", "maximum"] {
                if obj.get(name).is_some_and(|v| v.as_f64().is_none()) {
                    return false;
                }
            }
            if let (Some(min), Some(max)) = (
                obj.get("minimum").and_then(Value::as_f64),
                obj.get("maximum").and_then(Value::as_f64),
            ) {
                if min > max {
                    return false;
                }
            }
        }
        _ => {}
    }
    true
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b':'))
}

/// A signed-contract-derived catalogue entry, not an invocation grant.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredCapability {
    pub operation: String,
    pub tool: String,
    pub mode: Mode,
    pub input_schema: Value,
    pub resources: Vec<String>,
    pub max_request_classification: Classification,
    pub max_response_classification: Classification,
    pub version: String,
}

/// Discover only delegated operations and exact resources. The caller must
/// supply its current policy filter; authorization of actual arguments and
/// response receipts is still required at invocation. No network is involved.
pub fn discover(
    contract: &McpContract,
    delegation: &Delegation,
    context: &Context<'_>,
    mut permits: impl FnMut(&str, Mode, &str) -> bool,
) -> Result<Vec<DiscoveredCapability>, String> {
    contract.verify(context.contract_keys)?;
    delegation.verify(context, &contract.server)?;
    let version = contract.digest()?;
    let mut entries = Vec::new();
    for (name, spec) in &contract.operations {
        if spec.mode == Mode::UserCommit
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
            || !delegation.operations.contains(name)
            || !spec
                .required_roles
                .iter()
                .any(|role| delegation.roles.contains(role))
            || !spec
                .required_entitlements
                .iter()
                .all(|ent| delegation.entitlements.contains(ent))
        {
            continue;
        }
        let resource_schema = &spec.input_schema["properties"]["resource"];
        let mut resources: Vec<String> = delegation
            .resources
            .iter()
            .filter(|resource| {
                jani_core::schema::validate(&json!(resource), resource_schema).is_ok()
            })
            .filter(|resource| permits(name, spec.mode, resource))
            .cloned()
            .collect();
        resources.sort();
        resources.dedup();
        if resources.is_empty() {
            continue;
        }
        // Do not disclose schema enum values for resources outside this grant.
        // Resource enumeration is narrowed without altering other signed fields.
        // Object-level enum constraints may themselves contain resources; such
        // schemas are supported for invocation but not exposed by discovery.
        if spec.input_schema.get("enum").is_some() {
            continue;
        }
        let mut schema = spec.input_schema.clone();
        schema["properties"]["resource"]["enum"] = json!(resources);
        entries.push(DiscoveredCapability {
            operation: name.clone(),
            tool: spec.tool.clone(),
            mode: spec.mode,
            input_schema: schema,
            resources,
            max_request_classification: spec
                .max_request_classification
                .min(delegation.max_classification),
            max_response_classification: spec
                .max_response_classification
                .min(delegation.max_classification),
            version: version.clone(),
        });
    }
    Ok(entries)
}

/// The initial model-facing profile never grants prepare, commit or nonpublic
/// operations, even when a delegation has a narrower classification ceiling.
impl Operation {
    pub fn is_public_read(&self) -> bool {
        self.mode == Mode::Read
            && self.max_request_classification == Classification::Public
            && self.max_response_classification == Classification::Public
    }
}

/// Discovery only. Actual invocation must revalidate authority and arguments.
pub fn discover_public_read_agent(
    contract: &McpContract,
    delegation: &Delegation,
    context: &Context<'_>,
    mut permits: impl FnMut(&str, Mode, &str) -> bool,
) -> Result<Vec<DiscoveredCapability>, String> {
    discover(contract, delegation, context, |name, mode, resource| {
        contract
            .operations
            .get(name)
            .is_some_and(Operation::is_public_read)
            && permits(name, mode, resource)
    })
}

/// Only exact resources are supported in v1; wildcard authorization belongs to
/// a future, independently evaluated resource authorization service.
pub fn authorize(
    contract: &McpContract,
    delegation: &Delegation,
    context: &Context<'_>,
    operation: &str,
    resource: &str,
    arguments: Value,
    request_classification: Classification,
) -> Result<AuthorizedCall, String> {
    contract.verify(context.contract_keys)?;
    delegation.verify(context, &contract.server)?;
    let spec = contract
        .operations
        .get(operation)
        .ok_or("CONTRACT_UNSUPPORTED_OPERATION")?;
    if spec.mode == Mode::UserCommit {
        return Err("USER_COMMIT_REQUIRED: Jani never possesses final submission authority".into());
    }
    if request_classification == Classification::Secret
        || request_classification > spec.max_request_classification
        || request_classification > delegation.max_classification
    {
        return Err("DATA_CLASSIFICATION_DENIED".into());
    }
    if !delegation.operations.iter().any(|x| x == operation)
        || !delegation.resources.iter().any(|x| x == resource)
    {
        return Err("DELEGATION_SCOPE_DENIED".into());
    }
    let role = spec
        .required_roles
        .iter()
        .find(|role| delegation.roles.iter().any(|granted| granted == *role))
        .ok_or("ENTITLEMENT_PROOF_MISSING: required verified role")?;
    if spec
        .required_entitlements
        .iter()
        .any(|ent| !delegation.entitlements.iter().any(|granted| granted == ent))
    {
        return Err("PERMISSION_DENIED: missing required permission".into());
    }
    jani_core::schema::validate(&arguments, &spec.input_schema)
        .map_err(|_| "CONTRACT_ARGUMENTS_SCHEMA_VIOLATION")?;
    let object = arguments
        .as_object()
        .ok_or("CONTRACT_ARGUMENTS_INVALID: expected object")?;
    if object.get("resource").and_then(Value::as_str) != Some(resource) {
        return Err("CONTRACT_RESOURCE_ARGUMENT_MISMATCH".into());
    }
    if resource.is_empty()
        || resource.len() > 180
        || resource.contains('*')
        || resource.chars().any(char::is_control)
    {
        return Err("CONTRACT_RESOURCE_INVALID".into());
    }
    let mut call = AuthorizedCall {
        version: PROTOCOL.into(),
        server_id: contract.server.id.clone(),
        tool: spec.tool.clone(),
        operation: operation.into(),
        resource: resource.into(),
        tenant: context.tenant.into(),
        initiator: context.initiator.into(),
        agent: context.agent.into(),
        task_id: context.task_id.into(),
        purpose: context.purpose.into(),
        role: role.to_string(),
        entitlements: spec.required_entitlements.clone(),
        contract_digest: contract.digest()?,
        delegation_digest: delegation.digest()?,
        arguments,
        request_classification,
        request_digest: String::new(),
    };
    call.request_digest = sha256_hex(&crypto::canonical_serialize(&call)?);
    Ok(call)
}

impl ResponseReceipt {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        unsigned(RECEIPT_DOMAIN, self, |x| x.signature = None)
    }
}

/// Verified receipts must be signed by an explicitly trusted MCP server key and
/// bind the actual result payload to the exact authorized request.
pub fn verify_response(
    contract: &McpContract,
    grant: &Delegation,
    call: &AuthorizedCall,
    response: &Value,
    keys: &[String],
    now: u64,
) -> Result<Value, String> {
    // Authority can expire between authorization and response disclosure.
    if grant.expires_at <= now {
        return Err("DELEGATION_EXPIRED_OR_INVALID".into());
    }
    let mut original_call = call.clone();
    original_call.request_digest.clear();
    if call.contract_digest != contract.digest()?
        || call.delegation_digest != grant.digest()?
        || call.request_digest != sha256_hex(&crypto::canonical_serialize(&original_call)?)
    {
        return Err("CONTRACT_RESPONSE_VIOLATION: authorization context changed".into());
    }
    let top = response.as_object().ok_or("CONTRACT_RESPONSE_VIOLATION")?;
    if top.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || top.get("error").is_some() {
        return Err("MCP_RPC_ERROR_OR_INVALID_RESPONSE".into());
    }
    let result = top
        .get("result")
        .and_then(Value::as_object)
        .ok_or("CONTRACT_RESPONSE_VIOLATION: result missing")?;
    if result.get("isError").and_then(Value::as_bool) == Some(true)
        || result.get("resultType").and_then(Value::as_str) != Some("complete")
    {
        return Err("CONTRACT_RESPONSE_VIOLATION: incomplete or failed result".into());
    }
    let meta = result
        .get("_meta")
        .and_then(Value::as_object)
        .ok_or("CONTRACT_RESPONSE_VIOLATION: governance metadata missing")?;
    let attestation = meta
        .get(RECEIPT_META)
        .ok_or("ENTITLEMENT_PROOF_MISSING: signed response receipt missing")?;
    let receipt: ResponseReceipt = serde_json::from_value(attestation.clone())
        .map_err(|_| "CONTRACT_RESPONSE_VIOLATION: malformed receipt")?;
    let mut payload = result.clone();
    let drop_meta = if let Some(Value::Object(metadata)) = payload.get_mut("_meta") {
        metadata.remove(RECEIPT_META);
        metadata.is_empty()
    } else {
        false
    };
    if drop_meta {
        payload.remove("_meta");
    }
    let digest = sha256_hex(&crypto::canonical_json(&Value::Object(payload.clone()))?);
    if receipt.request_digest != call.request_digest
        || receipt.result_digest != digest
        || receipt.tenant != call.tenant
        || receipt.initiator != call.initiator
        || receipt.agent != call.agent
        || receipt.task_id != call.task_id
        || receipt.operation != call.operation
        || receipt.resource != call.resource
        || receipt.purpose != call.purpose
        || receipt.role != call.role
        || receipt.entitlements != call.entitlements
        || receipt.expires_at <= now
        || receipt.expires_at > now.saturating_add(300)
        || receipt.expires_at > grant.expires_at
        || !receipt.filtered
    {
        return Err("CONTRACT_RESPONSE_VIOLATION: incorrect scope or payload".into());
    }
    let max = contract
        .operations
        .get(&call.operation)
        .ok_or("CONTRACT_UNSUPPORTED_OPERATION")?
        .max_response_classification;
    if receipt.classification > max
        || receipt.classification > grant.max_classification
        || receipt.classification == Classification::Secret
    {
        return Err("DATA_CLASSIFICATION_DENIED".into());
    }
    let sig = receipt
        .signature
        .as_ref()
        .ok_or("CONTRACT_RESPONSE_VIOLATION: unsigned receipt")?;
    if sig.key_id != contract.server.receipt_key_id {
        return Err("CONTRACT_RESPONSE_VIOLATION: incorrect receipt signing key".into());
    }
    crypto::verify_signature(keys, &sig.key_id, &receipt.signing_bytes()?, &sig.value)
        .map_err(|_| "CONTRACT_RESPONSE_VIOLATION: untrusted receipt")?;
    Ok(
        json!({"result":Value::Object(payload),"classification":receipt.classification,
        "requestDigest":call.request_digest,"receiptVerified":true,
        "operation":call.operation,"resource":call.resource}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use jani_core::types::Classification;
    use serde_json::{json, Value};

    fn signature(secret: u8, bytes: &[u8], key_id: &str) -> Signature {
        let key = SigningKey::from_bytes(&[secret; 32]);
        Signature {
            key_id: key_id.into(),
            value: hex::encode(key.sign(bytes).to_bytes()),
        }
    }

    fn trust(secret: u8, key_id: &str) -> Vec<String> {
        let key = SigningKey::from_bytes(&[secret; 32]);
        vec![format!(
            "{key_id}:{}",
            hex::encode(key.verifying_key().to_bytes())
        )]
    }

    fn sample() -> (McpContract, Delegation) {
        let mut operations = BTreeMap::new();
        operations.insert("organization.news.read".into(), Operation {
            tool:"news_read".into(),mode:Mode::Read,
            required_roles:vec!["employee".into()],
            required_entitlements:vec!["news.read".into()],
            input_schema:json!({"type":"object","properties":{"resource":{"type":"string"},"limit":{"type":"integer"}},"required":["resource"],"additionalProperties":false}),
            max_request_classification:Classification::Internal,
            max_response_classification:Classification::Confidential,
        });
        operations.insert("records.remediation.prepare".into(), Operation {
            tool:"remediation_prepare".into(),mode:Mode::Prepare,
            required_roles:vec!["verifier".into()],
            required_entitlements:vec!["records.propose".into()],
            input_schema:json!({"type":"object","properties":{"resource":{"type":"string"}},"required":["resource"],"additionalProperties":false}),
            max_request_classification:Classification::Restricted,
            max_response_classification:Classification::Restricted,
        });
        operations.insert("records.update".into(), Operation {
            tool:"records_update".into(),mode:Mode::UserCommit,
            required_roles:vec!["admin".into()],
            required_entitlements:vec!["records.update".into()],
            input_schema:json!({"type":"object","properties":{"resource":{"type":"string"}},"required":["resource"],"additionalProperties":false}),
            max_request_classification:Classification::Restricted,
            max_response_classification:Classification::Restricted,
        });
        let mut contract = McpContract {
            api_version: PROTOCOL.into(),
            kind: "McpGovernanceContract".into(),
            server: Server {
                id: "organization-records".into(),
                endpoint: "https://records.example.com/mcp".into(),
                audience: "https://records.example.com/mcp".into(),
                authorization_issuer: "https://auth.example.com".into(),
                receipt_key_id: "mcp-server".into(),
            },
            operations,
            signature: None,
        };
        contract.signature = Some(signature(
            0x11,
            &contract.signing_bytes().unwrap(),
            "contract",
        ));
        let mut grant = Delegation {
            api_version: PROTOCOL.into(),
            kind: "McpDelegation".into(),
            server_id: contract.server.id.clone(),
            audience: contract.server.audience.clone(),
            tenant: "tenant-1".into(),
            initiator: "user-1".into(),
            agent: "jani".into(),
            task_id: "task-1".into(),
            purpose: "DATA_REMEDIATION".into(),
            issued_at: 100,
            expires_at: 300,
            roles: vec!["employee".into(), "verifier".into()],
            entitlements: vec!["news.read".into(), "records.propose".into()],
            resources: vec!["organization:news".into(), "records:case-3".into()],
            operations: vec![
                "organization.news.read".into(),
                "records.remediation.prepare".into(),
            ],
            max_classification: Classification::Restricted,
            signature: None,
        };
        grant.signature = Some(signature(
            0x22,
            &grant.signing_bytes().unwrap(),
            "authorization",
        ));
        (contract, grant)
    }

    fn ctx<'a>(contract_keys: &'a [String], delegation_keys: &'a [String]) -> Context<'a> {
        Context {
            tenant: "tenant-1",
            initiator: "user-1",
            agent: "jani",
            task_id: "task-1",
            purpose: "DATA_REMEDIATION",
            now: 200,
            contract_keys,
            delegation_keys,
        }
    }

    fn resign_contract(contract: &mut McpContract) {
        contract.signature = Some(signature(
            0x11,
            &contract.signing_bytes().unwrap(),
            "contract",
        ));
    }

    fn resign_delegation(grant: &mut Delegation) {
        grant.signature = Some(signature(
            0x22,
            &grant.signing_bytes().unwrap(),
            "authorization",
        ));
    }

    fn read_call(contract: &McpContract, grant: &Delegation) -> AuthorizedCall {
        let c = trust(0x11, "contract");
        let d = trust(0x22, "authorization");
        authorize(
            contract,
            grant,
            &ctx(&c, &d),
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news","limit":5}),
            Classification::Internal,
        )
        .unwrap()
    }

    #[test]
    fn contract_rejects_tool_alias_between_read_and_user_commit() {
        let (mut contract, _) = sample();
        let commit_tool = contract.operations["records.update"].tool.clone();
        contract
            .operations
            .get_mut("organization.news.read")
            .unwrap()
            .tool = commit_tool;
        resign_contract(&mut contract);
        assert!(contract.verify(&trust(0x11, "contract")).is_err());
    }

    #[test]
    fn strict_schema_rejects_untyped_nested_and_malformed_constraints() {
        for schema in [
            json!({}),
            json!({"type":"object","properties":{}}),
            json!({"type":"object","properties":{"nested":{}},"additionalProperties":false}),
            json!({"type":"array"}),
            json!({"type":"string","enum":"not-an-array"}),
            json!({"type":"integer","minimum":"1"}),
            json!({"type":"integer","minimum":10,"maximum":1}),
            json!({"type":"object","properties":{},"additionalProperties":false,"required":["unknown"]}),
        ] {
            assert!(!schema_is_closed(&schema, 0), "{schema}");
        }
        let valid = json!({"type":"object","properties":{"nested":{"type":"array","items":{"type":"object","properties":{"n":{"type":"integer","minimum":1}},"required":["n"],"additionalProperties":false}}},"required":["nested"],"additionalProperties":false});
        assert!(schema_is_closed(&valid, 0));
        assert!(jani_core::schema::validate(&json!({"nested":[{"n":1}]}), &valid).is_ok());
        assert!(
            jani_core::schema::validate(&json!({"nested":[{"n":1,"extra":true}]}), &valid).is_err()
        );
    }

    #[test]
    fn permits_organization_news_only_with_verified_delegation() {
        let (c, d) = sample();
        let call = read_call(&c, &d);
        assert_eq!(call.role, "employee");
        assert_eq!(call.entitlements, vec!["news.read"]);
        assert_eq!(call.resource, "organization:news");
        assert_eq!(call.agent, "jani");
    }

    #[test]
    fn delegation_is_bound_to_the_verified_server_and_audience() {
        let (contract, grant) = sample();
        let keys = trust(0x11, "contract");
        let grant_keys = trust(0x22, "authorization");
        let context = ctx(&keys, &grant_keys);
        grant.verify(&context, &contract.server).unwrap();

        let mut wrong_server = grant.clone();
        wrong_server.server_id = "other-records".into();
        resign_delegation(&mut wrong_server);
        let error = authorize(
            &contract,
            &wrong_server,
            &context,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal,
        )
        .unwrap_err();
        assert!(error.contains("DELEGATION_SERVER_BINDING_MISMATCH"));

        let mut wrong_audience = grant;
        wrong_audience.audience = "https://other.example.com/mcp".into();
        resign_delegation(&mut wrong_audience);
        let error = authorize(
            &contract,
            &wrong_audience,
            &context,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal,
        )
        .unwrap_err();
        assert!(error.contains("DELEGATION_SERVER_BINDING_MISMATCH"));
    }

    #[test]
    fn request_classification_is_limited_and_bound_into_the_digest() {
        let (contract, grant) = sample();
        let keys = trust(0x11, "contract");
        let grant_keys = trust(0x22, "authorization");
        let context = ctx(&keys, &grant_keys);
        let arguments = json!({"resource":"organization:news"});
        let error = authorize(
            &contract,
            &grant,
            &context,
            "organization.news.read",
            "organization:news",
            arguments.clone(),
            Classification::Confidential,
        )
        .unwrap_err();
        assert!(error.contains("DATA_CLASSIFICATION_DENIED"));

        let mut narrow_grant = grant.clone();
        narrow_grant.max_classification = Classification::Internal;
        resign_delegation(&mut narrow_grant);
        let error = authorize(
            &contract,
            &narrow_grant,
            &context,
            "records.remediation.prepare",
            "records:case-3",
            json!({"resource":"records:case-3"}),
            Classification::Confidential,
        )
        .unwrap_err();
        assert!(error.contains("DATA_CLASSIFICATION_DENIED"));

        let mut permissive_contract = contract;
        permissive_contract
            .operations
            .get_mut("organization.news.read")
            .unwrap()
            .max_request_classification = Classification::Secret;
        resign_contract(&mut permissive_contract);
        let mut permissive_grant = grant;
        permissive_grant.max_classification = Classification::Secret;
        resign_delegation(&mut permissive_grant);
        let error = authorize(
            &permissive_contract,
            &permissive_grant,
            &context,
            "organization.news.read",
            "organization:news",
            arguments.clone(),
            Classification::Secret,
        )
        .unwrap_err();
        assert!(error.contains("DATA_CLASSIFICATION_DENIED"));

        let public = authorize(
            &permissive_contract,
            &permissive_grant,
            &context,
            "organization.news.read",
            "organization:news",
            arguments.clone(),
            Classification::Public,
        )
        .unwrap();
        let internal = authorize(
            &permissive_contract,
            &permissive_grant,
            &context,
            "organization.news.read",
            "organization:news",
            arguments,
            Classification::Internal,
        )
        .unwrap();
        assert_eq!(public.request_classification, Classification::Public);
        assert_eq!(internal.request_classification, Classification::Internal);
        assert_ne!(public.request_digest, internal.request_digest);
    }

    #[test]
    fn prohibits_user_only_commit_under_all_grants() {
        let (c, mut d) = sample();
        d.roles.push("admin".into());
        d.entitlements.push("records.update".into());
        d.operations.push("records.update".into());
        d.signature = Some(signature(
            0x22,
            &d.signing_bytes().unwrap(),
            "authorization",
        ));
        let keys = trust(0x11, "contract");
        let grant_keys = trust(0x22, "authorization");
        let result = authorize(
            &c,
            &d,
            &ctx(&keys, &grant_keys),
            "records.update",
            "records:case-3",
            json!({"resource":"records:case-3"}),
            Classification::Internal,
        );
        assert!(result.unwrap_err().contains("USER_COMMIT_REQUIRED"));
    }

    #[test]
    fn denies_forged_expired_scope_missing_role_missing_permission_and_wildcard() {
        let (c, d) = sample();
        let keys = trust(0x11, "contract");
        let grant_keys = trust(0x22, "authorization");
        let context = ctx(&keys, &grant_keys);
        let mut tampered = d.clone();
        tampered.entitlements.push("records.update".into());
        assert!(authorize(
            &c,
            &tampered,
            &context,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal
        )
        .is_err());
        let mut expired = ctx(&keys, &grant_keys);
        expired.now = 301;
        assert!(authorize(
            &c,
            &d,
            &expired,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal
        )
        .is_err());
        let wrong_user = Context {
            initiator: "attacker",
            ..ctx(&keys, &grant_keys)
        };
        assert!(authorize(
            &c,
            &d,
            &wrong_user,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal
        )
        .is_err());
        assert!(authorize(
            &c,
            &d,
            &context,
            "records.remediation.prepare",
            "records:other",
            json!({"resource":"records:other"}),
            Classification::Internal
        )
        .is_err());
        assert!(authorize(
            &c,
            &d,
            &context,
            "unknown.write",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal
        )
        .is_err());
        assert!(authorize(
            &c,
            &d,
            &context,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:other"}),
            Classification::Internal
        )
        .is_err());
        assert!(authorize(
            &c,
            &d,
            &context,
            "organization.news.read",
            "*",
            json!({"resource":"*"}),
            Classification::Internal
        )
        .is_err());

        let mut no_role = d.clone();
        no_role.roles = vec!["reader".into()];
        no_role.signature = Some(signature(
            0x22,
            &no_role.signing_bytes().unwrap(),
            "authorization",
        ));
        assert!(authorize(
            &c,
            &no_role,
            &context,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal
        )
        .unwrap_err()
        .contains("ENTITLEMENT"));

        let mut no_permission = d.clone();
        no_permission.entitlements = vec!["other.read".into()];
        no_permission.signature = Some(signature(
            0x22,
            &no_permission.signing_bytes().unwrap(),
            "authorization",
        ));
        assert!(authorize(
            &c,
            &no_permission,
            &context,
            "organization.news.read",
            "organization:news",
            json!({"resource":"organization:news"}),
            Classification::Internal
        )
        .unwrap_err()
        .contains("PERMISSION_DENIED"));
    }

    fn signed_response(call: &AuthorizedCall, classification: Classification) -> Value {
        let body = json!({"resultType":"complete","content":[{"type":"text","text":"organization news"}],
            "isError":false});
        let mut receipt = ResponseReceipt {
            request_digest: call.request_digest.clone(),
            result_digest: sha256_hex(&crypto::canonical_json(&body).unwrap()),
            tenant: call.tenant.clone(),
            initiator: call.initiator.clone(),
            agent: call.agent.clone(),
            task_id: call.task_id.clone(),
            operation: call.operation.clone(),
            resource: call.resource.clone(),
            purpose: call.purpose.clone(),
            role: call.role.clone(),
            entitlements: call.entitlements.clone(),
            classification,
            filtered: true,
            expires_at: 220,
            signature: None,
        };
        receipt.signature = Some(signature(
            0x33,
            &receipt.signing_bytes().unwrap(),
            "mcp-server",
        ));
        let mut body = body;
        let mut receipt_meta = serde_json::Map::new();
        receipt_meta.insert(RECEIPT_META.into(), json!(receipt));
        body.as_object_mut()
            .unwrap()
            .insert("_meta".into(), Value::Object(receipt_meta));
        json!({"jsonrpc":"2.0","id":"rpc-1","result":body})
    }

    #[test]
    fn verifies_signed_filtered_classified_response_and_denies_tampering() {
        let (c, d) = sample();
        let call = read_call(&c, &d);
        let keys = trust(0x33, "mcp-server");
        let response = signed_response(&call, Classification::Internal);
        let verified = verify_response(&c, &d, &call, &response, &keys, 200).unwrap();
        assert_eq!(verified["receiptVerified"], true);
        assert_eq!(verified["classification"], "INTERNAL");
        let mut tampered = response.clone();
        tampered["result"]["content"][0]["text"] = json!("a different secret");
        assert!(verify_response(&c, &d, &call, &tampered, &keys, 200).is_err());
        let mut unclassified = response.clone();
        unclassified["result"]["_meta"] = json!({});
        assert!(verify_response(&c, &d, &call, &unclassified, &keys, 200).is_err());
        let classified = signed_response(&call, Classification::Restricted);
        assert!(verify_response(&c, &d, &call, &classified, &keys, 200).is_err());
        assert!(verify_response(&c, &d, &call, &response, &keys, 221).is_err());
        assert!(
            verify_response(&c, &d, &call, &response, &trust(0x44, "mcp-server"), 200).is_err()
        );
    }
    #[test]
    fn discovery_filters_grants_policy_resources_and_commit_operations() {
        let (mut contract, mut grant) = sample();
        grant.operations.push("records.update".into());
        grant.roles.push("admin".into());
        grant.entitlements.push("records.update".into());
        grant.resources.push("organization:news".into());
        contract
            .operations
            .get_mut("organization.news.read")
            .unwrap()
            .input_schema["properties"]["resource"]["enum"] =
            json!(["organization:news", "not-delegated"]);
        resign_contract(&mut contract);
        resign_delegation(&mut grant);
        let c = trust(0x11, "contract");
        let d = trust(0x22, "authorization");
        let context = ctx(&c, &d);
        let entries = discover(&contract, &grant, &context, |name, _, resource| {
            name == "organization.news.read" && resource == "organization:news"
        })
        .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].resources, ["organization:news"]);
        assert_eq!(
            entries[0].input_schema["properties"]["resource"]["enum"],
            json!(["organization:news"])
        );
        assert_eq!(entries[0].version, contract.digest().unwrap());
        assert!(!serde_json::to_string(&entries)
            .unwrap()
            .contains("not-delegated"));
        let all = discover(&contract, &grant, &context, |_, _, _| true).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|entry| entry.mode != Mode::UserCommit));
        grant.entitlements.retain(|ent| ent != "news.read");
        resign_delegation(&mut grant);
        assert_eq!(
            discover(&contract, &grant, &context, |_, _, _| true)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn public_agent_discovery_excludes_nonpublic_and_mutating_operations() {
        let (mut contract, mut grant) = sample();
        for spec in contract.operations.values_mut() {
            spec.max_request_classification = Classification::Public;
            spec.max_response_classification = Classification::Public;
        }
        grant.operations.push("records.update".into());
        grant.roles.push("admin".into());
        grant.entitlements.push("records.update".into());
        resign_contract(&mut contract);
        resign_delegation(&mut grant);
        let c = trust(0x11, "contract");
        let d = trust(0x22, "authorization");
        let context = ctx(&c, &d);
        let entries = discover_public_read_agent(&contract, &grant, &context, |name, mode, _| {
            assert_eq!(mode, Mode::Read);
            assert_eq!(name, "organization.news.read");
            true
        })
        .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].operation, "organization.news.read");
        assert!(
            discover_public_read_agent(&contract, &grant, &context, |_, _, _| false)
                .unwrap()
                .is_empty()
        );
        grant.max_classification = Classification::Public;
        resign_delegation(&mut grant);
        for (request, response) in [
            (Classification::Internal, Classification::Public),
            (Classification::Public, Classification::Internal),
        ] {
            let spec = contract
                .operations
                .get_mut("organization.news.read")
                .unwrap();
            spec.max_request_classification = request;
            spec.max_response_classification = response;
            resign_contract(&mut contract);
            assert!(
                discover_public_read_agent(&contract, &grant, &context, |_, _, _| true)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn public_agent_discovery_requires_current_signed_authority() {
        let (mut contract, mut grant) = sample();
        let spec = contract
            .operations
            .get_mut("organization.news.read")
            .unwrap();
        spec.max_request_classification = Classification::Public;
        spec.max_response_classification = Classification::Public;
        resign_contract(&mut contract);
        let c = trust(0x11, "contract");
        let d = trust(0x22, "authorization");
        let mut context = ctx(&c, &d);
        context.now = grant.expires_at;
        assert!(discover_public_read_agent(&contract, &grant, &context, |_, _, _| true).is_err());
        context = ctx(&c, &d);
        grant.resources.push("tampered".into());
        assert!(discover_public_read_agent(&contract, &grant, &context, |_, _, _| true).is_err());
    }

    #[test]
    fn discovery_refuses_expired_foreign_and_tampered_signed_inputs() {
        let (contract, mut grant) = sample();
        let c = trust(0x11, "contract");
        let d = trust(0x22, "authorization");
        let mut context = ctx(&c, &d);
        context.now = grant.expires_at;
        assert!(discover(&contract, &grant, &context, |_, _, _| true).is_err());
        context = ctx(&c, &d);
        context.tenant = "other";
        assert!(discover(&contract, &grant, &context, |_, _, _| true).is_err());
        context = ctx(&c, &d);
        grant.resources.push("tampered".into());
        assert!(discover(&contract, &grant, &context, |_, _, _| true).is_err());
    }
}
