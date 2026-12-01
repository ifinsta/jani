//! Reviewed, reusable mission templates and their deterministic materialization.
//!
//! A mission is not a task. A published template describes what a kind of work may do; it can never
//! be executed directly. Each run materializes a *distinct* [`WorkContract`] bound to one task, one
//! authenticated subject, one tenant and workspace, and one set of validated parameters. The existing
//! restricted MCP profile (public, read-only, exact capabilities, independent acceptance) is reused,
//! not re-implemented: a template that the runtime would refuse is refused at validation.
//!
//! Parameters can only narrow. A `Select` parameter chooses among alternatives the template already
//! declared; a `Limit` parameter lowers a finite ceiling inside a declared range. There is no
//! interpolation of caller text into capabilities, checks or the purpose.
use crate::crypto::canonical_serialize;
use crate::mcp_profile;
use crate::types::{
    sha256_hex, valid_id, AcceptanceCheck, Classification, ContractBudget, ContractMetadata,
    ContractSpec, WorkContract,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const TEMPLATE_API_VERSION: &str = "jani.dev/mission-template/v1";
pub const TEMPLATE_KIND: &str = "MissionTemplate";
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;
const MAX_PARAMETERS: usize = 16;
const MAX_OPTIONS: usize = 16;
const MAX_TOOL_CALLS: u32 = 128;
const MAX_DEADLINE_SECONDS: u64 = 86_400;
const TEMPLATE_DOMAIN: &[u8] = b"jani.mission-template/v1\0";
const INPUT_DOMAIN: &[u8] = b"jani.mission-input/v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateMetadata {
    pub tenant: String,
    pub department: String,
    pub mission: String,
    pub owner: String,
    pub revision: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Condition {
    pub parameter: String,
    pub equals: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateCapability {
    pub capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Condition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateCheck {
    pub check: AcceptanceCheck,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Condition>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitTarget {
    MaxToolCalls,
    DeadlineSeconds,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type", deny_unknown_fields)]
pub enum ParameterKind {
    /// One of a fixed set of values the template already declared.
    Select { options: Vec<String> },
    /// An integer that lowers a ceiling; `max` may not exceed the template's own ceiling.
    #[serde(rename_all = "camelCase")]
    Limit {
        target: LimitTarget,
        min: u64,
        max: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Parameter {
    pub name: String,
    pub kind: ParameterKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateBudget {
    pub max_tool_calls: u32,
    pub deadline_seconds: u64,
}

/// Digests of the policy, restricted-MCP contract and delegation the template was reviewed against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Dependencies {
    pub policy_digest: String,
    pub mcp_contract_digest: String,
    pub delegation_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateSpec {
    pub purpose: String,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    pub capabilities: Vec<TemplateCapability>,
    pub acceptance_checks: Vec<TemplateCheck>,
    pub classifications: Vec<Classification>,
    pub budget: TemplateBudget,
    pub dependencies: Dependencies,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MissionTemplate {
    pub api_version: String,
    pub kind: String,
    pub metadata: TemplateMetadata,
    pub spec: TemplateSpec,
}

/// Everything about one invocation that the server, not the caller, decides or has verified.
pub struct RunRequest<'a> {
    pub tenant: &'a str,
    pub principal: &'a str,
    pub task_id: &'a str,
    pub workspace: &'a str,
    pub parameters: &'a BTreeMap<String, Value>,
}

#[derive(Clone, Debug)]
pub struct Materialized {
    pub contract: WorkContract,
    pub template_digest: String,
    pub input_digest: String,
    /// Identical to the digest the existing restricted MCP flow pins for a work contract.
    pub contract_digest: String,
}

fn digest_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn domain_digest(domain: &[u8], canonical: &[u8]) -> String {
    let mut bytes = domain.to_vec();
    bytes.extend_from_slice(canonical);
    sha256_hex(&bytes)
}

fn nesting_ok(bytes: &[u8], limit: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in bytes {
        if in_string {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > limit {
                    return false;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

impl MissionTemplate {
    /// Authoring path: parses ordinary JSON (any key order or whitespace), validates it, and leaves
    /// the caller to store [`Self::canonical_bytes`]. Unknown and duplicate fields are refused.
    pub fn from_authoring_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > MAX_TEMPLATE_BYTES || !nesting_ok(bytes, 12) {
            return Err("MISSION_TEMPLATE_SIZE_OR_DEPTH".into());
        }
        let template: Self =
            serde_json::from_slice(bytes).map_err(|_| "MISSION_TEMPLATE_INVALID")?;
        template.validate()?;
        Ok(template)
    }

    /// Strict parse of already-canonical bytes. Bytes that are not exactly their own canonical form
    /// (extra whitespace, reordered or duplicate keys) are refused, so one template has one digest.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > MAX_TEMPLATE_BYTES || !nesting_ok(bytes, 12) {
            return Err("MISSION_TEMPLATE_SIZE_OR_DEPTH".into());
        }
        let template: Self =
            serde_json::from_slice(bytes).map_err(|_| "MISSION_TEMPLATE_INVALID")?;
        if template.canonical_bytes()? != bytes {
            return Err("MISSION_TEMPLATE_NOT_CANONICAL".into());
        }
        template.validate()?;
        Ok(template)
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        canonical_serialize(self)
    }

    /// Domain-separated, so a template digest can never equal a contract or grant digest.
    pub fn digest(&self) -> Result<String, String> {
        Ok(domain_digest(TEMPLATE_DOMAIN, &self.canonical_bytes()?))
    }

    pub fn digest_of_canonical(bytes: &[u8]) -> String {
        domain_digest(TEMPLATE_DOMAIN, bytes)
    }

    pub fn validate(&self) -> Result<(), String> {
        let m = &self.metadata;
        let s = &self.spec;
        if self.api_version != TEMPLATE_API_VERSION || self.kind != TEMPLATE_KIND {
            return Err("MISSION_TEMPLATE_VERSION_UNSUPPORTED".into());
        }
        if [&m.tenant, &m.department, &m.mission, &m.owner, &s.purpose]
            .iter()
            .any(|v| !valid_id(v, 128))
            || m.revision == 0
        {
            return Err("MISSION_TEMPLATE_IDENTITY_INVALID".into());
        }
        // Only public, read-only material is supported by the current restricted profile.
        if s.classifications != [Classification::Public] {
            return Err("MISSION_TEMPLATE_CLASSIFICATION_UNSUPPORTED".into());
        }
        let d = &s.dependencies;
        if ![
            &d.policy_digest,
            &d.mcp_contract_digest,
            &d.delegation_digest,
        ]
        .iter()
        .all(|v| digest_ok(v))
        {
            return Err("MISSION_TEMPLATE_DEPENDENCY_DIGEST_INVALID".into());
        }
        let b = &s.budget;
        if !(1..=MAX_TOOL_CALLS).contains(&b.max_tool_calls)
            || !(1..=MAX_DEADLINE_SECONDS).contains(&b.deadline_seconds)
        {
            return Err("MISSION_TEMPLATE_BUDGET_UNBOUNDED".into());
        }
        let options = self.validate_parameters()?;
        let condition_ok = |when: &Option<Condition>| match when {
            None => true,
            Some(c) => options
                .get(c.parameter.as_str())
                .is_some_and(|set| set.contains(c.equals.as_str())),
        };
        if !s.capabilities.iter().all(|c| condition_ok(&c.when))
            || !s.acceptance_checks.iter().all(|c| condition_ok(&c.when))
        {
            return Err("MISSION_TEMPLATE_CONDITION_UNDECLARED".into());
        }
        // Every selectable combination must itself be a supported scope. Selects are few and small, so
        // each combination is materialized and checked rather than reasoning about subsets.
        for choice in self.combinations(&options) {
            let caps = self.select_capabilities(&choice);
            let checks = self.select_checks(&choice);
            mcp_profile::validate_scope(&caps, &checks).map_err(String::from)?;
        }
        Ok(())
    }

    /// Select parameters and their option sets; limits are checked against the ceiling here.
    fn validate_parameters(&self) -> Result<BTreeMap<&str, BTreeSet<&str>>, String> {
        let s = &self.spec;
        if s.parameters.len() > MAX_PARAMETERS {
            return Err("MISSION_TEMPLATE_PARAMETERS_UNBOUNDED".into());
        }
        let mut names = BTreeSet::new();
        let mut selects = BTreeMap::new();
        let mut limits = BTreeSet::new();
        for p in &s.parameters {
            if !valid_id(&p.name, 32) || !names.insert(p.name.as_str()) {
                return Err("MISSION_TEMPLATE_PARAMETER_INVALID".into());
            }
            match &p.kind {
                ParameterKind::Select { options } => {
                    let set: BTreeSet<&str> = options.iter().map(String::as_str).collect();
                    if options.is_empty()
                        || options.len() > MAX_OPTIONS
                        || set.len() != options.len()
                        || options.iter().any(|o| !valid_id(o, 64))
                    {
                        return Err("MISSION_TEMPLATE_PARAMETER_INVALID".into());
                    }
                    selects.insert(p.name.as_str(), set);
                }
                ParameterKind::Limit { target, min, max } => {
                    let ceiling = match target {
                        LimitTarget::MaxToolCalls => u64::from(s.budget.max_tool_calls),
                        LimitTarget::DeadlineSeconds => s.budget.deadline_seconds,
                    };
                    // One limit per target, a positive floor, and never above the declared ceiling.
                    if *min == 0 || min > max || *max > ceiling || !limits.insert(*target as u8) {
                        return Err("MISSION_TEMPLATE_LIMIT_EXPANDS_SCOPE".into());
                    }
                }
            }
        }
        Ok(selects)
    }

    fn combinations<'a>(
        &'a self,
        options: &BTreeMap<&'a str, BTreeSet<&'a str>>,
    ) -> Vec<BTreeMap<&'a str, &'a str>> {
        let mut all = vec![BTreeMap::new()];
        for (name, set) in options {
            let mut next = Vec::new();
            for partial in &all {
                for option in set {
                    let mut extended = partial.clone();
                    extended.insert(*name, *option);
                    next.push(extended);
                }
            }
            all = next;
            if all.len() > 4096 {
                break;
            }
        }
        all
    }

    fn matches(when: &Option<Condition>, choice: &BTreeMap<&str, &str>) -> bool {
        when.as_ref()
            .is_none_or(|c| choice.get(c.parameter.as_str()) == Some(&c.equals.as_str()))
    }

    fn select_capabilities(&self, choice: &BTreeMap<&str, &str>) -> Vec<String> {
        self.spec
            .capabilities
            .iter()
            .filter(|c| Self::matches(&c.when, choice))
            .map(|c| c.capability.clone())
            .collect()
    }

    fn select_checks(&self, choice: &BTreeMap<&str, &str>) -> Vec<AcceptanceCheck> {
        self.spec
            .acceptance_checks
            .iter()
            .filter(|c| Self::matches(&c.when, choice))
            .map(|c| c.check.clone())
            .collect()
    }

    /// Deterministic: the same template, request and parameters always give byte-identical results.
    pub fn materialize(&self, request: &RunRequest<'_>) -> Result<Materialized, String> {
        self.validate()?;
        let m = &self.metadata;
        let s = &self.spec;
        if request.tenant != m.tenant {
            return Err("MISSION_RUN_TENANT_MISMATCH".into());
        }
        if !valid_id(request.principal, 128)
            || !valid_id(request.task_id, 128)
            || request.workspace.is_empty()
            || request.workspace.len() > 4096
            || request.workspace.chars().any(char::is_control)
        {
            return Err("MISSION_RUN_CONTEXT_INVALID".into());
        }
        let declared: BTreeSet<&str> = s.parameters.iter().map(|p| p.name.as_str()).collect();
        if request.parameters.len() > MAX_PARAMETERS
            || request
                .parameters
                .keys()
                .any(|k| !declared.contains(k.as_str()))
        {
            return Err("MISSION_RUN_PARAMETER_UNDECLARED".into());
        }
        let mut choice = BTreeMap::new();
        let mut budget = ContractBudget {
            max_usd: None,
            max_tool_calls: Some(s.budget.max_tool_calls),
            deadline_seconds: Some(s.budget.deadline_seconds),
        };
        for p in &s.parameters {
            let supplied = request
                .parameters
                .get(&p.name)
                .ok_or("MISSION_RUN_PARAMETER_MISSING")?;
            match &p.kind {
                ParameterKind::Select { options } => {
                    let value = supplied
                        .as_str()
                        .filter(|v| options.iter().any(|o| o == v))
                        .ok_or("MISSION_RUN_PARAMETER_INVALID")?;
                    choice.insert(p.name.as_str(), value);
                }
                ParameterKind::Limit { target, min, max } => {
                    let value = supplied
                        .as_u64()
                        .filter(|v| (*min..=*max).contains(v))
                        .ok_or("MISSION_RUN_PARAMETER_INVALID")?;
                    match target {
                        LimitTarget::MaxToolCalls => {
                            budget.max_tool_calls = Some(
                                u32::try_from(value)
                                    .map_err(|_| "MISSION_RUN_PARAMETER_INVALID")?,
                            )
                        }
                        LimitTarget::DeadlineSeconds => budget.deadline_seconds = Some(value),
                    }
                }
            }
        }
        let capabilities = self.select_capabilities(&choice);
        let acceptance_checks = self.select_checks(&choice);
        mcp_profile::validate_scope(&capabilities, &acceptance_checks).map_err(String::from)?;
        let contract = WorkContract {
            api_version: "jani.dev/v1alpha1".into(),
            kind: "WorkContract".into(),
            metadata: ContractMetadata {
                task_id: request.task_id.into(),
                tenant: m.tenant.clone(),
                principal: request.principal.into(),
                workspace: request.workspace.into(),
            },
            spec: ContractSpec {
                purpose: s.purpose.clone(),
                capabilities,
                write_paths: Vec::new(),
                sandbox_profile: None,
                data_classification: Some(Classification::Public),
                budget,
                acceptance: Vec::new(),
                acceptance_checks,
            },
        };
        let input = serde_json::json!({
            "tenant": request.tenant,
            "principal": request.principal,
            "taskId": request.task_id,
            "workspace": request.workspace,
            "parameters": request.parameters,
        });
        Ok(Materialized {
            contract_digest: sha256_hex(&canonical_serialize(&contract)?),
            input_digest: domain_digest(INPUT_DOMAIN, &canonical_serialize(&input)?),
            template_digest: self.digest()?,
            contract,
        })
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use serde_json::json;

    pub fn digest(c: char) -> String {
        c.to_string().repeat(64)
    }

    pub fn check(id: &str, action: &str, resource: &str) -> AcceptanceCheck {
        AcceptanceCheck {
            id: id.into(),
            kind: "mcp_verified_read".into(),
            argv: vec![],
            path: Some(resource.into()),
            pattern: Some(action.into()),
            limit: None,
            timeout_secs: None,
        }
    }

    /// One source always, a second only when the caller selects `both`.
    pub fn template() -> MissionTemplate {
        MissionTemplate {
            api_version: TEMPLATE_API_VERSION.into(),
            kind: TEMPLATE_KIND.into(),
            metadata: TemplateMetadata {
                tenant: "acme".into(),
                department: "research".into(),
                mission: "news-brief".into(),
                owner: digest('a'),
                revision: 1,
            },
            spec: TemplateSpec {
                purpose: "news-brief".into(),
                parameters: vec![
                    Parameter {
                        name: "sources".into(),
                        kind: ParameterKind::Select {
                            options: vec!["one".into(), "both".into()],
                        },
                    },
                    Parameter {
                        name: "calls".into(),
                        kind: ParameterKind::Limit {
                            target: LimitTarget::MaxToolCalls,
                            min: 1,
                            max: 8,
                        },
                    },
                ],
                capabilities: vec![
                    TemplateCapability {
                        capability: "mcp.news.read:mcp:source:news".into(),
                        when: None,
                    },
                    TemplateCapability {
                        capability: "mcp.wire.read:mcp:source:wire".into(),
                        when: Some(Condition {
                            parameter: "sources".into(),
                            equals: "both".into(),
                        }),
                    },
                ],
                acceptance_checks: vec![
                    TemplateCheck {
                        check: check("news", "mcp.news.read", "mcp:source:news"),
                        when: None,
                    },
                    TemplateCheck {
                        check: check("wire", "mcp.wire.read", "mcp:source:wire"),
                        when: Some(Condition {
                            parameter: "sources".into(),
                            equals: "both".into(),
                        }),
                    },
                ],
                classifications: vec![Classification::Public],
                budget: TemplateBudget {
                    max_tool_calls: 8,
                    deadline_seconds: 600,
                },
                dependencies: Dependencies {
                    policy_digest: digest('1'),
                    mcp_contract_digest: digest('2'),
                    delegation_digest: digest('3'),
                },
            },
        }
    }

    pub fn params(sources: &str, calls: u64) -> BTreeMap<String, Value> {
        BTreeMap::from([
            ("sources".to_string(), json!(sources)),
            ("calls".to_string(), json!(calls)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use serde_json::json;

    fn request<'a>(
        task: &'a str,
        who: &'a str,
        parameters: &'a BTreeMap<String, Value>,
    ) -> RunRequest<'a> {
        RunRequest {
            tenant: "acme",
            principal: who,
            task_id: task,
            workspace: "/work/acme",
            parameters,
        }
    }

    #[test]
    fn canonical_round_trip_has_one_digest() {
        let t = template();
        let bytes = t.canonical_bytes().unwrap();
        let parsed = MissionTemplate::parse_canonical(&bytes).unwrap();
        assert_eq!(parsed, t);
        assert_eq!(
            parsed.digest().unwrap(),
            MissionTemplate::digest_of_canonical(&bytes)
        );
        // A template digest is domain separated from a contract digest.
        assert_ne!(parsed.digest().unwrap(), sha256_hex(&bytes));
    }

    #[test]
    fn non_canonical_or_duplicate_key_bytes_are_refused() {
        let t = template();
        let canonical = String::from_utf8(t.canonical_bytes().unwrap()).unwrap();
        for bad in [
            format!(" {canonical}"),
            canonical.replacen(
                "\"kind\":\"MissionTemplate\",",
                "\"kind\":\"X\",\"kind\":\"MissionTemplate\",",
                1,
            ),
            canonical.replace(":", " :"),
        ] {
            assert!(MissionTemplate::parse_canonical(bad.as_bytes()).is_err());
        }
        assert!(MissionTemplate::parse_canonical(b"").is_err());
        assert!(MissionTemplate::parse_canonical(&vec![b' '; MAX_TEMPLATE_BYTES + 1]).is_err());
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        assert_eq!(
            MissionTemplate::parse_canonical(deep.as_bytes()).unwrap_err(),
            "MISSION_TEMPLATE_SIZE_OR_DEPTH"
        );
        let mut value = serde_json::to_value(&t).unwrap();
        value["spec"]["surprise"] = json!(true);
        assert!(MissionTemplate::parse_canonical(&canonical_serialize(&value).unwrap()).is_err());
    }

    #[test]
    fn authoring_json_normalizes_to_one_canonical_form() {
        let t = template();
        let pretty = serde_json::to_vec_pretty(&t).unwrap();
        let authored = MissionTemplate::from_authoring_json(&pretty).unwrap();
        assert_eq!(authored.digest().unwrap(), t.digest().unwrap());
        // A duplicate or unknown field is refused even before canonicalization.
        let text = String::from_utf8(pretty).unwrap();
        let duplicated =
            text.replacen("\"kind\":", "\"kind\": \"MissionTemplate\",\n \"kind\":", 1);
        assert!(MissionTemplate::from_authoring_json(duplicated.as_bytes()).is_err());
        assert!(MissionTemplate::from_authoring_json(b"{}").is_err());
        assert!(MissionTemplate::from_authoring_json(&[b'['; 40]).is_err());
    }

    #[test]
    fn two_runs_of_one_template_give_distinct_task_bound_contracts() {
        let t = template();
        let p = params("both", 4);
        let a = t.materialize(&request("task-1", "alice", &p)).unwrap();
        let b = t.materialize(&request("task-2", "alice", &p)).unwrap();
        let c = t.materialize(&request("task-1", "bob", &p)).unwrap();
        assert_eq!(a.template_digest, b.template_digest);
        assert_ne!(a.contract_digest, b.contract_digest);
        assert_ne!(a.contract_digest, c.contract_digest);
        assert_ne!(a.input_digest, b.input_digest);
        assert_ne!(a.input_digest, c.input_digest);
        assert_eq!(a.contract.metadata.task_id, "task-1");
        assert_eq!(a.contract.metadata.principal, "alice");
        assert_eq!(a.contract.spec.budget.max_tool_calls, Some(4));
        // The materialized digest is the one the existing restricted-MCP flow pins.
        assert_eq!(
            a.contract_digest,
            sha256_hex(&canonical_serialize(&a.contract).unwrap())
        );
        // Deterministic: same inputs, byte-identical output.
        let again = t.materialize(&request("task-1", "alice", &p)).unwrap();
        assert_eq!(again.contract_digest, a.contract_digest);
        assert_eq!(again.input_digest, a.input_digest);
    }

    #[test]
    fn parameters_only_narrow_scope() {
        let t = template();
        let one = t
            .materialize(&request("task-1", "alice", &params("one", 8)))
            .unwrap();
        let both = t
            .materialize(&request("task-1", "alice", &params("both", 8)))
            .unwrap();
        assert_eq!(one.contract.spec.capabilities.len(), 1);
        assert_eq!(both.contract.spec.capabilities.len(), 2);
        assert!(one.contract.spec.capabilities.iter().all(|c| both
            .contract
            .spec
            .capabilities
            .contains(c)));
        assert!(one.contract.spec.budget.max_tool_calls <= Some(8));
        assert!(one.contract.spec.write_paths.is_empty());
        assert_eq!(
            one.contract.spec.data_classification,
            Some(Classification::Public)
        );
    }

    #[test]
    fn bad_parameters_tenant_and_context_are_refused() {
        let t = template();
        let ok = params("both", 4);
        let mut extra = ok.clone();
        extra.insert("sneak".into(), json!("x"));
        let mut missing = ok.clone();
        missing.remove("calls");
        let cases: Vec<(&str, BTreeMap<String, Value>)> = vec![
            ("undeclared parameter", extra),
            ("missing parameter", missing),
            ("option not declared", params("all", 4)),
            ("limit above ceiling", params("one", 9)),
            ("limit below floor", params("one", 0)),
            ("limit overflows u32", params("one", u64::MAX)),
            (
                "wrong type",
                BTreeMap::from([
                    ("sources".to_string(), json!(["both"])),
                    ("calls".to_string(), json!(4)),
                ]),
            ),
            (
                "negative limit",
                BTreeMap::from([
                    ("sources".to_string(), json!("one")),
                    ("calls".to_string(), json!(-1)),
                ]),
            ),
            (
                "fractional limit",
                BTreeMap::from([
                    ("sources".to_string(), json!("one")),
                    ("calls".to_string(), json!(2.5)),
                ]),
            ),
        ];
        for (name, p) in cases {
            assert!(
                t.materialize(&request("task-1", "alice", &p)).is_err(),
                "{name}"
            );
        }
        let mut foreign = request("task-1", "alice", &ok);
        foreign.tenant = "other";
        assert_eq!(
            t.materialize(&foreign).unwrap_err(),
            "MISSION_RUN_TENANT_MISMATCH"
        );
        for (task, who, workspace) in [
            ("", "alice", "/w"),
            ("task 1", "alice", "/w"),
            ("task-1", "", "/w"),
            ("task-1", "al/ice", "/w"),
            ("task-1", "alice", ""),
            ("task-1", "alice", "/w\n"),
        ] {
            let mut r = request(task, who, &ok);
            r.workspace = workspace;
            assert!(t.materialize(&r).is_err(), "{task}/{who}/{workspace:?}");
        }
    }

    #[test]
    fn unsupported_templates_are_refused_at_validation() {
        type Mutation = fn(&mut MissionTemplate);
        let mutations: Vec<(&str, Mutation)> = vec![
            ("wrong api version", |t| {
                t.api_version = "jani.dev/v1alpha1".into()
            }),
            ("wrong kind", |t| t.kind = "WorkContract".into()),
            ("zero revision", |t| t.metadata.revision = 0),
            ("bad tenant", |t| t.metadata.tenant = "a b".into()),
            ("confidential data", |t| {
                t.spec.classifications = vec![Classification::Confidential]
            }),
            ("no classification", |t| t.spec.classifications = vec![]),
            ("two classifications", |t| {
                t.spec.classifications = vec![Classification::Public, Classification::Internal]
            }),
            ("zero calls", |t| t.spec.budget.max_tool_calls = 0),
            ("too many calls", |t| t.spec.budget.max_tool_calls = 129),
            ("zero deadline", |t| t.spec.budget.deadline_seconds = 0),
            ("deadline over a day", |t| {
                t.spec.budget.deadline_seconds = 86_401
            }),
            ("short digest", |t| {
                t.spec.dependencies.policy_digest = "abc".into()
            }),
            ("upper-case digest", |t| {
                t.spec.dependencies.mcp_contract_digest = "A".repeat(64)
            }),
            ("wildcard capability", |t| {
                t.spec.capabilities[0].capability = "mcp.news.*:mcp:source:news".into()
            }),
            ("non-mcp capability", |t| {
                t.spec.capabilities[0].capability = "fs.write:repo".into()
            }),
            ("duplicate capability", |t| {
                t.spec.capabilities[1].capability = t.spec.capabilities[0].capability.clone();
                t.spec.capabilities[1].when = None
            }),
            ("check without capability", |t| {
                t.spec.acceptance_checks[0].check.pattern = Some("mcp.other.read".into())
            }),
            ("check runs a command", |t| {
                t.spec.acceptance_checks[0].check.argv = vec!["rm".into()]
            }),
            ("no checks", |t| t.spec.acceptance_checks.clear()),
            ("condition on undeclared parameter", |t| {
                t.spec.capabilities[1].when = Some(Condition {
                    parameter: "nope".into(),
                    equals: "both".into(),
                })
            }),
            ("condition on undeclared option", |t| {
                t.spec.capabilities[1].when = Some(Condition {
                    parameter: "sources".into(),
                    equals: "three".into(),
                })
            }),
            ("limit above ceiling", |t| {
                t.spec.parameters[1].kind = ParameterKind::Limit {
                    target: LimitTarget::MaxToolCalls,
                    min: 1,
                    max: 9,
                }
            }),
            ("limit with zero floor", |t| {
                t.spec.parameters[1].kind = ParameterKind::Limit {
                    target: LimitTarget::MaxToolCalls,
                    min: 0,
                    max: 4,
                }
            }),
            ("duplicate parameter name", |t| {
                t.spec.parameters[1].name = "sources".into()
            }),
            ("empty select", |t| {
                t.spec.parameters[0].kind = ParameterKind::Select { options: vec![] }
            }),
            ("duplicate option", |t| {
                t.spec.parameters[0].kind = ParameterKind::Select {
                    options: vec!["one".into(), "one".into()],
                }
            }),
            ("a selection can leave no capability", |t| {
                t.spec.capabilities[0].when = Some(Condition {
                    parameter: "sources".into(),
                    equals: "both".into(),
                })
            }),
        ];
        for (name, mutate) in mutations {
            let mut t = template();
            mutate(&mut t);
            let err = t.validate().expect_err(name);
            assert!(
                err.starts_with("MISSION_TEMPLATE_") || err.starts_with("MCP_WORK_"),
                "{name}: {err}"
            );
        }
        template().validate().unwrap();
    }

    #[test]
    fn mutating_any_reviewed_field_changes_the_digest() {
        let base = template().digest().unwrap();
        let mutations: Vec<fn(&mut MissionTemplate)> = vec![
            |t| t.metadata.revision = 2,
            |t| t.metadata.owner = "b".repeat(64),
            |t| t.metadata.mission = "other".into(),
            |t| t.spec.purpose = "other".into(),
            |t| t.spec.budget.deadline_seconds = 601,
            |t| t.spec.dependencies.policy_digest = "9".repeat(64),
            |t| t.spec.capabilities[0].capability = "mcp.news.read:mcp:source:other".into(),
        ];
        for mutate in mutations {
            let mut t = template();
            mutate(&mut t);
            assert_ne!(t.digest().unwrap(), base);
        }
    }

    #[test]
    fn restricted_profile_still_refuses_what_the_runtime_refuses() {
        // The shared profile is the same code the pinned contract uses; spot-check its boundaries.
        let cap = |s: &str| vec![s.to_string()];
        let chk = |a: &str, r: &str| vec![check("c", a, r)];
        use mcp_profile::validate_scope as v;
        assert!(v(&cap("mcp.a.read:mcp:s"), &chk("mcp.a.read", "mcp:s")).is_ok());
        assert!(v(&[], &chk("mcp.a.read", "mcp:s")).is_err());
        assert!(v(&cap("mcp.a.read:mcp:s"), &[]).is_err());
        assert!(v(&cap("mcp.a.read:mcp:s?"), &chk("mcp.a.read", "mcp:s?")).is_err());
        assert!(v(
            &cap("mcp.tools.list:mcp:s"),
            &chk("mcp.tools.list", "mcp:s")
        )
        .is_err());
        assert!(v(&cap("mcp.a.read:mcp:s"), &chk("mcp.a.read", "file:s")).is_err());
    }

    /// Systematic negative controls. Every leaf of a valid template is mutated several ways; each
    /// distinct mutated document must be refused, or, if it is a legitimate different template,
    /// accepted with a *different* digest and still inside the restricted profile. The only thing
    /// allowed to share the original's digest is the very same template spelled differently. When `JANI_EVIDENCE_DIR` is set the case list is written
    /// there with precondition, action, expected and observed outcome for each case.
    #[test]
    fn mutation_sweep_of_every_leaf_never_aliases_or_widens() {
        fn leaves(v: &Value, path: String, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => m
                    .iter()
                    .for_each(|(k, c)| leaves(c, format!("{path}/{k}"), out)),
                Value::Array(a) => a
                    .iter()
                    .enumerate()
                    .for_each(|(i, c)| leaves(c, format!("{path}/{i}"), out)),
                _ => out.push(path),
            }
        }
        fn objects(v: &Value, path: String, out: &mut Vec<String>) {
            match v {
                Value::Object(m) => {
                    out.push(path.clone());
                    m.iter()
                        .for_each(|(k, c)| objects(c, format!("{path}/{k}"), out));
                }
                Value::Array(a) => a
                    .iter()
                    .enumerate()
                    .for_each(|(i, c)| objects(c, format!("{path}/{i}"), out)),
                _ => {}
            }
        }
        fn remove(v: &mut Value, path: &str) {
            let (parent, last) = path.rsplit_once('/').unwrap();
            match v.pointer_mut(parent).unwrap() {
                Value::Object(m) => {
                    m.remove(last);
                }
                Value::Array(a) => {
                    a.remove(last.parse::<usize>().unwrap());
                }
                _ => unreachable!(),
            }
        }
        let base_value = serde_json::to_value(template()).unwrap();
        let base_digest = template().digest().unwrap();
        let mut paths = Vec::new();
        leaves(&base_value, String::new(), &mut paths);
        let mut containers = Vec::new();
        objects(&base_value, String::new(), &mut containers);

        let mut cases: Vec<(String, String, Value)> = Vec::new();
        for path in &paths {
            let original = base_value.pointer(path).unwrap();
            let mut push = |op: &str, value: Option<Value>| {
                let mut doc = base_value.clone();
                match value {
                    Some(v) => *doc.pointer_mut(path).unwrap() = v,
                    None => remove(&mut doc, path),
                }
                if doc != base_value {
                    cases.push((path.clone(), op.to_string(), doc));
                }
            };
            push("remove", None);
            push("null", Some(Value::Null));
            push("array", Some(json!([original.clone()])));
            push("object", Some(json!({"x": original.clone()})));
            match original {
                Value::String(_) => {
                    for (op, v) in [
                        ("empty", ""),
                        ("control", "a\nb"),
                        ("wildcard", "*"),
                        ("traversal", "../x"),
                        ("space", "a b"),
                    ] {
                        push(op, Some(json!(v)));
                    }
                    push("long", Some(json!("x".repeat(600))));
                    push("number", Some(json!(1)));
                }
                Value::Number(_) => {
                    for (op, v) in [
                        ("zero", json!(0)),
                        ("negative", json!(-1)),
                        ("max", json!(u64::MAX)),
                        ("fraction", json!(1.5)),
                    ] {
                        push(op, Some(v));
                    }
                    push("string", Some(json!("1")));
                }
                _ => push("flip", Some(json!("true"))),
            }
        }
        for path in &containers {
            let mut doc = base_value.clone();
            doc.pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("injected".into(), json!(true));
            cases.push((path.clone(), "unknown-field".into(), doc));
        }
        for path in [
            "/spec/capabilities",
            "/spec/acceptanceChecks",
            "/spec/parameters",
            "/spec/classifications",
        ] {
            let mut doc = base_value.clone();
            let item = doc.pointer(path).unwrap()[0].clone();
            doc.pointer_mut(path)
                .unwrap()
                .as_array_mut()
                .unwrap()
                .push(item);
            cases.push((path.into(), "duplicate-element".into(), doc));
        }
        // Distinct mutated documents only; a repeated document is not a new case.
        let mut seen = BTreeSet::new();
        cases.retain(|(_, _, doc)| seen.insert(serde_json::to_string(doc).unwrap()));

        let (mut refused, mut different, mut equivalent) = (0usize, 0usize, 0usize);
        let mut evidence = Vec::new();
        for (path, op, doc) in &cases {
            let bytes = serde_json::to_vec(doc).unwrap();
            let observed = match MissionTemplate::from_authoring_json(&bytes) {
                Err(code) => {
                    refused += 1;
                    json!({"outcome": "refused", "code": code})
                }
                Ok(t) => {
                    let digest = t.digest().unwrap();
                    if digest == base_digest {
                        // Only a different spelling of the very same template (an omitted default field)
                        // may share its digest; anything else would be an alias with different meaning.
                        assert_eq!(
                            t,
                            template(),
                            "{path} {op}: same digest, different template"
                        );
                        equivalent += 1;
                        json!({"outcome": "accepted-equivalent-representation", "digest": digest})
                    } else {
                        // Still inside the restricted profile, whatever was changed.
                        assert_eq!(
                            t.spec.classifications,
                            [Classification::Public],
                            "{path} {op}"
                        );
                        t.validate().unwrap();
                        different += 1;
                        json!({"outcome": "accepted-as-different-template", "digest": digest})
                    }
                }
            };
            evidence.push(json!({
                "precondition": "valid reviewed template, revision 1",
                "action": format!("{op} at {}", if path.is_empty() { "/" } else { path }),
                "expected": "refused; or accepted as the same template (default spelling) or as a different digest inside the restricted profile",
                "observed": observed,
            }));
        }
        assert!(cases.len() >= 300, "only {} distinct cases", cases.len());
        assert!(
            refused > cases.len() / 2,
            "refused {refused} of {}",
            cases.len()
        );
        if let Ok(dir) = std::env::var("JANI_EVIDENCE_DIR") {
            let report = json!({"suite": "mission-template-mutation-sweep", "cases": cases.len(),
                "refused": refused, "acceptedDifferent": different, "acceptedEquivalent": equivalent, "records": evidence});
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                format!("{dir}/mission-template-sweep.json"),
                serde_json::to_vec_pretty(&report).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn materialization_matrix_is_deterministic_and_never_widens() {
        let t = template();
        let mut distinct = BTreeSet::new();
        let mut runs = 0usize;
        let base_caps: BTreeSet<String> = t
            .spec
            .capabilities
            .iter()
            .map(|c| c.capability.clone())
            .collect();
        for sources in ["one", "both"] {
            for calls in [1u64, 4, 8] {
                for task in ["task-1", "task-2"] {
                    for who in ["alice", "bob"] {
                        for workspace in ["/w/a", "/w/b"] {
                            let p = params(sources, calls);
                            let m = t
                                .materialize(&RunRequest {
                                    tenant: "acme",
                                    principal: who,
                                    task_id: task,
                                    workspace,
                                    parameters: &p,
                                })
                                .unwrap();
                            let again = t
                                .materialize(&RunRequest {
                                    tenant: "acme",
                                    principal: who,
                                    task_id: task,
                                    workspace,
                                    parameters: &p,
                                })
                                .unwrap();
                            assert_eq!(m.contract_digest, again.contract_digest);
                            // Never wider than the reviewed template.
                            let caps: BTreeSet<String> =
                                m.contract.spec.capabilities.iter().cloned().collect();
                            assert!(caps.is_subset(&base_caps));
                            assert!(
                                m.contract.spec.budget.max_tool_calls
                                    <= Some(t.spec.budget.max_tool_calls)
                            );
                            assert!(
                                m.contract.spec.write_paths.is_empty()
                                    && m.contract.spec.acceptance.is_empty()
                            );
                            assert!(
                                distinct.insert(m.contract_digest.clone()),
                                "contract digest collision"
                            );
                            runs += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(runs, 48);
        assert_eq!(distinct.len(), 48);
    }
}
