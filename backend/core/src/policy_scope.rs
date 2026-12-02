//! Policy per organisation and department: signed bundles chosen by scope, never widened by a child.
//!
//! A catalog holds verified [`PolicyBundle`]s. A bundle with no `metadata.department` governs its
//! whole tenant; one with a department governs only that department and must be *at least as strict*
//! as its tenant's bundle on every dimension [`narrows`] knows about. Resolution is explicit:
//!
//! * the department bundle if there is one, otherwise the tenant bundle, otherwise an error. There is
//!   no fallback to an unscoped, local or permissive policy, and no scope ever borrows a sibling's;
//! * a revoked revision blocks its scope outright. It does not fall back to a broader bundle;
//! * a run pins the revision and digest it was admitted under ([`ScopePin`]); [`PolicyCatalog::check_pin`]
//!   fails if the catalog now resolves anything else, so a downgrade, rollback or silent re-issue is
//!   refused rather than followed.
//!
//! Every bundle goes through [`PolicyBundle::check_with_revoked`], the same signature and validity
//! checks a single-file policy gets. This module selects among bundles; it never signs and never
//! holds a key. It does not make the server choose a department per request: that wiring is separate.
use crate::policy::{PolicyBundle, PolicyRule, PolicySpec};
use crate::types::{sha256_hex, NetworkPolicy, SandboxProfile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_BUNDLES: usize = 256;
const MAX_BUNDLE_BYTES: u64 = 1024 * 1024;

type Scope = (String, Option<String>);

fn scope_name(tenant: &str, department: Option<&str>) -> String {
    match department {
        Some(d) => format!("{tenant}/{d}"),
        None => tenant.to_string(),
    }
}

fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// A revision an administrator has withdrawn. `department: None` withdraws the tenant bundle.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevokedRevision {
    pub tenant: String,
    pub department: Option<String>,
    pub revision: String,
}

/// What a run was admitted under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopePin {
    pub tenant: String,
    pub department: String,
    pub revision: String,
    pub digest: String,
}

#[derive(Debug, Default)]
pub struct PolicyCatalog {
    bundles: BTreeMap<Scope, PolicyBundle>,
    blocked: BTreeSet<Scope>,
}

impl PolicyCatalog {
    /// Verifies and indexes bundles. Fails closed: one bad bundle, duplicate scope, department bundle
    /// without a tenant bundle, or department bundle that widens its tenant's rejects the whole set.
    pub fn from_bundles(
        bundles: Vec<PolicyBundle>,
        trusted_keys: &[String],
        revoked_keys: &[String],
        revoked: &[RevokedRevision],
    ) -> Result<Self, String> {
        if bundles.len() > MAX_BUNDLES {
            return Err("too many policy bundles".into());
        }
        let revoked: BTreeSet<&RevokedRevision> = revoked.iter().collect();
        let mut out = Self::default();
        for bundle in bundles {
            let bundle = bundle.check_with_revoked(trusted_keys, revoked_keys)?;
            let tenant = bundle
                .metadata
                .tenant
                .clone()
                .ok_or("a catalog policy must name its tenant")?;
            let department = bundle.metadata.department.clone();
            if !plain(&tenant) || department.as_deref().is_some_and(|d| !plain(d)) {
                return Err("invalid policy scope".into());
            }
            let scope = (tenant.clone(), department.clone());
            let probe = RevokedRevision {
                tenant,
                department,
                revision: bundle.metadata.revision.clone(),
            };
            if revoked.contains(&probe) {
                out.blocked.insert(scope);
                continue;
            }
            if out.bundles.insert(scope.clone(), bundle).is_some() {
                return Err(format!(
                    "duplicate policy for {}",
                    scope_name(&scope.0, scope.1.as_deref())
                ));
            }
        }
        // A scope whose only bundle was revoked stays blocked even if no live bundle replaced it.
        for ((tenant, department), bundle) in &out.bundles {
            if department.is_none() {
                continue;
            }
            let Some(parent) = out.bundles.get(&(tenant.clone(), None)) else {
                if out.blocked.contains(&(tenant.clone(), None)) {
                    continue; // tenant bundle revoked: the whole tenant is blocked below
                }
                return Err(format!(
                    "department policy for {tenant} has no tenant policy to narrow"
                ));
            };
            narrows(&parent.spec, &bundle.spec).map_err(|why| {
                format!(
                    "policy for {} widens its tenant policy: {why}",
                    scope_name(tenant, department.as_deref())
                )
            })?;
        }
        Ok(out)
    }

    /// Reads every `*.json` bundle directly inside `dir` (not recursive, bounded count and size).
    pub fn load_dir(
        dir: &Path,
        trusted_keys: &[String],
        revoked_keys: &[String],
        revoked: &[RevokedRevision],
    ) -> Result<Self, String> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot read policy directory {}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        if files.len() > MAX_BUNDLES {
            return Err("too many policy bundles".into());
        }
        let mut bundles = Vec::new();
        for f in files {
            let meta = std::fs::symlink_metadata(&f).map_err(|e| e.to_string())?;
            if !meta.is_file() || meta.len() > MAX_BUNDLE_BYTES {
                return Err(format!(
                    "policy file {} is not a plain bounded file",
                    f.display()
                ));
            }
            let text = std::fs::read_to_string(&f).map_err(|e| e.to_string())?;
            bundles.push(
                serde_json::from_str::<PolicyBundle>(&text)
                    .map_err(|e| format!("invalid policy JSON in {}: {e}", f.display()))?,
            );
        }
        Self::from_bundles(bundles, trusted_keys, revoked_keys, revoked)
    }

    /// The bundle that governs `department` of `tenant`, or an error. Never a fallback.
    pub fn resolve(&self, tenant: &str, department: &str) -> Result<&PolicyBundle, String> {
        if !plain(tenant) || !plain(department) {
            return Err("invalid policy scope".into());
        }
        if self.blocked.contains(&(tenant.to_string(), None)) {
            return Err(format!("policy for {tenant} is revoked"));
        }
        if self
            .blocked
            .contains(&(tenant.to_string(), Some(department.to_string())))
        {
            return Err(format!("policy for {tenant}/{department} is revoked"));
        }
        self.bundles
            .get(&(tenant.to_string(), Some(department.to_string())))
            .or_else(|| self.bundles.get(&(tenant.to_string(), None)))
            .ok_or_else(|| format!("no policy for {tenant}/{department}; refusing to fall back"))
    }

    pub fn pin(&self, tenant: &str, department: &str) -> Result<ScopePin, String> {
        let bundle = self.resolve(tenant, department)?;
        Ok(ScopePin {
            tenant: tenant.to_string(),
            department: department.to_string(),
            revision: bundle.metadata.revision.clone(),
            digest: sha256_hex(&bundle.signing_bytes()?),
        })
    }

    /// Ok only if the scope still resolves to exactly the pinned revision and bytes.
    pub fn check_pin(&self, pin: &ScopePin) -> Result<(), String> {
        let now = self.pin(&pin.tenant, &pin.department)?;
        if now.revision != pin.revision {
            return Err(format!(
                "policy revision changed from '{}' to '{}'",
                pin.revision, now.revision
            ));
        }
        if now.digest != pin.digest {
            return Err("policy bundle content changed under the same revision".into());
        }
        Ok(())
    }
}

fn rank(p: SandboxProfile) -> u8 {
    match p {
        SandboxProfile::TrustedDev => 0,
        SandboxProfile::DevelopmentConfined => 1,
        SandboxProfile::EnterpriseConnected => 2,
        SandboxProfile::EnterpriseRestricted => 3,
        SandboxProfile::ReadOnlyModel => 4,
    }
}

fn net_rank(n: NetworkPolicy) -> u8 {
    match n {
        NetworkPolicy::Deny => 0,
        NetworkPolicy::Loopback => 1,
        NetworkPolicy::Host => 2,
    }
}

/// `child` allowlist is no broader than `parent`. Empty means nothing is allowed; `*` means anything.
fn list_within(parent: &[String], child: &[String], what: &str) -> Result<(), String> {
    if parent.iter().any(|p| p == "*") {
        return Ok(());
    }
    for c in child {
        if c == "*" || !parent.contains(c) {
            return Err(format!("{what} allows '{c}', which the tenant does not"));
        }
    }
    Ok(())
}

/// `child` limit is no looser than `parent`: if the parent sets one the child must set a lower-or-equal one.
fn limit_within<T: PartialOrd + Copy>(
    parent: Option<T>,
    child: Option<T>,
    what: &str,
) -> Result<(), String> {
    match (parent, child) {
        (None, _) => Ok(()),
        (Some(p), Some(c)) if c <= p => Ok(()),
        _ => Err(format!("{what} is looser than the tenant's")),
    }
}

fn rule_within(parent: &PolicySpec, child: &PolicySpec, rule: &PolicyRule) -> bool {
    parent
        .rules
        .iter()
        .filter(|p| p.action == rule.action && p.resource == rule.resource)
        .any(|p| {
            let risk = match (p.max_risk, rule.max_risk) {
                (None, _) => true,
                (Some(a), Some(b)) => b <= a,
                (Some(_), None) => false,
            };
            let effect = p.effect.is_none() || p.effect == rule.effect;
            let roles = p.roles.is_empty()
                || (!rule.roles.is_empty() && rule.roles.iter().all(|r| p.roles.contains(r)));
            let approval = p.approval.is_none() || p.approval == rule.approval;
            let sandbox = {
                let floor = p.sandbox_profile.unwrap_or(parent.defaults.sandbox_profile);
                let own = rule
                    .sandbox_profile
                    .unwrap_or(child.defaults.sandbox_profile);
                rank(own) >= rank(floor)
            };
            risk && effect && roles && approval && sandbox
        })
}

/// Succeeds only if `child` can never permit, loosen or relax anything `parent` does not.
///
/// What is guaranteed: every permitted (action, resource) of the child is permitted by the parent,
/// every parent denial, data limit, budget and outage limit survives, and defaults are no weaker.
/// What is not: rule *order* is not compared, so a child rule is held to the parent rule with the same
/// action and resource strings rather than to whichever parent rule would match first at run time.
/// A child rule with no identical parent rule is refused even if it would be narrower, because glob
/// containment is not proved here. That can reject a legitimate policy; it cannot admit a wider one.
pub fn narrows(parent: &PolicySpec, child: &PolicySpec) -> Result<(), String> {
    let pd = &parent.defaults;
    let cd = &child.defaults;
    if rank(cd.sandbox_profile) < rank(pd.sandbox_profile) {
        return Err("defaults.sandboxProfile is weaker".into());
    }
    if net_rank(cd.network) > net_rank(pd.network) {
        return Err("defaults.network is more permissive".into());
    }
    if pd.data_egress == "deny" && cd.data_egress != "deny" {
        return Err("defaults.dataEgress is more permissive".into());
    }
    if cd.data_egress != "deny" && cd.data_egress != pd.data_egress {
        return Err("defaults.dataEgress differs from the tenant's".into());
    }
    if pd.audit == "required" && cd.audit != "required" {
        return Err("defaults.audit relaxes required auditing".into());
    }
    for d in &parent.denied_actions {
        if !child.denied_actions.contains(d) {
            return Err(format!("deniedActions drops '{d}'"));
        }
    }
    for rule in &child.rules {
        if !rule_within(parent, child, rule) {
            return Err(format!(
                "rule '{}' on '{}' is not within any tenant rule",
                rule.action, rule.resource
            ));
        }
    }
    let (p, c) = (&parent.data, &child.data);
    if c.source_default < p.source_default {
        return Err("data.sourceDefault is less sensitive".into());
    }
    for class in &c.allowed_model_classes {
        if !p.allowed_model_classes.contains(class) {
            return Err(format!("data.allowedModelClasses adds {class:?}"));
        }
    }
    list_within(
        &p.allowed_providers,
        &c.allowed_providers,
        "data.allowedProviders",
    )?;
    list_within(
        &p.allowed_regions,
        &c.allowed_regions,
        "data.allowedRegions",
    )?;
    list_within(
        &p.allowed_purposes,
        &c.allowed_purposes,
        "data.allowedPurposes",
    )?;
    if p.redact_secrets && !c.redact_secrets {
        return Err("data.redactSecrets is switched off".into());
    }
    if !p.allow_restricted_egress && c.allow_restricted_egress {
        return Err("data.allowRestrictedEgress is switched on".into());
    }
    if p.inspect_outputs && !c.inspect_outputs {
        return Err("data.inspectOutputs is switched off".into());
    }
    limit_within(
        parent.budgets.max_tool_calls,
        child.budgets.max_tool_calls,
        "budgets.maxToolCalls",
    )?;
    limit_within(
        parent.budgets.max_wall_seconds,
        child.budgets.max_wall_seconds,
        "budgets.maxWallSeconds",
    )?;
    limit_within(
        parent.budgets.max_usd,
        child.budgets.max_usd,
        "budgets.maxUsd",
    )?;
    let (pp, cp) = (&parent.budgets.pricing, &child.budgets.pricing);
    if pp.usd_per_1k_input_tokens != cp.usd_per_1k_input_tokens
        || pp.usd_per_1k_output_tokens != cp.usd_per_1k_output_tokens
    {
        return Err("budgets.pricing differs from the tenant's".into());
    }
    let (po, co) = (&parent.policy_outage, &child.policy_outage);
    if !po.allow_offline_read && co.allow_offline_read {
        return Err("policyOutage.allowOfflineRead is switched on".into());
    }
    if co.max_offline_lease_seconds > po.max_offline_lease_seconds {
        return Err("policyOutage.maxOfflineLeaseSeconds is longer".into());
    }
    if !po.allow_offline_external_mutations && co.allow_offline_external_mutations {
        return Err("policyOutage.allowOfflineExternalMutations is switched on".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{PolicyMetadata, PolicyOutage};
    use crate::types::{now_unix, Classification, Effect, RiskTier};

    const SECRET: &str = "66";

    fn key() -> (String, Vec<String>) {
        let secret = SECRET.repeat(32);
        let public = crate::crypto::public_key_hex(&secret).unwrap();
        (secret, vec![format!("default:{public}")])
    }

    fn rule(action: &str, resource: &str, risk: RiskTier) -> PolicyRule {
        PolicyRule {
            action: action.into(),
            resource: resource.into(),
            max_risk: Some(risk),
            effect: None,
            approval: None,
            roles: vec![],
            sandbox_profile: None,
        }
    }

    fn base_spec() -> PolicySpec {
        let mut s = PolicySpec {
            rules: vec![
                rule("repo.read", "repo:src/**", RiskTier::R2),
                rule("repo.write", "repo:src/**", RiskTier::R2),
            ],
            denied_actions: vec!["command.exec".into()],
            ..PolicySpec::default()
        };
        s.data.allowed_providers = vec!["acme".into(), "other".into()];
        s.data.allowed_regions = vec!["eu".into(), "us".into()];
        s.budgets.max_usd = Some(10.0);
        s.budgets.max_tool_calls = Some(100);
        s
    }

    fn bundle(tenant: &str, dept: Option<&str>, rev: &str, spec: PolicySpec) -> PolicyBundle {
        let mut b = PolicyBundle {
            api_version: "jani.dev/v1alpha1".into(),
            kind: "OrganizationPolicy".into(),
            metadata: PolicyMetadata {
                organization: "acme".into(),
                revision: rev.into(),
                issuer: "test".into(),
                tenant: Some(tenant.into()),
                department: dept.map(str::to_string),
                issued_at: Some(now_unix()),
                expires_at: Some(now_unix() + 600),
            },
            spec,
            signature: None,
        };
        b.sign(&key().0, "default").unwrap();
        b
    }

    fn catalog(bundles: Vec<PolicyBundle>) -> Result<PolicyCatalog, String> {
        PolicyCatalog::from_bundles(bundles, &key().1, &[], &[])
    }

    #[test]
    fn department_inherits_the_tenant_policy_unless_it_has_its_own() {
        let org = bundle("acme", None, "org-1", base_spec());
        let mut narrower = base_spec();
        narrower.budgets.max_usd = Some(2.0);
        narrower.data.allowed_regions = vec!["eu".into()];
        narrower.rules.pop();
        let risk = bundle("acme", Some("risk"), "risk-1", narrower);
        let c = catalog(vec![org, risk]).unwrap();
        assert_eq!(
            c.resolve("acme", "risk").unwrap().metadata.revision,
            "risk-1"
        );
        assert_eq!(
            c.resolve("acme", "sales").unwrap().metadata.revision,
            "org-1"
        );
    }

    #[test]
    fn nothing_resolves_without_a_policy_and_tenants_never_share() {
        let c = catalog(vec![bundle("acme", None, "org-1", base_spec())]).unwrap();
        assert!(c
            .resolve("other-org", "risk")
            .unwrap_err()
            .contains("refusing to fall back"));
        assert!(c.resolve("acme", "../etc").is_err());
        assert!(catalog(vec![]).unwrap().resolve("acme", "risk").is_err());
        // a department-only catalog is refused: there is nothing for it to narrow
        let lone = bundle("acme", Some("risk"), "r", base_spec());
        assert!(catalog(vec![lone])
            .unwrap_err()
            .contains("no tenant policy"));
    }

    #[test]
    fn a_department_cannot_widen_anything_its_tenant_restricts() {
        type Widen = (&'static str, Box<dyn Fn(&mut PolicySpec)>);
        let widen: Vec<Widen> = vec![
            (
                "sandbox",
                Box::new(|s| s.defaults.sandbox_profile = SandboxProfile::TrustedDev),
            ),
            (
                "network",
                Box::new(|s| s.defaults.network = NetworkPolicy::Host),
            ),
            (
                "egress",
                Box::new(|s| s.defaults.data_egress = "allow".into()),
            ),
            ("audit", Box::new(|s| s.defaults.audit = "optional".into())),
            ("denied", Box::new(|s| s.denied_actions.clear())),
            (
                "new rule",
                Box::new(|s| s.rules.push(rule("net.fetch", "*", RiskTier::R1))),
            ),
            (
                "risk",
                Box::new(|s| s.rules[0].max_risk = Some(RiskTier::R4)),
            ),
            ("risk dropped", Box::new(|s| s.rules[0].max_risk = None)),
            (
                "provider",
                Box::new(|s| s.data.allowed_providers.push("rogue".into())),
            ),
            (
                "provider star",
                Box::new(|s| s.data.allowed_providers = vec!["*".into()]),
            ),
            (
                "region",
                Box::new(|s| s.data.allowed_regions.push("cn".into())),
            ),
            (
                "class",
                Box::new(|s| s.data.allowed_model_classes.push(Classification::Secret)),
            ),
            ("redact", Box::new(|s| s.data.redact_secrets = false)),
            (
                "restricted egress",
                Box::new(|s| s.data.allow_restricted_egress = true),
            ),
            ("inspect", Box::new(|s| s.data.inspect_outputs = false)),
            ("usd", Box::new(|s| s.budgets.max_usd = Some(11.0))),
            ("usd unset", Box::new(|s| s.budgets.max_usd = None)),
            ("calls", Box::new(|s| s.budgets.max_tool_calls = Some(101))),
            (
                "pricing",
                Box::new(|s| s.budgets.pricing.usd_per_1k_input_tokens = 0.0001),
            ),
            (
                "outage read",
                Box::new(|s| {
                    s.policy_outage = PolicyOutage {
                        allow_offline_read: true,
                        ..PolicyOutage::default()
                    }
                }),
            ),
            (
                "outage lease",
                Box::new(|s| s.policy_outage.max_offline_lease_seconds = 10_000),
            ),
            (
                "outage mutate",
                Box::new(|s| s.policy_outage.allow_offline_external_mutations = true),
            ),
        ];
        for (name, change) in widen {
            let mut parent = base_spec();
            // make the parent as strict as the widening needs to be detectable
            parent.policy_outage.allow_offline_read = false;
            parent.budgets.pricing.usd_per_1k_input_tokens = 0.001;
            let mut child = parent.clone();
            change(&mut child);
            let err = narrows(&parent, &child).expect_err(name);
            assert!(!err.is_empty(), "{name}");
            let org = bundle("acme", None, "o", parent);
            let dep = bundle("acme", Some("risk"), "d", child);
            assert!(
                catalog(vec![org, dep])
                    .unwrap_err()
                    .contains("widens its tenant policy"),
                "{name} was admitted"
            );
        }
    }

    #[test]
    fn stricter_in_every_dimension_is_accepted() {
        let parent = base_spec();
        let mut child = parent.clone();
        child.defaults.sandbox_profile = SandboxProfile::ReadOnlyModel;
        child.denied_actions.push("net.fetch".into());
        child.rules[0].max_risk = Some(RiskTier::R1);
        child.rules[0].effect = Some(Effect::Read);
        child.rules[0].roles = vec![];
        child.data.allowed_providers = vec!["acme".into()];
        child.data.source_default = Classification::Confidential;
        child.budgets.max_usd = Some(1.0);
        child.policy_outage.max_offline_lease_seconds = 60;
        narrows(&parent, &child).unwrap();
        // an identical spec narrows itself
        narrows(&parent, &parent).unwrap();
    }

    #[test]
    fn role_and_approval_constraints_cannot_be_dropped() {
        let mut parent = base_spec();
        parent.rules[0].roles = vec!["reviewer".into()];
        parent.rules[0].approval = Some("risk-signoff".into());
        let mut ok = parent.clone();
        ok.rules[0].roles = vec!["reviewer".into()];
        narrows(&parent, &ok).unwrap();
        let mut no_roles = parent.clone();
        no_roles.rules[0].roles = vec![];
        assert!(narrows(&parent, &no_roles).is_err());
        let mut other_role = parent.clone();
        other_role.rules[0].roles = vec!["reviewer".into(), "operator".into()];
        assert!(narrows(&parent, &other_role).is_err());
        let mut no_approval = parent.clone();
        no_approval.rules[0].approval = None;
        assert!(narrows(&parent, &no_approval).is_err());
        let mut weaker_sandbox = parent.clone();
        weaker_sandbox.rules[0].sandbox_profile = Some(SandboxProfile::TrustedDev);
        assert!(narrows(&parent, &weaker_sandbox).is_err());
    }

    #[test]
    fn duplicates_unsigned_and_wrong_key_bundles_reject_the_whole_set() {
        let a = bundle("acme", None, "o1", base_spec());
        let b = bundle("acme", None, "o2", base_spec());
        assert!(catalog(vec![a.clone(), b])
            .unwrap_err()
            .contains("duplicate"));
        let mut unsigned = a.clone();
        unsigned.signature = None;
        assert!(catalog(vec![unsigned]).is_err());
        let mut tampered = a.clone();
        tampered.spec.budgets.max_usd = Some(9999.0);
        assert!(catalog(vec![tampered]).is_err());
        let other_key = vec![format!(
            "default:{}",
            crate::crypto::public_key_hex(&"77".repeat(32)).unwrap()
        )];
        assert!(PolicyCatalog::from_bundles(vec![a], &other_key, &[], &[]).is_err());
        let mut no_tenant = bundle("acme", None, "o", base_spec());
        no_tenant.metadata.tenant = None;
        no_tenant.sign(&key().0, "default").unwrap();
        assert!(catalog(vec![no_tenant]).is_err());
    }

    #[test]
    fn a_revoked_revision_blocks_its_scope_without_falling_back() {
        let org = bundle("acme", None, "org-1", base_spec());
        let mut narrower = base_spec();
        narrower.budgets.max_usd = Some(1.0);
        let risk = bundle("acme", Some("risk"), "risk-1", narrower);
        let revoke = |dept: Option<&str>, rev: &str| RevokedRevision {
            tenant: "acme".into(),
            department: dept.map(str::to_string),
            revision: rev.into(),
        };
        // revoking the department's bundle must not hand it the broader tenant policy
        let c = PolicyCatalog::from_bundles(
            vec![org.clone(), risk.clone()],
            &key().1,
            &[],
            &[revoke(Some("risk"), "risk-1")],
        )
        .unwrap();
        assert!(c.resolve("acme", "risk").unwrap_err().contains("revoked"));
        assert!(c.resolve("acme", "sales").is_ok());
        // revoking the tenant bundle blocks every department of that tenant
        let c =
            PolicyCatalog::from_bundles(vec![org, risk], &key().1, &[], &[revoke(None, "org-1")])
                .unwrap();
        assert!(c.resolve("acme", "risk").is_err());
        assert!(c.resolve("acme", "sales").is_err());
    }

    #[test]
    fn pins_detect_rollback_reissue_and_content_change() {
        let v1 = bundle("acme", None, "org-1", base_spec());
        let c1 = catalog(vec![v1]).unwrap();
        let pin = c1.pin("acme", "risk").unwrap();
        c1.check_pin(&pin).unwrap();
        // a newer revision no longer matches what the run was admitted under
        let c2 = catalog(vec![bundle("acme", None, "org-2", base_spec())]).unwrap();
        assert!(c2.check_pin(&pin).unwrap_err().contains("revision changed"));
        // same revision label, different content (silent re-issue)
        let mut spec = base_spec();
        spec.budgets.max_usd = Some(99.0);
        let c3 = catalog(vec![bundle("acme", None, "org-1", spec)]).unwrap();
        assert!(c3.check_pin(&pin).unwrap_err().contains("content changed"));
        // a scope that lost its policy fails closed
        assert!(catalog(vec![]).unwrap().check_pin(&pin).is_err());
    }

    #[test]
    fn load_dir_reads_only_plain_json_and_applies_every_check() {
        let dir = std::env::temp_dir().join(format!("jani-pol-{}", crate::process::unique_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let org = bundle("acme", None, "org-1", base_spec());
        std::fs::write(dir.join("org.json"), serde_json::to_vec(&org).unwrap()).unwrap();
        std::fs::write(dir.join("notes.txt"), b"ignored").unwrap();
        let c = PolicyCatalog::load_dir(&dir, &key().1, &[], &[]).unwrap();
        assert_eq!(
            c.resolve("acme", "risk").unwrap().metadata.revision,
            "org-1"
        );
        std::fs::write(dir.join("bad.json"), b"{not json").unwrap();
        assert!(PolicyCatalog::load_dir(&dir, &key().1, &[], &[]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn engine_for_bundle_is_bound_to_the_deployment_tenant() {
        let mut cfg = crate::config::Config::baseline();
        cfg.tenant = "acme".into();
        let ok = bundle("acme", Some("risk"), "d", base_spec());
        let engine = crate::policy::PolicyEngine::for_bundle(&cfg, ok).unwrap();
        assert!(engine.describe().contains("d"), "{}", engine.describe());
        let foreign = bundle("other-org", None, "o", base_spec());
        assert!(crate::policy::PolicyEngine::for_bundle(&cfg, foreign).is_err());
    }
}
