//! Versioned, detached manager binding of one mission run to the existing MCP assignment grant.
//!
//! The v1 assignment grant ([`crate::mcp_assignment`]) is unchanged and still verifies on its own.
//! A managed mission run additionally requires this binding, which pins the published mission
//! revision, the template digest, the typed-input digest and the per-run contract, and ties them to
//! the exact grant context. A missing binding is not accepted by [`SignedMissionRunBinding::verify`].
//! Signing happens outside the runtime; the runtime holds only trusted public keys, in a trust domain
//! (domain prefix and key list) separate from the assignment grant's.
use crate::crypto::{canonical_serialize, verify_signature_with_revoked};
use crate::mcp_assignment::{Context as GrantContext, SignedGrant, MAX_ASSIGNMENT_TTL};
use crate::types::{sha256_hex, valid_id};
use serde::{Deserialize, Serialize};

const BINDING_DOMAIN: &[u8] = b"jani.mission-run-binding/v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MissionRunContext {
    pub tenant: String,
    pub department: String,
    pub mission: String,
    pub revision: u32,
    pub template_digest: String,
    pub task_id: String,
    pub initiator: String,
    pub input_digest: String,
    pub work_contract_digest: String,
    pub policy_digest: String,
    pub mcp_contract_digest: String,
    pub delegation_digest: String,
    /// Digest of the assignment grant's context, so this binding cannot be replayed on another grant.
    pub grant_context_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MissionRunBinding {
    pub context: MissionRunContext,
    pub manager: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedMissionRunBinding {
    pub binding: MissionRunBinding,
    pub key_id: String,
    pub signature: String,
}

fn digest_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Digest of the exact grant context a binding is attached to.
pub fn grant_context_digest(context: &GrantContext) -> Result<String, String> {
    Ok(sha256_hex(&canonical_serialize(context)?))
}

impl MissionRunBinding {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let mut bytes = BINDING_DOMAIN.to_vec();
        bytes.extend(canonical_serialize(self)?);
        Ok(bytes)
    }
}

impl SignedMissionRunBinding {
    pub fn digest(&self) -> Result<String, String> {
        Ok(sha256_hex(&canonical_serialize(self)?))
    }

    /// Shape and signature only.
    pub fn verify_signature(&self, keys: &[String], revoked: &[String]) -> Result<(), String> {
        let b = &self.binding;
        let c = &b.context;
        if [
            &c.tenant,
            &c.department,
            &c.mission,
            &c.task_id,
            &c.initiator,
            &b.manager,
            &b.nonce,
            &self.key_id,
        ]
        .iter()
        .any(|s| !valid_id(s, 128))
            || c.revision == 0
            || [
                &c.template_digest,
                &c.input_digest,
                &c.work_contract_digest,
                &c.policy_digest,
                &c.mcp_contract_digest,
                &c.delegation_digest,
                &c.grant_context_digest,
            ]
            .iter()
            .any(|s| !digest_ok(s))
            // Independent approval: the manager is never the person who asked for the run.
            || b.manager == c.initiator
            || b.expires_at <= b.issued_at
            || b.expires_at - b.issued_at > MAX_ASSIGNMENT_TTL
        {
            return Err("MISSION_RUN_BINDING_INVALID".into());
        }
        verify_signature_with_revoked(
            keys,
            revoked,
            &self.key_id,
            &b.signing_bytes()?,
            &self.signature,
        )
        .map_err(|_| "MISSION_RUN_BINDING_SIGNATURE_DENIED".into())
    }

    /// Full check: signature, exact expected context, attachment to the supplied grant, and time.
    /// `grant` must be verified separately with the assignment key list; this checks only that the
    /// two documents describe the same run.
    pub fn verify(
        &self,
        expected: &MissionRunContext,
        grant: &SignedGrant,
        keys: &[String],
        revoked: &[String],
        now: u64,
    ) -> Result<(), String> {
        self.verify_signature(keys, revoked)?;
        let b = &self.binding;
        if &b.context != expected {
            return Err("MISSION_RUN_CONTEXT_MISMATCH".into());
        }
        let g = &grant.grant;
        let gc = &g.context;
        let c = &b.context;
        if c.grant_context_digest != grant_context_digest(gc)?
            || gc.tenant != c.tenant
            || gc.principal != c.initiator
            || gc.task_id != c.task_id
            || gc.work_contract_digest != c.work_contract_digest
            || gc.policy_digest != c.policy_digest
            || gc.mcp_contract_digest != c.mcp_contract_digest
            || gc.delegation_digest != c.delegation_digest
            || g.manager != b.manager
        {
            return Err("MISSION_RUN_GRANT_MISMATCH".into());
        }
        // A binding is never valid outside the grant's own window.
        if b.issued_at > now
            || b.expires_at <= now
            || b.issued_at < g.issued_at
            || b.expires_at > g.expires_at
        {
            return Err("MISSION_RUN_BINDING_EXPIRED_OR_UNBOUNDED".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp_assignment::Grant;

    const SEED: &str = "22222222222222222222222222222222\
                        22222222222222222222222222222222";

    fn grant_for(context: &MissionRunContext) -> (SignedGrant, GrantContext) {
        let gc = GrantContext {
            tenant: context.tenant.clone(),
            principal: context.initiator.clone(),
            task_id: context.task_id.clone(),
            workspace: "/work".into(),
            purpose: "news-brief".into(),
            agent: "jani".into(),
            work_contract_digest: context.work_contract_digest.clone(),
            policy_digest: context.policy_digest.clone(),
            mcp_contract_digest: context.mcp_contract_digest.clone(),
            delegation_digest: context.delegation_digest.clone(),
        };
        let grant = Grant {
            context: gc.clone(),
            manager: "manager".into(),
            nonce: "grant-nonce".into(),
            prompt_digest: sha256_hex(b"p"),
            issued_at: 100,
            expires_at: 400,
        };
        let signed = SignedGrant {
            signature: crate::crypto::sign_hex(&"11".repeat(32), &grant.signing_bytes().unwrap())
                .unwrap(),
            key_id: "grant-key".into(),
            grant,
        };
        (signed, gc)
    }

    fn context() -> MissionRunContext {
        let mut c = MissionRunContext {
            tenant: "acme".into(),
            department: "research".into(),
            mission: "news-brief".into(),
            revision: 3,
            template_digest: "1".repeat(64),
            task_id: "task-1".into(),
            initiator: "alice".into(),
            input_digest: "2".repeat(64),
            work_contract_digest: "3".repeat(64),
            policy_digest: "4".repeat(64),
            mcp_contract_digest: "5".repeat(64),
            delegation_digest: "6".repeat(64),
            grant_context_digest: "0".repeat(64),
        };
        c.grant_context_digest = grant_context_digest(&grant_for(&c).1).unwrap();
        c
    }

    fn fixture() -> (SignedMissionRunBinding, SignedGrant, Vec<String>) {
        let ctx = context();
        let (grant, _) = grant_for(&ctx);
        let binding = MissionRunBinding {
            context: ctx,
            manager: "manager".into(),
            nonce: "run-nonce".into(),
            issued_at: 120,
            expires_at: 300,
        };
        let signed = SignedMissionRunBinding {
            signature: crate::crypto::sign_hex(SEED, &binding.signing_bytes().unwrap()).unwrap(),
            key_id: "run-key".into(),
            binding,
        };
        let keys = vec![format!(
            "run-key:{}",
            crate::crypto::public_key_hex(SEED).unwrap()
        )];
        (signed, grant, keys)
    }

    fn resign(mut b: SignedMissionRunBinding) -> SignedMissionRunBinding {
        b.signature = crate::crypto::sign_hex(SEED, &b.binding.signing_bytes().unwrap()).unwrap();
        b
    }

    #[test]
    fn authentic_binding_verifies_against_its_grant() {
        let (b, g, keys) = fixture();
        b.verify(&context(), &g, &keys, &[], 150).unwrap();
    }

    #[test]
    fn every_context_field_is_bound() {
        let (b, g, keys) = fixture();
        for field in [
            "tenant",
            "department",
            "mission",
            "templateDigest",
            "taskId",
            "initiator",
            "inputDigest",
            "workContractDigest",
            "policyDigest",
            "mcpContractDigest",
            "delegationDigest",
            "grantContextDigest",
        ] {
            let mut v = serde_json::to_value(context()).unwrap();
            v[field] = serde_json::json!("f".repeat(64));
            let other: MissionRunContext = serde_json::from_value(v).unwrap();
            assert!(
                b.verify(&other, &g, &keys, &[], 150).is_err(),
                "expected {field} to be bound"
            );
        }
        let mut stale = context();
        stale.revision = 2;
        assert_eq!(
            b.verify(&stale, &g, &keys, &[], 150).unwrap_err(),
            "MISSION_RUN_CONTEXT_MISMATCH"
        );
    }

    #[test]
    fn tamper_wrong_key_and_revocation_are_refused() {
        let (b, g, keys) = fixture();
        let mut tampered = b.clone();
        tampered.binding.nonce = "replayed".into();
        assert_eq!(
            tampered
                .verify(&context(), &g, &keys, &[], 150)
                .unwrap_err(),
            "MISSION_RUN_BINDING_SIGNATURE_DENIED"
        );
        let other_seed = "33".repeat(32);
        let wrong = vec![format!(
            "run-key:{}",
            crate::crypto::public_key_hex(&other_seed).unwrap()
        )];
        assert!(b.verify(&context(), &g, &wrong, &[], 150).is_err());
        assert!(b
            .verify(&context(), &g, &keys, &["run-key".into()], 150)
            .is_err());
        assert!(b.verify(&context(), &g, &[], &[], 150).is_err());
    }

    #[test]
    fn a_grant_signature_cannot_stand_in_for_a_binding() {
        // Separate trust domain: a valid assignment signature over the same bytes is not accepted.
        let (mut b, g, keys) = fixture();
        b.signature = g.signature.clone();
        assert!(b.verify(&context(), &g, &keys, &[], 150).is_err());
    }

    #[test]
    fn binding_cannot_move_to_another_grant_or_outlive_it() {
        let (b, g, keys) = fixture();
        let ctx = context();
        for mutate in [
            |g: &mut SignedGrant| g.grant.context.workspace = "/elsewhere".into(),
            |g: &mut SignedGrant| g.grant.context.agent = "other".into(),
            |g: &mut SignedGrant| g.grant.manager = "someone-else".into(),
            |g: &mut SignedGrant| g.grant.context.task_id = "task-2".into(),
        ] {
            let mut other = g.clone();
            mutate(&mut other);
            assert!(b.verify(&ctx, &other, &keys, &[], 150).is_err());
        }
        // Binding window must sit inside the grant window.
        let mut early = b.clone();
        early.binding.issued_at = 99;
        assert!(resign(early).verify(&ctx, &g, &keys, &[], 150).is_err());
        let mut late = b.clone();
        late.binding.expires_at = 401;
        late.binding.issued_at = 200;
        assert!(resign(late).verify(&ctx, &g, &keys, &[], 250).is_err());
    }

    #[test]
    fn lifetime_and_independence_are_enforced() {
        let (b, g, keys) = fixture();
        let ctx = context();
        for now in [119, 300, 301] {
            assert!(b.verify(&ctx, &g, &keys, &[], now).is_err(), "{now}");
        }
        let mut long = b.clone();
        long.binding.expires_at = long.binding.issued_at + MAX_ASSIGNMENT_TTL + 1;
        assert!(resign(long).verify_signature(&keys, &[]).is_err());
        let mut zero = b.clone();
        zero.binding.expires_at = zero.binding.issued_at;
        assert!(resign(zero).verify_signature(&keys, &[]).is_err());
        let mut self_approved = b.clone();
        self_approved.binding.manager = self_approved.binding.context.initiator.clone();
        assert!(resign(self_approved).verify_signature(&keys, &[]).is_err());
        let mut bad_digest = b;
        bad_digest.binding.context.input_digest = "XYZ".into();
        assert!(resign(bad_digest).verify_signature(&keys, &[]).is_err());
    }

    #[test]
    fn unknown_fields_and_missing_binding_shape_are_refused() {
        let (b, ..) = fixture();
        let mut v = serde_json::to_value(&b).unwrap();
        v["binding"]["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<SignedMissionRunBinding>(v).is_err());
        assert!(serde_json::from_value::<SignedMissionRunBinding>(serde_json::json!({})).is_err());
    }
}
