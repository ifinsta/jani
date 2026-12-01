//! Detached manager authorization for read-only MCP work assignments.
//! Trust roots are operator-provisioned, separate from other signing domains.
use crate::crypto::{canonical_serialize, verify_signature_with_revoked};
use crate::types::{sha256_hex, valid_id};
use serde::{Deserialize, Serialize};

const GRANT_DOMAIN: &[u8] = b"jani.mcp-assignment/v1\0";
const REVOKE_DOMAIN: &[u8] = b"jani.mcp-assignment-revocation/v1\0";
pub const MAX_ASSIGNMENT_TTL: u64 = 900;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    pub tenant: String,
    pub principal: String,
    pub task_id: String,
    pub workspace: String,
    pub purpose: String,
    pub agent: String,
    pub work_contract_digest: String,
    pub policy_digest: String,
    pub mcp_contract_digest: String,
    pub delegation_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Grant {
    pub context: Context,
    pub manager: String,
    pub nonce: String,
    pub prompt_digest: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedGrant {
    pub grant: Grant,
    pub key_id: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Revocation {
    pub tenant: String,
    pub task_id: String,
    pub assignment_digest: String,
    pub issued_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedRevocation {
    pub revocation: Revocation,
    pub key_id: String,
    pub signature: String,
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn bytes<T: Serialize>(domain: &[u8], value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = domain.to_vec();
    bytes.extend(canonical_serialize(value)?);
    Ok(bytes)
}
impl Grant {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        bytes(GRANT_DOMAIN, self)
    }
}
impl SignedGrant {
    pub fn digest(&self) -> Result<String, String> {
        Ok(sha256_hex(&canonical_serialize(self)?))
    }
    /// Signature and shape only, also usable for revoking expired grants.
    pub fn verify_signature(&self, keys: &[String], revoked: &[String]) -> Result<(), String> {
        let g = &self.grant;
        let c = &g.context;
        if [
            &c.tenant,
            &c.principal,
            &c.task_id,
            &c.purpose,
            &c.agent,
            &g.manager,
            &g.nonce,
            &self.key_id,
        ]
        .iter()
        .any(|s| !valid_id(s, 128))
            || c.workspace.is_empty()
            || c.workspace.len() > 4096
            || c.workspace.chars().any(char::is_control)
            || g.manager == c.principal
            || [
                &c.work_contract_digest,
                &c.policy_digest,
                &c.mcp_contract_digest,
                &c.delegation_digest,
                &g.prompt_digest,
            ]
            .iter()
            .any(|s| !digest(s))
            || g.expires_at <= g.issued_at
            || g.expires_at - g.issued_at > MAX_ASSIGNMENT_TTL
        {
            return Err("MCP_ASSIGNMENT_INVALID".into());
        }
        verify_signature_with_revoked(
            keys,
            revoked,
            &self.key_id,
            &g.signing_bytes()?,
            &self.signature,
        )
        .map_err(|_| "MCP_ASSIGNMENT_SIGNATURE_DENIED".into())
    }
    pub fn verify(
        &self,
        expected: &Context,
        prompt: Option<&str>,
        keys: &[String],
        revoked: &[String],
        now: u64,
        authority_expiry: u64,
    ) -> Result<(), String> {
        self.verify_signature(keys, revoked)?;
        if &self.grant.context != expected {
            return Err("MCP_ASSIGNMENT_CONTEXT_MISMATCH".into());
        }
        if self.grant.issued_at > now
            || self.grant.expires_at <= now
            || self.grant.expires_at > authority_expiry
        {
            return Err("MCP_ASSIGNMENT_EXPIRED_OR_INVALID".into());
        }
        if prompt.is_some_and(|p| sha256_hex(p.as_bytes()) != self.grant.prompt_digest) {
            return Err("MCP_ASSIGNMENT_PROMPT_MISMATCH".into());
        }
        Ok(())
    }
}
impl Revocation {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        bytes(REVOKE_DOMAIN, self)
    }
}
impl SignedRevocation {
    pub fn verify(
        &self,
        grant: &SignedGrant,
        keys: &[String],
        revoked: &[String],
        now: u64,
    ) -> Result<(), String> {
        grant.verify_signature(keys, revoked)?;
        let r = &self.revocation;
        if self.key_id != grant.key_id
            || r.tenant != grant.grant.context.tenant
            || r.task_id != grant.grant.context.task_id
            || r.assignment_digest != grant.digest()?
            || r.issued_at > now
            || r.issued_at < grant.grant.issued_at
        {
            return Err("MCP_ASSIGNMENT_REVOCATION_SCOPE_MISMATCH".into());
        }
        verify_signature_with_revoked(
            keys,
            revoked,
            &self.key_id,
            &r.signing_bytes()?,
            &self.signature,
        )
        .map_err(|_| "MCP_ASSIGNMENT_REVOCATION_SIGNATURE_DENIED".into())
    }
}

/// Independent attestation of the exact immutable candidate and verified evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionContext {
    pub tenant: String,
    pub task_id: String,
    pub assignment_digest: String,
    pub binding_digest: String,
    pub epoch: u64,
    pub checkpoint_digest: String,
    pub evidence_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionCertificate {
    pub context: CompletionContext,
    pub verifier: String,
    pub issued_at: u64,
    pub expires_at: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedCompletion {
    pub certificate: CompletionCertificate,
    pub key_id: String,
    pub signature: String,
}
impl CompletionCertificate {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        bytes(b"jani.mcp-completion/v1\0", self)
    }
}
impl SignedCompletion {
    pub fn verify(
        &self,
        expected: &CompletionContext,
        assignment: &SignedGrant,
        keys: &[String],
        revoked: &[String],
        now: u64,
    ) -> Result<(), String> {
        let c = &self.certificate;
        if &c.context != expected
            || expected.epoch == 0
            || !valid_id(&c.verifier, 128)
            || !valid_id(&self.key_id, 128)
            || c.verifier == assignment.grant.manager
            || c.verifier == assignment.grant.context.principal
            || expected.assignment_digest != assignment.digest()?
            || expected.tenant != assignment.grant.context.tenant
            || expected.task_id != assignment.grant.context.task_id
            || [
                &expected.binding_digest,
                &expected.checkpoint_digest,
                &expected.evidence_digest,
            ]
            .iter()
            .any(|d| !digest(d))
            || c.issued_at < assignment.grant.issued_at
            || c.issued_at > now
            || c.expires_at <= now
            || c.expires_at <= c.issued_at
            || c.expires_at > assignment.grant.expires_at
        {
            return Err("MCP_COMPLETION_CONTEXT_OR_LIFETIME_DENIED".into());
        }
        verify_signature_with_revoked(
            keys,
            revoked,
            &self.key_id,
            &c.signing_bytes()?,
            &self.signature,
        )
        .map_err(|_| "MCP_COMPLETION_SIGNATURE_DENIED".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (SignedGrant, Vec<String>) {
        let grant = Grant {
            context: Context {
                tenant: "tenant".into(),
                principal: "employee".into(),
                task_id: "task".into(),
                workspace: "/work".into(),
                purpose: "READ".into(),
                agent: "jani".into(),
                work_contract_digest: "a".repeat(64),
                policy_digest: "b".repeat(64),
                mcp_contract_digest: "c".repeat(64),
                delegation_digest: "d".repeat(64),
            },
            manager: "manager".into(),
            nonce: "nonce".into(),
            prompt_digest: sha256_hex(b"read"),
            issued_at: 100,
            expires_at: 200,
        };
        let seed = "11".repeat(32);
        let signed = SignedGrant {
            signature: crate::crypto::sign_hex(&seed, &grant.signing_bytes().unwrap()).unwrap(),
            key_id: "manager-key".into(),
            grant,
        };
        let keys = vec![format!(
            "manager-key:{}",
            crate::crypto::public_key_hex(&seed).unwrap()
        )];
        (signed, keys)
    }
    #[test]
    fn signed_context_lifetime_prompt_and_revocation_are_bound() {
        let (signed, keys) = fixture();
        let context = &signed.grant.context;
        assert!(signed
            .verify(context, Some("read"), &keys, &[], 150, 200)
            .is_ok());
        assert!(signed
            .verify(context, Some("other"), &keys, &[], 150, 200)
            .is_err());
        assert!(signed.verify(context, None, &keys, &[], 200, 200).is_err());
        assert!(signed.verify(context, None, &keys, &[], 99, 200).is_err());
        assert!(signed.verify(context, None, &keys, &[], 150, 199).is_err());
        assert!(signed
            .verify(context, None, &keys, &["manager-key".into()], 150, 200)
            .is_err());
        for field in [
            "tenant",
            "principal",
            "taskId",
            "workspace",
            "purpose",
            "agent",
            "workContractDigest",
            "policyDigest",
            "mcpContractDigest",
            "delegationDigest",
        ] {
            let mut v = serde_json::to_value(context).unwrap();
            v[field] = serde_json::json!("different");
            let altered: Context = serde_json::from_value(v).unwrap();
            assert!(
                signed.verify(&altered, None, &keys, &[], 150, 200).is_err(),
                "{field}"
            );
        }
        let revocation = Revocation {
            tenant: context.tenant.clone(),
            task_id: context.task_id.clone(),
            assignment_digest: signed.digest().unwrap(),
            issued_at: 201,
        };
        let rev = SignedRevocation {
            signature: crate::crypto::sign_hex(
                &"11".repeat(32),
                &revocation.signing_bytes().unwrap(),
            )
            .unwrap(),
            key_id: "manager-key".into(),
            revocation,
        };
        assert!(rev.verify(&signed, &keys, &[], 202).is_ok());
        assert!(rev.verify(&signed, &keys, &[], 200).is_err());
        let mut changed = rev.clone();
        changed.revocation.assignment_digest = "e".repeat(64);
        assert!(changed.verify(&signed, &keys, &[], 202).is_err());
        let mut forged = rev;
        forged.signature = "00".repeat(64);
        assert!(forged.verify(&signed, &keys, &[], 202).is_err());
    }
}
