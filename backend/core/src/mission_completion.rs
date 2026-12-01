//! Versioned, independent completion certificate for one mission run (proposal 08, R1c).
//!
//! The existing v1 completion ([`crate::mcp_assignment::SignedCompletion`]) is unchanged. A managed
//! run additionally needs this certificate, which binds the run to the exact signed run binding, the
//! exact acceptance checks of the materialized contract, one evidence digest per check, and the v1
//! completion it extends. Nothing in it is taken from the agent: the verifier recomputes every digest
//! from the supplied documents and compares. Signing happens outside the runtime, in a trust domain
//! of its own (domain prefix and key list), distinct from the grant, binding and v1 completion.
use crate::crypto::{canonical_serialize, verify_signature_with_revoked};
use crate::mcp_assignment::{CompletionContext, SignedCompletion, SignedGrant};
use crate::mission_run::{MissionRunContext, SignedMissionRunBinding};
use crate::types::{sha256_hex, valid_id, AcceptanceCheck};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const DOMAIN: &[u8] = b"jani.mission-completion/v1\0";
const ACCEPTANCE_DOMAIN: &[u8] = b"jani.mission-acceptance/v1\0";
const EVIDENCE_DOMAIN: &[u8] = b"jani.mission-evidence/v1\0";
const MAX_CHECKS: usize = 64;

/// Evidence produced for one acceptance check, as a digest of a verified source receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceItem {
    pub check_id: String,
    pub receipt_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MissionCompletionContext {
    pub tenant: String,
    pub department: String,
    pub mission: String,
    pub revision: u32,
    pub task_id: String,
    pub run_context_digest: String,
    pub binding_digest: String,
    pub completion_digest: String,
    pub acceptance_digest: String,
    pub evidence_digest: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MissionCompletion {
    pub context: MissionCompletionContext,
    pub verifier: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedMissionCompletion {
    pub completion: MissionCompletion,
    pub key_id: String,
    pub signature: String,
}

impl MissionCompletion {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(canonical_serialize(self)?);
        Ok(bytes)
    }
}

fn digest_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn domain_digest<T: Serialize>(domain: &[u8], value: &T) -> Result<String, String> {
    let mut bytes = domain.to_vec();
    bytes.extend(canonical_serialize(value)?);
    Ok(sha256_hex(&bytes))
}

/// Digest of the exact acceptance checks, in contract order. A removed, added, reordered or edited
/// check changes it.
pub fn acceptance_digest(checks: &[AcceptanceCheck]) -> Result<String, String> {
    if checks.is_empty() || checks.len() > MAX_CHECKS {
        return Err("MISSION_COMPLETION_ACCEPTANCE_INVALID".into());
    }
    domain_digest(ACCEPTANCE_DOMAIN, &checks)
}

/// Digest of the evidence set. It requires exactly one well-formed item for every acceptance check:
/// a missing item (the agent claims success without evidence), a duplicate, or an item for a check
/// that does not exist is refused instead of being ignored.
pub fn evidence_digest(
    checks: &[AcceptanceCheck],
    items: &[EvidenceItem],
) -> Result<String, String> {
    acceptance_digest(checks)?;
    let mut by_id = BTreeMap::new();
    for item in items {
        if !valid_id(&item.check_id, 128)
            || !digest_ok(&item.receipt_digest)
            || by_id
                .insert(item.check_id.as_str(), &item.receipt_digest)
                .is_some()
        {
            return Err("MISSION_COMPLETION_EVIDENCE_INVALID".into());
        }
    }
    let wanted: Vec<&str> = checks.iter().map(|c| c.id.as_str()).collect();
    if by_id.len() != wanted.len() || wanted.iter().any(|id| !by_id.contains_key(id)) {
        return Err("MISSION_COMPLETION_EVIDENCE_INCOMPLETE".into());
    }
    // Evidence is bound in check order, so reordering the checks is also visible.
    let ordered: Vec<(&str, &String)> = wanted.iter().map(|id| (*id, by_id[id])).collect();
    domain_digest(EVIDENCE_DOMAIN, &ordered)
}

/// Everything a verifier recomputes from. None of it is read from the certificate being checked.
pub struct Subject<'a> {
    pub run: &'a MissionRunContext,
    pub binding: &'a SignedMissionRunBinding,
    pub grant: &'a SignedGrant,
    pub v1_context: &'a CompletionContext,
    pub v1_completion: &'a SignedCompletion,
    pub checks: &'a [AcceptanceCheck],
    pub evidence: &'a [EvidenceItem],
}

/// Trust domains: five independent key lists, none accepted in place of another.
pub struct Keys<'a> {
    pub grant: &'a [String],
    pub binding: &'a [String],
    pub v1_completion: &'a [String],
    pub mission_completion: &'a [String],
    pub revoked: &'a [String],
}

impl Subject<'_> {
    /// The context the certificate must carry for this exact run, recomputed here.
    pub fn expected(&self) -> Result<MissionCompletionContext, String> {
        let run = self.run;
        Ok(MissionCompletionContext {
            tenant: run.tenant.clone(),
            department: run.department.clone(),
            mission: run.mission.clone(),
            revision: run.revision,
            task_id: run.task_id.clone(),
            run_context_digest: sha256_hex(&canonical_serialize(run)?),
            binding_digest: self.binding.digest()?,
            completion_digest: sha256_hex(&canonical_serialize(self.v1_completion)?),
            acceptance_digest: acceptance_digest(self.checks)?,
            evidence_digest: evidence_digest(self.checks, self.evidence)?,
        })
    }
}

impl SignedMissionCompletion {
    pub fn verify_signature(&self, keys: &[String], revoked: &[String]) -> Result<(), String> {
        let c = &self.completion;
        let x = &c.context;
        if [
            &x.tenant,
            &x.department,
            &x.mission,
            &x.task_id,
            &c.verifier,
            &c.nonce,
            &self.key_id,
        ]
        .iter()
        .any(|s| !valid_id(s, 128))
            || x.revision == 0
            || [
                &x.run_context_digest,
                &x.binding_digest,
                &x.completion_digest,
                &x.acceptance_digest,
                &x.evidence_digest,
            ]
            .iter()
            .any(|s| !digest_ok(s))
            || c.expires_at <= c.issued_at
        {
            return Err("MISSION_COMPLETION_INVALID".into());
        }
        verify_signature_with_revoked(
            keys,
            revoked,
            &self.key_id,
            &c.signing_bytes()?,
            &self.signature,
        )
        .map_err(|_| "MISSION_COMPLETION_SIGNATURE_DENIED".into())
    }

    /// Full check. It verifies, in order, the run binding against the grant, the v1 completion, then
    /// this certificate against a context recomputed from `subject`, and finally the verifier's
    /// independence from the person who asked for the run and the manager who approved it.
    pub fn verify(&self, subject: &Subject<'_>, keys: &Keys<'_>, now: u64) -> Result<(), String> {
        let expected = subject.expected()?;
        self.verify_signature(keys.mission_completion, keys.revoked)?;
        let c = &self.completion;
        if c.context != expected {
            return Err("MISSION_COMPLETION_CONTEXT_MISMATCH".into());
        }
        subject.grant.verify_signature(keys.grant, keys.revoked)?;
        subject
            .binding
            .verify(subject.run, subject.grant, keys.binding, keys.revoked, now)?;
        subject.v1_completion.verify(
            subject.v1_context,
            subject.grant,
            keys.v1_completion,
            keys.revoked,
            now,
        )?;
        let v1 = &subject.v1_completion.certificate;
        let b = &subject.binding.binding;
        if subject.v1_context.tenant != subject.run.tenant
            || subject.v1_context.task_id != subject.run.task_id
            || c.verifier != v1.verifier
            || c.verifier == b.manager
            || c.verifier == subject.run.initiator
            || self.key_id == subject.v1_completion.key_id
            || self.key_id == subject.binding.key_id
            || c.issued_at < b.issued_at
            || c.issued_at > now
            || c.expires_at <= now
            || c.expires_at > subject.grant.grant.expires_at
        {
            return Err("MISSION_COMPLETION_INDEPENDENCE_OR_LIFETIME_DENIED".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{public_key_hex, sign_hex};
    use crate::mcp_assignment::{CompletionCertificate, Context as GrantContext, Grant};
    use crate::mission_run::{grant_context_digest, MissionRunBinding};

    fn seed(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }
    fn keys_for(id: &str, n: u8) -> Vec<String> {
        vec![format!("{id}:{}", public_key_hex(&seed(n)).unwrap())]
    }

    fn checks() -> Vec<AcceptanceCheck> {
        serde_json::from_value(serde_json::json!([
            {"id":"news","kind":"mcp_verified_read","pattern":"mcp.news.read","path":"mcp:source:news"},
            {"id":"wire","kind":"mcp_verified_read","pattern":"mcp.wire.read","path":"mcp:source:wire"}
        ]))
        .unwrap()
    }
    fn evidence() -> Vec<EvidenceItem> {
        vec![
            EvidenceItem {
                check_id: "news".into(),
                receipt_digest: "a".repeat(64),
            },
            EvidenceItem {
                check_id: "wire".into(),
                receipt_digest: "b".repeat(64),
            },
        ]
    }

    struct Fx {
        run: MissionRunContext,
        binding: SignedMissionRunBinding,
        grant: SignedGrant,
        v1_context: CompletionContext,
        v1: SignedCompletion,
        checks: Vec<AcceptanceCheck>,
        evidence: Vec<EvidenceItem>,
        cert: SignedMissionCompletion,
    }

    fn sign_binding(b: MissionRunBinding) -> SignedMissionRunBinding {
        SignedMissionRunBinding {
            signature: sign_hex(&seed(2), &b.signing_bytes().unwrap()).unwrap(),
            key_id: "binding-key".into(),
            binding: b,
        }
    }
    fn sign_v1(c: CompletionCertificate) -> SignedCompletion {
        SignedCompletion {
            signature: sign_hex(&seed(3), &c.signing_bytes().unwrap()).unwrap(),
            key_id: "v1-key".into(),
            certificate: c,
        }
    }
    fn sign_cert(c: MissionCompletion) -> SignedMissionCompletion {
        SignedMissionCompletion {
            signature: sign_hex(&seed(4), &c.signing_bytes().unwrap()).unwrap(),
            key_id: "mission-key".into(),
            completion: c,
        }
    }

    fn fx() -> Fx {
        let gc = GrantContext {
            tenant: "acme".into(),
            principal: "alice".into(),
            task_id: "task-1".into(),
            workspace: "/work".into(),
            purpose: "news-brief".into(),
            agent: "jani".into(),
            work_contract_digest: "3".repeat(64),
            policy_digest: "4".repeat(64),
            mcp_contract_digest: "5".repeat(64),
            delegation_digest: "6".repeat(64),
        };
        let grant = Grant {
            context: gc.clone(),
            manager: "manager".into(),
            nonce: "g".into(),
            prompt_digest: sha256_hex(b"p"),
            issued_at: 100,
            expires_at: 400,
        };
        let grant = SignedGrant {
            signature: sign_hex(&seed(1), &grant.signing_bytes().unwrap()).unwrap(),
            key_id: "grant-key".into(),
            grant,
        };
        let run = MissionRunContext {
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
            grant_context_digest: grant_context_digest(&gc).unwrap(),
        };
        let binding = sign_binding(MissionRunBinding {
            context: run.clone(),
            manager: "manager".into(),
            nonce: "run".into(),
            issued_at: 120,
            expires_at: 300,
        });
        let v1_context = CompletionContext {
            tenant: "acme".into(),
            task_id: "task-1".into(),
            assignment_digest: grant.digest().unwrap(),
            binding_digest: "7".repeat(64),
            epoch: 1,
            checkpoint_digest: "8".repeat(64),
            evidence_digest: "9".repeat(64),
        };
        let v1 = sign_v1(CompletionCertificate {
            context: v1_context.clone(),
            verifier: "auditor".into(),
            issued_at: 150,
            expires_at: 350,
        });
        let checks = checks();
        let evidence = evidence();
        let mut f = Fx {
            run,
            binding,
            grant,
            v1_context,
            v1,
            checks,
            evidence,
            cert: placeholder(),
        };
        let ctx = f.subject().expected().unwrap();
        f.cert = sign_cert(MissionCompletion {
            context: ctx,
            verifier: "auditor".into(),
            nonce: "c1".into(),
            issued_at: 160,
            expires_at: 340,
        });
        f
    }
    fn placeholder() -> SignedMissionCompletion {
        SignedMissionCompletion {
            completion: MissionCompletion {
                context: MissionCompletionContext {
                    tenant: "t".into(),
                    department: "d".into(),
                    mission: "m".into(),
                    revision: 1,
                    task_id: "x".into(),
                    run_context_digest: "0".repeat(64),
                    binding_digest: "0".repeat(64),
                    completion_digest: "0".repeat(64),
                    acceptance_digest: "0".repeat(64),
                    evidence_digest: "0".repeat(64),
                },
                verifier: "v".into(),
                nonce: "n".into(),
                issued_at: 1,
                expires_at: 2,
            },
            key_id: "k".into(),
            signature: String::new(),
        }
    }
    impl Fx {
        fn subject(&self) -> Subject<'_> {
            Subject {
                run: &self.run,
                binding: &self.binding,
                grant: &self.grant,
                v1_context: &self.v1_context,
                v1_completion: &self.v1,
                checks: &self.checks,
                evidence: &self.evidence,
            }
        }
    }
    struct K {
        grant: Vec<String>,
        binding: Vec<String>,
        v1: Vec<String>,
        mission: Vec<String>,
    }
    fn k() -> K {
        K {
            grant: keys_for("grant-key", 1),
            binding: keys_for("binding-key", 2),
            v1: keys_for("v1-key", 3),
            mission: keys_for("mission-key", 4),
        }
    }
    fn check(
        f: &Fx,
        subject: &Subject<'_>,
        cert: &SignedMissionCompletion,
        k: &K,
        revoked: &[String],
        now: u64,
    ) -> Result<(), String> {
        let _ = f;
        cert.verify(
            subject,
            &Keys {
                grant: &k.grant,
                binding: &k.binding,
                v1_completion: &k.v1,
                mission_completion: &k.mission,
                revoked,
            },
            now,
        )
    }

    #[test]
    fn authentic_certificate_verifies() {
        let f = fx();
        check(&f, &f.subject(), &f.cert, &k(), &[], 200).unwrap();
    }

    #[test]
    fn success_without_exact_evidence_cannot_even_be_digested() {
        let f = fx();
        let one = &f.evidence[..1];
        assert_eq!(
            evidence_digest(&f.checks, one).unwrap_err(),
            "MISSION_COMPLETION_EVIDENCE_INCOMPLETE"
        );
        assert!(evidence_digest(&f.checks, &[]).is_err());
        let mut extra = f.evidence.clone();
        extra.push(EvidenceItem {
            check_id: "other".into(),
            receipt_digest: "c".repeat(64),
        });
        assert!(evidence_digest(&f.checks, &extra).is_err());
        let mut dup = f.evidence.clone();
        dup[1].check_id = "news".into();
        assert_eq!(
            evidence_digest(&f.checks, &dup).unwrap_err(),
            "MISSION_COMPLETION_EVIDENCE_INVALID"
        );
        let mut bad = f.evidence.clone();
        bad[0].receipt_digest = "short".into();
        assert!(evidence_digest(&f.checks, &bad).is_err());
        assert!(acceptance_digest(&[]).is_err());
        // The same evidence in a different digest is a different set; checks order is bound too.
        let mut swapped = f.evidence.clone();
        swapped[0].receipt_digest = "d".repeat(64);
        assert_ne!(
            evidence_digest(&f.checks, &swapped).unwrap(),
            evidence_digest(&f.checks, &f.evidence).unwrap()
        );
        let mut reordered = f.checks.clone();
        reordered.reverse();
        assert_ne!(
            acceptance_digest(&reordered).unwrap(),
            acceptance_digest(&f.checks).unwrap()
        );
    }

    #[test]
    fn replay_on_another_task_revision_checks_evidence_binding_or_completion_is_refused() {
        let f = fx();
        let keys = k();
        let expect_mismatch = |subject: &Subject<'_>| {
            assert_eq!(
                check(&f, subject, &f.cert, &keys, &[], 200).unwrap_err(),
                "MISSION_COMPLETION_CONTEXT_MISMATCH"
            );
        };
        let mut run = f.run.clone();
        run.task_id = "task-2".into();
        expect_mismatch(&Subject {
            run: &run,
            ..f.subject()
        });
        let mut run = f.run.clone();
        run.revision = 2;
        expect_mismatch(&Subject {
            run: &run,
            ..f.subject()
        });
        let mut run = f.run.clone();
        run.input_digest = "e".repeat(64);
        expect_mismatch(&Subject {
            run: &run,
            ..f.subject()
        });
        let mut narrowed = f.checks.clone();
        narrowed.pop();
        let ev = f.evidence[..1].to_vec();
        expect_mismatch(&Subject {
            checks: &narrowed,
            evidence: &ev,
            ..f.subject()
        });
        let mut edited = f.checks.clone();
        edited[0].pattern = Some("mcp.other.read".into());
        expect_mismatch(&Subject {
            checks: &edited,
            ..f.subject()
        });
        let mut ev = f.evidence.clone();
        ev[1].receipt_digest = "e".repeat(64);
        expect_mismatch(&Subject {
            evidence: &ev,
            ..f.subject()
        });
        let mut other_binding = f.binding.binding.clone();
        other_binding.nonce = "other".into();
        let other_binding = sign_binding(other_binding);
        expect_mismatch(&Subject {
            binding: &other_binding,
            ..f.subject()
        });
        let mut v1c = f.v1.certificate.clone();
        v1c.issued_at = 151;
        let v1 = sign_v1(v1c);
        expect_mismatch(&Subject {
            v1_completion: &v1,
            ..f.subject()
        });
        // Missing evidence never reaches the comparison at all.
        let short = f.evidence[..1].to_vec();
        assert!(check(
            &f,
            &Subject {
                evidence: &short,
                ..f.subject()
            },
            &f.cert,
            &keys,
            &[],
            200
        )
        .is_err());
    }

    #[test]
    fn tamper_wrong_key_revocation_and_trust_domain_mixing_are_refused() {
        let f = fx();
        let keys = k();
        let mut t = f.cert.clone();
        t.completion.nonce = "c2".into();
        assert_eq!(
            check(&f, &f.subject(), &t, &keys, &[], 200).unwrap_err(),
            "MISSION_COMPLETION_SIGNATURE_DENIED"
        );
        let mut wrong = k();
        wrong.mission = keys_for("mission-key", 9);
        assert!(check(&f, &f.subject(), &f.cert, &wrong, &[], 200).is_err());
        assert!(check(
            &f,
            &f.subject(),
            &f.cert,
            &keys,
            &["mission-key".into()],
            200
        )
        .is_err());
        let mut none = k();
        none.mission = vec![];
        assert!(check(&f, &f.subject(), &f.cert, &none, &[], 200).is_err());
        // Another document's signature or key list is not accepted for this certificate.
        let mut sw = f.cert.clone();
        sw.signature = f.v1.signature.clone();
        assert!(check(&f, &f.subject(), &sw, &keys, &[], 200).is_err());
        let mut mixed = k();
        mixed.mission = keys_for("mission-key", 3);
        assert!(check(&f, &f.subject(), &f.cert, &mixed, &[], 200).is_err());
        let mut mixed = k();
        mixed.v1 = keys_for("v1-key", 4);
        assert!(check(&f, &f.subject(), &f.cert, &mixed, &[], 200).is_err());
        let mut mixed = k();
        mixed.binding = keys_for("binding-key", 3);
        assert!(check(&f, &f.subject(), &f.cert, &mixed, &[], 200).is_err());
        let mut mixed = k();
        mixed.grant = keys_for("grant-key", 2);
        assert!(check(&f, &f.subject(), &f.cert, &mixed, &[], 200).is_err());
    }

    #[test]
    fn verifier_must_be_independent_and_lifetimes_bounded() {
        let f = fx();
        let keys = k();
        let reissue = |mutate: &dyn Fn(&mut MissionCompletion)| {
            let mut c = f.cert.completion.clone();
            mutate(&mut c);
            sign_cert(c)
        };
        for who in ["manager", "alice", "someone-else"] {
            let c = reissue(&|c| c.verifier = who.into());
            assert!(
                check(&f, &f.subject(), &c, &keys, &[], 200).is_err(),
                "{who}"
            );
        }
        for (issued, expires, now) in [
            (100, 340, 200),
            (160, 401, 200),
            (160, 190, 200),
            (210, 340, 200),
            (160, 340, 345),
        ] {
            let c = reissue(&|c| {
                c.issued_at = issued;
                c.expires_at = expires;
            });
            assert!(
                check(&f, &f.subject(), &c, &keys, &[], now).is_err(),
                "{issued} {expires} {now}"
            );
        }
        // The certificate cannot share a key identity with the documents it extends.
        let mut same = f.cert.clone();
        same.key_id = "v1-key".into();
        same.signature = sign_hex(&seed(3), &same.completion.signing_bytes().unwrap()).unwrap();
        let mut k2 = k();
        k2.mission = keys_for("v1-key", 3);
        assert!(check(&f, &f.subject(), &same, &k2, &[], 200).is_err());
        let mut shared = f.cert.clone();
        shared.key_id = "binding-key".into();
        shared.signature = sign_hex(&seed(4), &shared.completion.signing_bytes().unwrap()).unwrap();
        let mut k3 = k();
        k3.mission = keys_for("binding-key", 4);
        assert_eq!(
            check(&f, &f.subject(), &shared, &k3, &[], 200).unwrap_err(),
            "MISSION_COMPLETION_INDEPENDENCE_OR_LIFETIME_DENIED"
        );
        // A binding or grant that no longer verifies breaks the chain.
        assert!(check(
            &f,
            &f.subject(),
            &f.cert,
            &keys,
            &["binding-key".into()],
            200
        )
        .is_err());
        assert!(check(&f, &f.subject(), &f.cert, &keys, &["grant-key".into()], 200).is_err());
        assert!(check(&f, &f.subject(), &f.cert, &keys, &["v1-key".into()], 200).is_err());
    }
}
