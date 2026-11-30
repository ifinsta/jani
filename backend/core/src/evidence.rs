//! Verified, read-only evidence summary. No model output or tool payload is trusted.
use crate::journal;
use crate::types::{self, AuditEvent, VerificationReceipt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, io::Read, path::Path};

pub fn receipt(state_dir: &Path, run_id: &str) -> Result<Value, String> {
    receipt_with_verifier_keys(state_dir, run_id, &[], &[])
}

pub fn receipt_with_verifier_keys(
    state_dir: &Path,
    run_id: &str,
    verifier_keys: &[String],
    revoked_keys: &[String],
) -> Result<Value, String> {
    let events = journal::read_verified_events(&state_dir.join(journal::JOURNAL_FILE))?;
    let mut out = receipt_from_verified_events(&events, run_id)?;
    attach_run_certification(
        state_dir,
        &events,
        run_id,
        verifier_keys,
        revoked_keys,
        &mut out,
    )?;
    let Some(task_id) = out.get("taskId").and_then(Value::as_str).map(str::to_owned) else {
        return Ok(out);
    };
    let Some(tenant_id) = out
        .get("tenantId")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return Ok(out);
    };
    let Ok(vpath) = types::verification_receipt_path(state_dir, &task_id) else {
        return Ok(out);
    };
    if !vpath.is_file() {
        return Ok(out);
    }
    let Some(map) = out.as_object_mut() else {
        return Ok(out);
    };
    match VerificationReceipt::load(&vpath) {
        Ok(vr) if vr.tenant_id == tenant_id && vr.task_id == task_id => {
            map.insert("verificationPresent".into(), json!(true));
            map.insert("verificationPassed".into(), json!(vr.passed));
            map.insert("verificationSigned".into(), json!(vr.signature.is_some()));
            map.insert("verificationReceipt".into(), json!(vr));
            if verifier_keys.is_empty() {
                map.insert(
                    "verificationUnverifiedReason".into(),
                    json!("legacy receipt has no run binding"),
                );
                map.insert(
                    "legacyVerificationUnverifiedReason".into(),
                    json!("no --verifier-key configured to verify receipt signature"),
                );
            } else {
                match vr.verify_with_revoked(verifier_keys, revoked_keys) {
                    Ok(()) => {
                        map.insert("legacyVerificationSignatureVerified".into(), json!(true));
                        map.insert("verificationUnverifiedReason".into(), json!("legacy task receipt does not bind the exact run, source or acceptance baseline"));
                    }
                    Err(err) => {
                        map.insert("verificationError".into(), json!(err));
                    }
                }
            }
        }
        Ok(_) => {
            map.insert(
                "verificationError".into(),
                json!("verification receipt tenant or task does not match run"),
            );
        }
        Err(err) => {
            map.insert("verificationError".into(), json!(err));
        }
    }
    Ok(out)
}

/// Independent reviewer attestation for one exact observed run. This is
/// distinct from the legacy, task-scoped VerificationReceipt. Signing keys
/// must be held outside the executing agent and provisioned by a trusted host.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunCertification {
    pub version: String,
    pub tenant: String,
    pub task: String,
    pub run: String,
    pub journal_tail: String,
    pub reviewer: String,
    pub source_sha256: String,
    pub acceptance_sha256: String,
    pub runtime_sha256: String,
    pub regression_sha256: String,
    pub checks_executed: u64,
    pub checks_passed: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub signature: Option<types::VerificationSignature>,
}

impl RunCertification {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, String> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        let mut bytes = b"jani.run-certification/v1\0".to_vec();
        bytes.extend(crate::crypto::canonical_serialize(&unsigned)?);
        Ok(bytes)
    }
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A digest-derived filename never embeds an untrusted run ID.
pub fn certification_path(state: &Path, run: &str) -> std::path::PathBuf {
    state
        .join("run-certifications")
        .join(format!("{}.json", types::sha256_hex(run.as_bytes())))
}

fn attach_run_certification(
    state: &Path,
    events: &[AuditEvent],
    run: &str,
    keys: &[String],
    revoked: &[String],
    out: &mut Value,
) -> Result<(), String> {
    let path = certification_path(state, run);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err("cannot inspect run certification".into()),
    };
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return Err("invalid run certification file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| "cannot open run certification")?
        .take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read run certification")?;
    if bytes.len() > 64 * 1024 {
        return Err("run certification exceeds size limit".into());
    }
    let cert: RunCertification =
        serde_json::from_slice(&bytes).map_err(|_| "invalid run certification")?;
    let now = types::now_unix();
    let run_events: Vec<_> = events.iter().filter(|e| e.run_id == run).collect();
    let last = run_events.last().ok_or("missing run events")?;
    let independent = !cert.reviewer.is_empty()
        && cert.reviewer.len() <= 128
        && !run_events
            .iter()
            .any(|e| e.actor_id == cert.reviewer || e.worker_id == cert.reviewer);
    let valid = cert.version == "jani.run-certification/v1"
        && cert.tenant == last.tenant_id
        && cert.task == last.task_id
        && cert.run == run
        && cert.journal_tail == last.event_digest
        && out["modelStatus"] == "recorded_model_complete"
        && independent
        && [
            &cert.journal_tail,
            &cert.source_sha256,
            &cert.acceptance_sha256,
            &cert.runtime_sha256,
            &cert.regression_sha256,
        ]
        .iter()
        .all(|s| digest(s))
        && cert.checks_executed > 0
        && cert.checks_executed == cert.checks_passed
        && cert.issued_at >= last.timestamp
        && cert.issued_at <= now
        && cert.expires_at > now
        && cert.expires_at.saturating_sub(cert.issued_at) <= 86_400;
    let verified = valid
        && cert.signature.as_ref().is_some_and(|sig| {
            sig.key_id == cert.reviewer
                && crate::crypto::verify_signature_with_revoked(
                    keys,
                    revoked,
                    &sig.key_id,
                    &cert.signing_bytes().unwrap_or_default(),
                    &sig.value,
                )
                .is_ok()
        });
    out["runCertificationPresent"] = json!(true);
    out["independentAttestationVerified"] = json!(verified);
    // The signed artifact digests are reviewer assertions. This reader has
    // not retrieved the artifacts or compared the acceptance baseline with a
    // separate authority. Do not claim that the actual outcome was verified.
    out["outcomeVerified"] = json!(false);
    if verified {
        out["runCertificationDigest"] = json!(types::sha256_hex(&bytes));
        out["certificationStatus"] = json!("signed_exact_run_attestation_artifacts_unverified");
    } else {
        out["certificationStatus"] = json!("invalid_expired_or_untrusted_attestation");
    }
    Ok(())
}

pub fn receipt_from_verified_events(events: &[AuditEvent], run_id: &str) -> Result<Value, String> {
    if run_id.is_empty() || run_id.len() > 256 || run_id.chars().any(char::is_control) {
        return Err("run ID must be 1..=256 printable bytes".into());
    }
    let events: Vec<&AuditEvent> = events
        .iter()
        .filter(|event| event.run_id == run_id)
        .collect();
    if events.is_empty() {
        return Err(format!("no audited events for run '{run_id}'"));
    }
    let mut model_status = "unknown_requires_reconciliation";
    let mut denials = 0usize;
    let mut invocations = std::collections::BTreeSet::new();
    for event in &events {
        if event.decision == crate::journal::decision::DENY {
            denials += 1;
        }
        if event.invocation_id != "run" && !event.invocation_id.is_empty() {
            invocations.insert(event.invocation_id.as_str());
        }
        if event.action == crate::tools::action::AGENT_RUN {
            model_status = match event.decision.as_str() {
                crate::journal::decision::STARTED => "unknown_requires_reconciliation",
                crate::journal::decision::COMPLETED => "recorded_model_complete",
                crate::journal::decision::FAILED => "recorded_model_failed",
                _ => model_status,
            };
        }
    }
    let first = events.first().expect("nonempty verified run");
    let last = events.last().expect("nonempty verified run");
    if events
        .iter()
        .any(|event| event.tenant_id != first.tenant_id || event.task_id != first.task_id)
    {
        return Err("run ID was reused across tenant/task boundaries".into());
    }
    Ok(json!({
        "schemaVersion": "jani.run-evidence/v1",
        "tenantId": first.tenant_id,
        "taskId": first.task_id,
        "runId": run_id,
        "modelStatus": model_status,
        "journalChainVerified": true,
        "auditEventCount": events.len(),
        "decisionDenials": denials,
        "observedInvocationIds": invocations.len(),
        "lastRunEventDigest": last.event_digest,
        "outcomeVerified": false,
        "independentAttestationVerified": false,
        "effectsReconciled": false,
        "safeToAutoReplay": false,
        "caveat": "Audit integrity and a model completion are not independent test verification, side-effect reconciliation or a signed attestation."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{EventInput, Journal};
    use crate::types::{new_id, Classification};
    use std::fs;

    #[test]
    fn receipt_is_audit_integrity_only_not_a_claim_of_verified_work() {
        let root = std::env::temp_dir().join(format!("jani-evidence-{}", new_id("test")));
        fs::create_dir_all(&root).unwrap();
        let mut journal = Journal::open(&root).unwrap();
        for decision in ["started", "completed"] {
            journal
                .record(EventInput {
                    tenant_id: "tenant",
                    task_id: "task",
                    run_id: "run",
                    invocation_id: "run",
                    actor_id: "operator",
                    worker_id: "operator",
                    action: "agent.run",
                    resource_digest: "digest",
                    decision,
                    reason_code: "test",
                    policy_revision: "runtime",
                    approval_id: None,
                    sandbox_receipt_id: None,
                    data_classification: Classification::Internal,
                })
                .unwrap();
        }
        let proof = receipt(&root, "run").unwrap();
        assert_eq!(proof["journalChainVerified"], true);
        assert_eq!(proof["modelStatus"], "recorded_model_complete");
        assert_eq!(proof["outcomeVerified"], false);
        assert_eq!(proof["effectsReconciled"], false);
        assert_eq!(proof["safeToAutoReplay"], false);
        drop(journal);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn independent_attestation_binds_exact_run_and_rejects_replay() {
        use ed25519_dalek::{Signer, SigningKey};
        let root = std::env::temp_dir().join(format!("jani-run-cert-{}", new_id("test")));
        fs::create_dir_all(&root).unwrap();
        let mut journal = Journal::open(&root).unwrap();
        for run in ["run-a", "run-b"] {
            journal
                .record(EventInput {
                    tenant_id: "tenant",
                    task_id: "task",
                    run_id: run,
                    invocation_id: "run",
                    actor_id: "worker",
                    worker_id: "worker",
                    action: "agent.run",
                    resource_digest: "digest",
                    decision: "completed",
                    reason_code: "fixture",
                    policy_revision: "runtime",
                    approval_id: None,
                    sandbox_receipt_id: None,
                    data_classification: Classification::Internal,
                })
                .unwrap();
        }
        drop(journal);
        let events = journal::read_verified_events(&root.join(journal::JOURNAL_FILE)).unwrap();
        let observed = receipt_from_verified_events(&events, "run-a").unwrap();
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let trust = vec![format!(
            "reviewer:{}",
            hex::encode(key.verifying_key().to_bytes())
        )];
        let now = types::now_unix();
        let mut cert = RunCertification {
            version: "jani.run-certification/v1".into(),
            tenant: "tenant".into(),
            task: "task".into(),
            run: "run-a".into(),
            journal_tail: observed["lastRunEventDigest"].as_str().unwrap().into(),
            reviewer: "reviewer".into(),
            source_sha256: "a".repeat(64),
            acceptance_sha256: "b".repeat(64),
            runtime_sha256: "c".repeat(64),
            regression_sha256: "d".repeat(64),
            checks_executed: 3,
            checks_passed: 3,
            issued_at: now,
            expires_at: now + 300,
            signature: None,
        };
        let sign = |cert: &mut RunCertification| {
            cert.signature = Some(types::VerificationSignature {
                key_id: cert.reviewer.clone(),
                value: hex::encode(key.sign(&cert.signing_bytes().unwrap()).to_bytes()),
            });
        };
        sign(&mut cert);
        let path = certification_path(&root, "run-a");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let save =
            |cert: &RunCertification| fs::write(&path, serde_json::to_vec(cert).unwrap()).unwrap();
        save(&cert);
        let result = receipt_with_verifier_keys(&root, "run-a", &trust, &[]).unwrap();
        assert_eq!(result["independentAttestationVerified"], true);
        assert_eq!(result["outcomeVerified"], false);
        let replay = certification_path(&root, "run-b");
        fs::copy(&path, replay).unwrap();
        assert_eq!(
            receipt_with_verifier_keys(&root, "run-b", &trust, &[]).unwrap()
                ["independentAttestationVerified"],
            false
        );
        assert_eq!(
            receipt_with_verifier_keys(&root, "run-a", &trust, &["reviewer".into()]).unwrap()
                ["independentAttestationVerified"],
            false
        );
        let mut invalid = cert.clone();
        invalid.checks_executed = 0;
        invalid.checks_passed = 0;
        sign(&mut invalid);
        save(&invalid);
        assert_eq!(
            receipt_with_verifier_keys(&root, "run-a", &trust, &[]).unwrap()
                ["independentAttestationVerified"],
            false
        );
        let mut self_review = cert.clone();
        self_review.reviewer = "worker".into();
        sign(&mut self_review);
        save(&self_review);
        let self_trust = vec![format!(
            "worker:{}",
            hex::encode(key.verifying_key().to_bytes())
        )];
        assert_eq!(
            receipt_with_verifier_keys(&root, "run-a", &self_trust, &[]).unwrap()
                ["independentAttestationVerified"],
            false
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_signed_receipt_never_certifies_exact_run() {
        use crate::types::{VerificationReceipt, VerificationSignature};
        use ed25519_dalek::{Signer, SigningKey};

        let root = std::env::temp_dir().join(format!("jani-evidence-ver-{}", new_id("test")));
        fs::create_dir_all(&root).unwrap();
        let mut journal = Journal::open(&root).unwrap();
        journal
            .record(EventInput {
                tenant_id: "tenant",
                task_id: "task",
                run_id: "run",
                invocation_id: "run",
                actor_id: "operator",
                worker_id: "operator",
                action: "agent.run",
                resource_digest: "digest",
                decision: "completed",
                reason_code: "final_answer",
                policy_revision: "runtime",
                approval_id: None,
                sandbox_receipt_id: None,
                data_classification: Classification::Internal,
            })
            .unwrap();
        drop(journal);

        let secret = [0x33u8; 32];
        let key = SigningKey::from_bytes(&secret);
        let pub_spec = format!("v1:{}", hex::encode(key.verifying_key().to_bytes()));
        let mut vr = VerificationReceipt {
            api_version: "jani.dev/v1alpha1".into(),
            kind: "VerificationReceipt".into(),
            verification_id: "ver-1".into(),
            tenant_id: "tenant".into(),
            task_id: "task".into(),
            contract_digest: "abc".into(),
            verified_at: 100,
            passed: true,
            verifier_id: "verifier".into(),
            checks: vec![],
            changed_files: vec![],
            out_of_scope_files: vec![],
            signature: None,
        };
        let sig = hex::encode(key.sign(&vr.signing_bytes().unwrap()).to_bytes());
        vr.signature = Some(VerificationSignature {
            key_id: "v1".into(),
            value: sig,
        });
        let vr_path = types::verification_receipt_path(&root, "task").unwrap();
        fs::create_dir_all(vr_path.parent().unwrap()).unwrap();
        fs::write(&vr_path, serde_json::to_string(&vr).unwrap()).unwrap();

        let no_keys = receipt(&root, "run").unwrap();
        assert_eq!(no_keys["outcomeVerified"], false);
        assert_eq!(no_keys["verificationPresent"], true);

        let verified = receipt_with_verifier_keys(&root, "run", &[pub_spec], &[]).unwrap();
        assert_eq!(verified["outcomeVerified"], false);
        assert_eq!(verified["legacyVerificationSignatureVerified"], true);
        assert_eq!(verified["verificationPassed"], true);
        let _ = fs::remove_dir_all(root);
    }
}
