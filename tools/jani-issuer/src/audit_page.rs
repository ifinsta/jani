//! Offline attestation of a bounded management export, not source provenance.
//! No signing key enters the gateway. A trusted reviewer must establish source authenticity.
use super::{read_signing_key, sign_bytes_hex};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

const DOMAIN: &[u8] = b"jani.audit-page-attestation/v1\0";
const MAX_BYTES: u64 = 256 * 1024;
const MAX_SAFE: u64 = 9_007_199_254_740_991;

fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn exact(v: &Value, keys: &[&str]) -> Result<(), String> {
    let obj = v.as_object().ok_or("object required")?;
    if obj.len() != keys.len() || keys.iter().any(|k| !obj.contains_key(*k)) {
        return Err("unexpected or missing audit fields".into());
    }
    Ok(())
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("invalid {key}"))
}

fn number(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .filter(|n| *n <= MAX_SAFE)
        .ok_or_else(|| format!("invalid {key}"))
}

fn read(path: &Path) -> Result<Value, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("audit page too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

fn validate(page: &Value, tenant: &str, department: &str) -> Result<(), String> {
    exact(
        page,
        &[
            "tenant",
            "department",
            "events",
            "executionEnabled",
            "filter",
            "scope",
            "signed",
        ],
    )?;
    if !id(tenant)
        || !id(department)
        || text(page, "tenant")? != tenant
        || text(page, "department")? != department
        || text(page, "scope")? != "dispatch_metadata_page"
        || page["signed"] != false
        || page["executionEnabled"] != false
    {
        return Err("audit page scope or type mismatch".into());
    }
    let filter = &page["filter"];
    exact(filter, &["after", "limit", "task", "action"])?;
    let mut previous = number(filter, "after")?;
    let limit = number(filter, "limit")?;
    let task = text(filter, "task")?;
    let action = text(filter, "action")?;
    if !(1..=100).contains(&limit)
        || (!task.is_empty() && !id(task))
        || (!action.is_empty() && !id(action))
    {
        return Err("invalid audit filter".into());
    }
    let rows = page["events"].as_array().ok_or("events array required")?;
    if rows.len() as u64 > limit {
        return Err("page limit exceeded".into());
    }
    for row in rows {
        exact(row, &["sequence", "task", "epoch", "actor", "action", "at"])?;
        let seq = number(row, "sequence")?;
        let rt = text(row, "task")?;
        let ra = text(row, "action")?;
        if seq <= previous
            || !id(rt)
            || !id(ra)
            || !id(text(row, "actor")?)
            || number(row, "epoch")? == 0
            || (!task.is_empty() && task != rt)
            || (!action.is_empty() && action != ra)
        {
            return Err("audit row or sequence invalid".into());
        }
        number(row, "at")?;
        previous = seq;
    }
    Ok(())
}

fn signing_bytes(envelope: &Value) -> Result<Vec<u8>, String> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend(jani_core::crypto::canonical_json(envelope)?);
    Ok(bytes)
}

fn sign(
    page: Value,
    tenant: &str,
    department: &str,
    key_id: &str,
    key: &ed25519_dalek::SigningKey,
) -> Result<Value, String> {
    validate(&page, tenant, department)?;
    if !id(key_id) {
        return Err("invalid key id".into());
    }
    let envelope = json!({"kind":"AuditPageAttestation","apiVersion":"jani.audit/v1","algorithm":"Ed25519","keyId":key_id,"payload":page});
    let signature = sign_bytes_hex(key, &signing_bytes(&envelope)?);
    Ok(json!({"attestation":envelope,"signature":signature}))
}

fn verify(signed: &Value, tenant: &str, department: &str, trusted: &str) -> Result<(), String> {
    exact(signed, &["attestation", "signature"])?;
    let envelope = &signed["attestation"];
    exact(
        envelope,
        &["kind", "apiVersion", "algorithm", "keyId", "payload"],
    )?;
    if text(envelope, "kind")? != "AuditPageAttestation"
        || text(envelope, "apiVersion")? != "jani.audit/v1"
        || text(envelope, "algorithm")? != "Ed25519"
        || !id(text(envelope, "keyId")?)
    {
        return Err("unsupported attestation".into());
    }
    validate(&envelope["payload"], tenant, department)?;
    jani_core::crypto::verify_signature(
        &[trusted.to_string()],
        text(envelope, "keyId")?,
        &signing_bytes(envelope)?,
        text(signed, "signature")?,
    )
}

pub(super) fn run(sub: &str, args: &[String]) -> Result<Value, String> {
    let mut opts = BTreeMap::new();
    let mut chunks = args.chunks_exact(2);
    for pair in &mut chunks {
        let flag = pair[0].as_str();
        let allowed = match sub {
            "sign-audit-page" => [
                "--in",
                "--out",
                "--key",
                "--key-id",
                "--tenant",
                "--department",
            ]
            .contains(&flag),
            "verify-audit-page" => {
                ["--in", "--trusted-key", "--tenant", "--department"].contains(&flag)
            }
            _ => false,
        };
        if !allowed || opts.insert(flag, pair[1].as_str()).is_some() {
            return Err("unknown or duplicate audit option".into());
        }
    }
    if !chunks.remainder().is_empty() {
        return Err("audit options require values".into());
    }
    let required = |k: &str| opts.get(k).copied().ok_or_else(|| format!("{k} required"));
    let tenant = required("--tenant")?;
    let department = required("--department")?;
    let value = read(Path::new(required("--in")?))?;
    if sub == "verify-audit-page" {
        verify(&value, tenant, department, required("--trusted-key")?)?;
        return Ok(
            json!({"verified":true,"tenant":tenant,"department":department,"scope":"bounded_dispatch_metadata","sourceProvenanceVerified":false}),
        );
    }
    let key = read_signing_key(Path::new(required("--key")?))?;
    let signed = sign(value, tenant, department, required("--key-id")?, &key)?;
    let out = Path::new(required("--out")?);
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(out).map_err(|e| e.to_string())?;
    file.write_all(&serde_json::to_vec_pretty(&signed).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    Ok(
        json!({"signed":true,"tenant":tenant,"department":department,"output":out,"sourceProvenanceVerified":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_scope_tamper_wrong_key_and_malformed_page_are_rejected() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        let trusted = format!("audit:{}", hex::encode(key.verifying_key().to_bytes()));
        let page = json!({"tenant":"a","department":"risk","executionEnabled":false,"scope":"dispatch_metadata_page","signed":false,
            "filter":{"after":0,"limit":10,"task":"T","action":"propose"},
            "events":[{"sequence":1,"task":"T","epoch":1,"actor":"actor","action":"propose","at":123}]});
        let signed = sign(page.clone(), "a", "risk", "audit", &key).unwrap();
        assert!(verify(&signed, "a", "risk", &trusted).is_ok());
        assert!(verify(&signed, "b", "risk", &trusted).is_err());
        assert!(verify(&signed, "a", "sales", &trusted).is_err());
        let other = ed25519_dalek::SigningKey::from_bytes(&[38; 32]);
        assert!(verify(
            &signed,
            "a",
            "risk",
            &format!("audit:{}", hex::encode(other.verifying_key().to_bytes()))
        )
        .is_err());
        let mut tampered = signed.clone();
        tampered["attestation"]["payload"]["events"][0]["actor"] = json!("another");
        assert!(verify(&tampered, "a", "risk", &trusted).is_err());
        let mut invalid = page.clone();
        invalid["events"][0]["task"] = json!("other");
        assert!(sign(invalid, "a", "risk", "audit", &key).is_err());
        let mut invalid = page.clone();
        invalid["events"][0]["credential"] = json!("not permitted");
        assert!(sign(invalid, "a", "risk", "audit", &key).is_err());
        let mut invalid = page;
        invalid["filter"]["after"] = json!(1);
        assert!(sign(invalid, "a", "risk", "audit", &key).is_err());
    }
}
