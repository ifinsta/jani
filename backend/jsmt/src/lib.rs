//! Jani Secure Machine Transport JSMT/1 shared contract.
//! Experimental open protocol. There is no remote execution message type.
mod portable_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const VERSION: &str = "jani-jsmt/1";
pub const MAX_BODY: usize = 262_144;
pub const MAX_METRICS: usize = 256;
pub const MAX_LOGS: usize = 200;
pub const MAX_COVERAGE: usize = 256;
pub const MAX_LOG_CHARS: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: String,
    pub tenant_id: String,
    pub device_id: String,
    pub sequence: i64,
    pub observed_at: String,
    pub metrics: Vec<Metric>,
    pub logs: Vec<Log>,
    pub coverage: Vec<Coverage>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    pub name: String,
    pub unit: String,
    pub value: f64,
    pub attributes: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    pub time_unix_nano: i64,
    pub severity_text: String,
    pub body: String,
    pub resource: BTreeMap<String, String>,
    pub attributes: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub service: String,
    pub source: String,
    pub status: String,
    pub reason: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub version: String,
    pub ack_sequence: i64,
    pub payload_sha256: String,
    pub duplicate: bool,
}
pub fn identity_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 96
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}
pub fn metric_unit(name: &str) -> Option<&'static str> {
    Some(match name {
        "system.uptime" | "system.cpu.time" => "s",
        "system.memory.usage" | "jani.filesystem.used" => "By",
        "system.process.count" => "{process}",
        "jani.service.up" | "jani.service.log.covered" => "1",
        _ => return None,
    })
}
pub fn canonical(value: &Value) -> Result<Vec<u8>, String> {
    // serde_json Value maps are lexically ordered when preserve_order is disabled.
    // JSMT/1: Python json.dumps(sort_keys=True,separators=(',',':'),ensure_ascii=False).
    // Numeric formats outside the official interop vectors are not guaranteed
    // equivalent across languages; see SPEC.md for protocol v2 remediation.
    serde_json::to_vec(value).map_err(|e| e.to_string())
}

/// RFC 8785 JCS canonicalization for JSMT v2 interop remediation.
pub fn canonical_v2(value: &Value) -> Result<Vec<u8>, String> {
    jani_core::crypto::canonical_json(value)
}
pub fn digest(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}
pub fn validate(body: &[u8]) -> Result<(Envelope, Vec<u8>, String), String> {
    if body.is_empty() || body.len() > MAX_BODY {
        return Err("payload_bounds".into());
    }
    let raw: Value = serde_json::from_slice(body).map_err(|_| "invalid_json")?;
    let env: Envelope = serde_json::from_value(raw.clone()).map_err(|_| "invalid_envelope")?;
    if env.version != VERSION
        || !identity_ok(&env.tenant_id)
        || !identity_ok(&env.device_id)
        || env.sequence < 1
        || env.observed_at.is_empty()
        || env.observed_at.len() > 64
        || env.metrics.len() > MAX_METRICS
        || env.logs.len() > MAX_LOGS
        || env.coverage.len() > MAX_COVERAGE
    {
        return Err("invalid_envelope".into());
    }
    for metric in &env.metrics {
        if metric_unit(&metric.name) != Some(metric.unit.as_str())
            || !metric.value.is_finite()
            || !labels_ok(&metric.attributes)
        {
            return Err("invalid_metric".into());
        }
    }
    for log in &env.logs {
        if log.time_unix_nano < 0
            || !matches!(
                log.severity_text.as_str(),
                "TRACE" | "DEBUG" | "INFO" | "WARN" | "ERROR" | "FATAL"
            )
            || log.body.chars().count() > MAX_LOG_CHARS
            || !redacted(&log.body)
            || log.resource.len() != 1
            || !log.resource.get("service.name").is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 100
                    && s.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@')
                    })
            })
            || !labels_ok(&log.attributes)
        {
            return Err("invalid_log".into());
        }
    }
    for item in &env.coverage {
        if !matches!(
            item.status.as_str(),
            "covered" | "partial" | "missing" | "permission_denied" | "unsupported"
        ) || item.service.len() > 160
            || item.service.is_empty()
            || item.source.len() > 160
            || item.reason.len() > 160
        {
            return Err("invalid_coverage".into());
        }
    }
    let serialized = canonical(&raw)?;
    if serialized.len() > MAX_BODY {
        return Err("payload_bounds".into());
    }
    let hash = digest(&serialized);
    Ok((env, serialized, hash))
}
pub fn labels_ok(v: &BTreeMap<String, String>) -> bool {
    v.len() <= 8
        && v.iter()
            .all(|(k, val)| !k.is_empty() && k.len() <= 100 && val.len() <= 100)
}
/// Key names that introduce a secret value in `key=value` / `key: value`
/// telemetry text. Shared with the probe's log scrubber so the producer-side
/// redaction and the ingest-side validation recognize the same vocabulary.
pub const SECRET_KEYS: &[&str] = &[
    "password", "token", "secret", "api_key", "apikey", "api-key",
];

fn secret_markers() -> &'static [String] {
    static MARKERS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    MARKERS.get_or_init(|| {
        SECRET_KEYS
            .iter()
            .flat_map(|key| [format!("{key}="), format!("{key}:")])
            .chain(["authorization: bearer ", "authorization=bearer "].map(str::to_string))
            .collect()
    })
}

pub fn redacted(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    // Defense-in-depth only: use full privacy filtering before ingesting real logs.
    for marker in secret_markers() {
        let mut remaining = lower.as_str();
        while let Some(at) = remaining.find(marker.as_str()) {
            let following = &remaining[at + marker.len()..];
            if !following.trim_start().starts_with("[redacted]") {
                return false;
            }
            remaining =
                &following[following.find("[redacted]").unwrap_or(0) + "[redacted]".len()..];
        }
    }
    true
}
pub fn create_envelope(
    tenant: &str,
    device: &str,
    sequence: i64,
    observed_at: String,
    metrics: Vec<Metric>,
    logs: Vec<Log>,
    coverage: Vec<Coverage>,
) -> Result<(Vec<u8>, String), String> {
    let v = serde_json::to_value(Envelope {
        version: VERSION.into(),
        tenant_id: tenant.into(),
        device_id: device.into(),
        sequence,
        observed_at,
        metrics,
        logs,
        coverage,
    })
    .map_err(|e| e.to_string())?;
    let bytes = canonical(&v)?;
    let (_, canonical_bytes, hash) = validate(&bytes)?;
    Ok((canonical_bytes, hash))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unknown_fields() {
        let raw = br#"{"version":"jani-jsmt/1","tenant_id":"t","device_id":"d","sequence":1,"observed_at":"now","metrics":[],"logs":[],"coverage":[],"execute":"sh"}"#;
        assert!(validate(raw).is_err());
    }
    #[test]
    fn reject_secret_and_invalid_unit() {
        let mut log = Log {
            time_unix_nano: 1,
            severity_text: "ERROR".into(),
            body: "password=hi".into(),
            resource: BTreeMap::from([("service.name".into(), "api".into())]),
            attributes: BTreeMap::new(),
        };
        let metric = Metric {
            name: "system.uptime".into(),
            unit: "By".into(),
            value: 5.0,
            attributes: BTreeMap::new(),
        };
        assert!(create_envelope("t", "d", 1, "now".into(), vec![metric], vec![], vec![]).is_err());
        assert!(
            create_envelope("t", "d", 1, "now".into(), vec![], vec![log.clone()], vec![]).is_err()
        );
        log.body = "redacted".into();
        assert!(create_envelope("t", "d", 1, "now".into(), vec![], vec![log], vec![]).is_ok());
    }
    #[test]
    fn interop_vector_matches_python_reference() {
        let v = include_bytes!("../../../protocol/jsmt/v1/vectors/basic.json");
        let (_, _, hash) = validate(v).unwrap();
        assert_eq!(
            hash,
            "ee12c79dc0c57a15ca58bdb663ff2c7d1c1bd72acef2cee173a609d6de0bf405"
        );
    }
    #[test]
    fn digest_is_consistent_for_key_order() {
        let a = br#"{"version":"jani-jsmt/1","tenant_id":"t","device_id":"d","sequence":1,"observed_at":"now","metrics":[],"logs":[],"coverage":[]}"#;
        let b = br#"{"coverage":[],"logs":[],"metrics":[],"observed_at":"now","sequence":1,"device_id":"d","tenant_id":"t","version":"jani-jsmt/1"}"#;
        assert_eq!(validate(a).unwrap().2, validate(b).unwrap().2);
    }
}

/// Proposed opt-in common-domain validation for NEW JSMT/1 producers.
/// This preserves the legacy canonical bytes and digest for admitted inputs.
/// Never apply to a pending historical spool or existing receipt by default.
pub fn validate_portable(body: &[u8]) -> Result<(Envelope, Vec<u8>, String), String> {
    portable_json::check(body)?;
    let result = validate(body)?;
    if result.1 != body {
        return Err("portable_noncanonical".into());
    }
    Ok(result)
}
#[cfg(test)]
mod portable_tests {
    use super::*;
    fn payload(value: &str) -> String {
        format!(
            r#"{{"version":"jani-jsmt/1","tenant_id":"tenant","device_id":"device","sequence":1,"observed_at":"2026-12-02T00:00:00Z","metrics":[{{"name":"system.uptime","unit":"s","value":{value},"attributes":{{}}}}],"logs":[],"coverage":[]}}"#
        )
    }
    #[test]
    fn preserves_common_domain_legacy_bytes() {
        for v in [
            "0",
            "0.0",
            "-0.0",
            "12.75",
            "0.00390625",
            "1048576.0",
            "9223372036854775807",
        ] {
            let raw = payload(v);
            let (_, b, k) = validate(raw.as_bytes()).unwrap();
            let (_, a, h) = validate_portable(&b).unwrap();
            assert_eq!((a, h), (b, k));
        }
    }
    #[test]
    fn rejects_ambiguous_nested_fields_and_numeric_boundary() {
        let raw = payload("1");
        for bad in [
            raw.replace(
                "\"tenant_id\":\"tenant\"",
                "\"tenant_id\":\"other\",\"tenant_id\":\"tenant\"",
            ),
            raw.replace(
                "\"attributes\":{}",
                "\"attributes\":{\"x\":\"a\",\"\\u0078\":\"b\"}",
            ),
            raw.replace("\"unit\":\"s\"", "\"unit\":\"s\",\"unit\":\"s\""),
            payload("1e-7"),
            payload("1e20"),
            payload("0.1"),
            payload("9223372036854775808"),
        ] {
            assert!(validate_portable(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(validate_portable(&vec![b' '; MAX_BODY + 1]).is_err());
    }
}
