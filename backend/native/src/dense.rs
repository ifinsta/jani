//! Offline dense-vector artifact ranking. Inference runs via an explicitly
//! authorized operator helper; native ranking rechecks authority and freshness.
use crate::{digest, state::State};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
const MAX_INDEX: u64 = 24 * 1024 * 1024;
const MAX_QUERY: u64 = 128 * 1024;
const MAX_SOURCE: u64 = 1_000_000;
const MAX_FILES: usize = 128;
const MAX_CHUNKS: usize = 8;

fn hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn canonical(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && !s.contains(['\\', ':'])
        && !s.chars().any(char::is_control)
        && s.split('/').all(|p| !p.is_empty() && p != "." && p != "..")
        && jani_core::config::validate_relative(Path::new(s)).is_ok()
}
fn allowed(s: &State, path: &str, permit: Option<&dyn Fn(&str) -> bool>) -> bool {
    canonical(path) && permit.is_none_or(|f| f(path)) && s.read_allowed(path, false).is_ok()
}
fn identity(value: &Value) -> Result<String, String> {
    let model = value["modelSha256"]
        .as_str()
        .filter(|v| hash(v))
        .ok_or("invalid encoder model digest")?;
    let tokenizer = value["tokenizerSha256"]
        .as_str()
        .filter(|v| hash(v))
        .ok_or("invalid tokenizer digest")?;
    if value["pooling"] != "meanpool-l2-256-v1" {
        return Err("unsupported encoder pooling".into());
    }
    let id = digest(format!("{model}:{tokenizer}:meanpool-l2-256-v1").as_bytes());
    if value["modelId"].as_str() != Some(id.as_str()) {
        return Err("encoder identity mismatch".into());
    }
    Ok(id)
}
fn vector(value: &Value, dimensions: Option<usize>) -> Result<Vec<f64>, String> {
    let values = value.as_array().ok_or("vector must be array")?;
    if !(16..=1024).contains(&values.len()) || dimensions.is_some_and(|d| values.len() != d) {
        return Err("vector dimension mismatch".into());
    }
    let v = values
        .iter()
        .map(|v| {
            v.as_f64()
                .filter(|v| v.is_finite() && v.abs() <= 1.000001)
                .ok_or("invalid vector component")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let norm = v.iter().map(|x| x * x).sum::<f64>().sqrt();
    if !(0.999..=1.001).contains(&norm) {
        return Err("vector must be normalized".into());
    }
    Ok(v)
}
fn check(deadline: Instant, cancelled: Option<&AtomicBool>) -> Result<(), String> {
    if cancelled.is_some_and(|f| f.load(Ordering::SeqCst)) {
        return Err("dense retrieval cancelled".into());
    }
    if Instant::now() >= deadline {
        return Err("dense retrieval deadline exceeded".into());
    }
    Ok(())
}
pub fn search(
    s: &State,
    args: &[String],
    cancelled: Option<&AtomicBool>,
    permit: Option<&dyn Fn(&str) -> bool>,
) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(10);
    if !allowed(s, &args[0], permit) || !allowed(s, &args[1], permit) {
        return Err("dense artifact read denied".into());
    }
    let limit = args
        .get(2)
        .map(|v| v.parse::<usize>().map_err(|_| "invalid result limit"))
        .transpose()?
        .unwrap_or(15);
    if !(1..=40).contains(&limit) {
        return Err("dense result limit 1..40".into());
    }
    let index_bytes = s.read_worktree_file(Path::new(&args[0]), MAX_INDEX)?;
    let query_bytes = s.read_worktree_file(Path::new(&args[1]), MAX_QUERY)?;
    check(deadline, cancelled)?;
    let index: Value =
        serde_json::from_slice(&index_bytes).map_err(|_| "invalid dense index JSON")?;
    let query: Value =
        serde_json::from_slice(&query_bytes).map_err(|_| "invalid dense query JSON")?;
    if index["format"] != "jani.dense-index/v1" || query["format"] != "jani.dense-query/v1" {
        return Err("unsupported dense artifact format".into());
    }
    let root = index["workspaceRoot"]
        .as_str()
        .and_then(|s| url::Url::parse(s).ok())
        .and_then(|u| u.to_file_path().ok())
        .and_then(|p| p.canonicalize().ok())
        .ok_or("invalid dense index root")?;
    if root != s.root {
        return Err("dense index belongs to another workspace".into());
    }
    let model = identity(&index)?;
    if identity(&query)? != model {
        return Err("dense index/query encoder mismatch".into());
    }
    let query_sha = query["querySha256"]
        .as_str()
        .filter(|v| hash(v))
        .ok_or("invalid query digest")?;
    let q = vector(&query["vector"], None)?;
    let docs = index["documents"]
        .as_array()
        .filter(|d| d.len() <= MAX_FILES && !d.is_empty())
        .ok_or("dense index document limit")?;
    let mut seen = BTreeSet::new();
    let mut matches = Vec::new();
    let mut stale = 0usize;
    let mut scanned = 0usize;
    for doc in docs {
        check(deadline, cancelled)?;
        let path = doc["path"].as_str().ok_or("dense document path missing")?;
        if !allowed(s, path, permit) {
            continue;
        }
        if !seen.insert(path) {
            return Err("duplicate visible dense document".into());
        }
        scanned += 1;
        let sha = doc["sha256"]
            .as_str()
            .filter(|v| hash(v))
            .ok_or("invalid dense source digest")?;
        let Ok(bytes) = s.read_worktree_file(Path::new(path), MAX_SOURCE) else {
            stale += 1;
            continue;
        };
        if digest(&bytes) != sha {
            stale += 1;
            continue;
        }
        let chunks = doc["vectors"]
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= MAX_CHUNKS)
            .ok_or("dense chunk limit")?;
        let mut best = (-2.0, 0usize);
        for (i, value) in chunks.iter().enumerate() {
            let v = vector(value, Some(q.len()))?;
            let score = v.iter().zip(&q).map(|(a, b)| a * b).sum::<f64>();
            if score > best.0 {
                best = (score, i);
            }
        }
        matches.push((best.0,path.to_owned(),json!({"path":path,"sha256":sha,
            "cosineSimilarity":best.0.clamp(-1.0,1.0),"bestChunk":best.1,
            "chunks":chunks.len(),"sourceTruncated":doc["sourceTruncated"].as_bool().unwrap_or(true)})));
    }
    matches.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let count = matches.len();
    check(deadline, cancelled)?;
    Ok(
        json!({"algorithm":"local_dense_cosine_v1","modelId":model,"querySha256":query_sha,
        "indexArtifactSha256":digest(&index_bytes),"queryArtifactSha256":digest(&query_bytes),
        "dimensions":q.len(),"scannedVisibleFiles":scanned,"staleIndexedFiles":stale,
        "freshFiles":count,"results":matches.into_iter().take(limit).map(|(_,_,v)|v).collect::<Vec<_>>(),
        "externalAttestation":false,"inferenceExecutedByThisTool":false,"networkUsed":false,
        "scope":"authorized_fresh_embedding_artifact","requiresVerification":true}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_vectors_fail_closed() {
        assert!(vector(&json!(vec![0.0; 16]), None).is_err());
        let mut unit = vec![0.0; 16];
        unit[0] = 1.0;
        assert!(vector(&json!(unit), Some(17)).is_err());
        assert!(vector(&json!(unit), Some(16)).is_ok());
    }
}
