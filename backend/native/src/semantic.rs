//! Local corpus-semantic retrieval over the authorized, fresh index snapshot.
//! The term/document bipartite graph supplies association scores; no model,
//! network call, or source body persistence is required.
use crate::{digest, state::State};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MAX_FILES: usize = 512;
const MAX_FILE_BYTES: u64 = 1_000_000;
const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOKENS: usize = 384;
const MAX_SOURCE_PREFIX: usize = 64 * 1024;

fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut prev_lower = false;
    for c in text.chars() {
        if !c.is_alphanumeric() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            prev_lower = false;
        } else {
            if c.is_uppercase() && prev_lower && !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            if word.len() < 64 {
                word.extend(c.to_lowercase());
            }
            prev_lower = c.is_lowercase() || c.is_numeric();
        }
        if words.len() >= 4096 {
            break;
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
        .into_iter()
        .filter_map(|mut w| {
            if !w.chars().any(char::is_alphabetic)
                || w.len() < 3
                || w.len() > 64
                || matches!(
                    w.as_str(),
                    "the"
                        | "and"
                        | "for"
                        | "with"
                        | "from"
                        | "this"
                        | "that"
                        | "are"
                        | "how"
                        | "where"
                        | "what"
                        | "which"
                        | "find"
                        | "code"
                        | "file"
                        | "function"
                        | "return"
                        | "true"
                        | "false"
                        | "pub"
                        | "let"
                        | "def"
                        | "const"
                        | "import"
                        | "use"
                        | "self"
                        | "class"
                        | "void"
                )
            {
                return None;
            }
            if w.len() > 4 && w.ends_with('s') && !w.ends_with("ss") {
                w.pop();
            }
            Some(w)
        })
        .collect()
}

struct Document {
    path: String,
    sha: String,
    terms: BTreeMap<String, f64>,
}
fn vector(record: &Value, source: &str) -> BTreeMap<String, f64> {
    let mut counts: BTreeMap<String, f64> = BTreeMap::new();
    let mut add = |text: &str, weight: f64| {
        for term in words(text) {
            if counts.len() < MAX_TOKENS || counts.contains_key(&term) {
                *counts.entry(term).or_default() += weight;
            }
        }
    };
    add(record["path"].as_str().unwrap_or(""), 4.0);
    for field in ["symbols", "dependencies"] {
        for text in record[field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            add(text, if field == "symbols" { 3.0 } else { 1.5 });
        }
    }
    add(source, 1.0);
    for tf in counts.values_mut() {
        *tf = 1.0 + tf.ln();
    }
    counts
}
fn normalize(vector: &mut BTreeMap<String, f64>) {
    let norm = vector.values().map(|v| v * v).sum::<f64>().sqrt();
    if norm > 0.0 {
        for x in vector.values_mut() {
            *x /= norm;
        }
    }
}
fn dot(a: &BTreeMap<String, f64>, b: &BTreeMap<String, f64>) -> f64 {
    a.iter()
        .filter_map(|(term, w)| b.get(term).map(|v| w * v))
        .sum()
}
fn rank(docs: &mut [Document], query: &str, limit: usize) -> Vec<Value> {
    let mut df: BTreeMap<String, usize> = BTreeMap::new();
    for d in docs.iter() {
        for term in d.terms.keys() {
            *df.entry(term.clone()).or_default() += 1;
        }
    }
    let n = docs.len() as f64;
    let idf = |term: &str| ((n + 1.0) / (1.0 + *df.get(term).unwrap_or(&0) as f64)).ln() + 1.0;
    for d in docs.iter_mut() {
        for (term, tf) in &mut d.terms {
            *tf *= idf(term);
        }
        normalize(&mut d.terms);
    }
    let mut q: BTreeMap<String, f64> = BTreeMap::new();
    for term in words(query).into_iter().take(32) {
        if df.contains_key(&term) {
            *q.entry(term.clone()).or_default() += idf(&term);
        }
    }
    normalize(&mut q);
    if q.is_empty() {
        return Vec::new();
    }
    let lexical: Vec<f64> = docs.iter().map(|d| dot(&q, &d.terms)).collect();
    // Project query into corpus associations: q -> documents -> terms.
    // Shared bridge terms can retrieve a document with zero literal overlap.
    // Suppress common terms and limit expansion to the strongest 48 terms.
    let mut expansion: BTreeMap<String, f64> = BTreeMap::new();
    let mut seed: Vec<usize> = (0..docs.len()).filter(|i| lexical[*i] > 0.0).collect();
    seed.sort_by(|a, b| {
        lexical[*b]
            .total_cmp(&lexical[*a])
            .then_with(|| docs[*a].path.cmp(&docs[*b].path))
    });
    for i in seed.into_iter().take(12) {
        for (term, w) in &docs[i].terms {
            if !q.contains_key(term) && *df.get(term).unwrap_or(&0) > 1 {
                *expansion.entry(term.clone()).or_default() += lexical[i] * w;
            }
        }
    }
    let mut terms: Vec<_> = expansion.into_iter().collect();
    terms.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut latent: BTreeMap<_, _> = terms.into_iter().take(48).collect();
    normalize(&mut latent);
    let mut results: Vec<_> = docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            let association = dot(&latent, &d.terms);
            let score = 0.75 * lexical[i] + 0.25 * association;
            (score > 0.000_001).then_some((score, i, association))
        })
        .collect();
    results.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| docs[a.1].path.cmp(&docs[b.1].path))
    });
    results.into_iter().take(limit).map(|(score,i,association)|{
        let d=&docs[i];
        json!({"path":d.path,"sha256":d.sha,"score":score,"lexicalScore":lexical[i],
            "associationScore":association,"matchedQueryTerms":q.keys().filter(|t|d.terms.contains_key(*t)).collect::<Vec<_>>()})
    }).collect()
}
pub fn search(
    s: &State,
    args: &[String],
    cancelled: Option<&AtomicBool>,
    permit: Option<&dyn Fn(&str) -> bool>,
) -> Result<Value, String> {
    let query = &args[0];
    if query.trim().is_empty() || query.len() > 512 || query.chars().any(char::is_control) {
        return Err("semantic query must be 1..512 printable bytes".into());
    }
    let limit = args
        .get(1)
        .map(|v| v.parse::<usize>().map_err(|_| "invalid result limit"))
        .transpose()?
        .unwrap_or(15);
    if !(1..=40).contains(&limit) {
        return Err("semantic result limit 1..40".into());
    }
    let cursor = args.get(2).map(String::as_str).unwrap_or("");
    if !cursor.is_empty()
        && (cursor.len() != 34
            || !cursor.starts_with("f-")
            || !cursor[2..]
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
    {
        return Err("invalid semantic cursor".into());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let records = s.list_after("index", cursor, MAX_FILES + 1)?;
    let more = records.len() > MAX_FILES;
    let mut docs = Vec::new();
    let mut last = cursor.to_owned();
    let mut stale = 0usize;
    let mut scanned = 0usize;
    let mut byte_count = 0u64;
    let mut bounded = false;
    for (id, record) in records.into_iter().take(MAX_FILES) {
        if cancelled.is_some_and(|f| f.load(Ordering::SeqCst)) {
            return Err("semantic retrieval cancelled".into());
        }
        if Instant::now() >= deadline || byte_count > MAX_TOTAL_BYTES - MAX_FILE_BYTES {
            bounded = true;
            break;
        }
        last = id;
        let path = record["path"].as_str().ok_or("invalid index record")?;
        if path.contains(['\\', ':'])
            || path.chars().any(char::is_control)
            || path
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
            || jani_core::config::validate_relative(Path::new(path)).is_err()
            || permit.is_some_and(|f| !f(path))
            || s.read_allowed(path, false).is_err()
        {
            continue;
        }
        scanned += 1;
        let Ok(bytes) = s.read_worktree_file(Path::new(path), MAX_FILE_BYTES) else {
            stale += 1;
            continue;
        };
        byte_count += bytes.len() as u64;
        let sha = digest(&bytes);
        if record["sha256"].as_str() != Some(sha.as_str()) {
            stale += 1;
            continue;
        }
        let prefix = &bytes[..bytes.len().min(MAX_SOURCE_PREFIX)];
        let source = String::from_utf8_lossy(prefix);
        docs.push(Document {
            path: path.to_owned(),
            sha,
            terms: vector(&record, &source),
        });
    }
    if cancelled.is_some_and(|f| f.load(Ordering::SeqCst)) {
        return Err("semantic retrieval cancelled".into());
    }
    if Instant::now() >= deadline {
        return Err("semantic retrieval deadline exceeded".into());
    }
    let results = rank(&mut docs, query, limit);
    if cancelled.is_some_and(|f| f.load(Ordering::SeqCst)) {
        return Err("semantic retrieval cancelled".into());
    }
    if Instant::now() >= deadline {
        return Err("semantic retrieval deadline exceeded".into());
    }
    Ok(
        json!({"algorithm":"hybrid_tfidf_corpus_association_v1","query":query,"results":results,
        "scannedVisibleFiles":scanned,"freshCorpusFiles":docs.len(),"staleIndexedFiles":stale,
        "nextCursor":if more||bounded{Some(last)}else{None},"pageBounded":more||bounded,
        "scope":"authorized_fresh_index_page","newUnindexedFilesMayExist":true,
        "neuralEmbeddings":false,"networkUsed":false,"sourceBodiesStored":false,"requiresVerification":true}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn association_retrieves_without_literal_overlap() {
        let mut docs = vec![
            Document {
                path: "bridge".into(),
                sha: "x".into(),
                terms: vector(
                    &json!({"path":"bridge"}),
                    "login authenticate identity session",
                ),
            },
            Document {
                path: "target".into(),
                sha: "x".into(),
                terms: vector(
                    &json!({"path":"target"}),
                    "authenticate identity session credentials",
                ),
            },
            Document {
                path: "unrelated".into(),
                sha: "x".into(),
                terms: vector(&json!({"path":"unrelated"}), "render chart pixels"),
            },
        ];
        let found = rank(&mut docs, "where is login handled", 10);
        assert_eq!(found[0]["path"], "bridge");
        assert_eq!(found[1]["path"], "target");
        assert_eq!(found[1]["lexicalScore"], 0.0);
        assert!(found[1]["associationScore"].as_f64().unwrap() > 0.0);
        assert_eq!(found.len(), 2);
    }
}
