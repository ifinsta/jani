//! SCIP symbol graph ingestion. The producer is separately authorized through
//! the command broker. Imported indexes are observations, not attestations.
use crate::{digest, state::State};
use protobuf::Message;
use scip::types::{occurrence::Typed_range, Index, Occurrence};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use url::Url;

const MAX_INDEX: u64 = 24 * 1024 * 1024;
const MAX_DOCUMENTS: usize = 4096;
const MAX_OCCURRENCES: usize = 400_000;
const MAX_EDGES: usize = 150_000;
const MAX_RESULTS: usize = 100;
const MAX_SOURCE: u64 = 1_000_000;
const MAX_TOTAL_SOURCE: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug)]
struct Site {
    doc: usize,
    range: [i32; 4],
    roles: i32,
}
#[derive(Clone, Debug)]
struct Document {
    path: String,
    sha: String,
    encoding: i32,
}
#[derive(Default)]
struct Symbol {
    definitions: Vec<Site>,
    references: Vec<Site>,
}
struct Graph {
    docs: Vec<Document>,
    symbols: BTreeMap<String, Symbol>,
    relationships: Vec<(String, String, &'static str)>,
    index_sha: String,
    producer: String,
    version: String,
    snapshot_sha: Option<String>,
}
fn canonical(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|x| !x.is_empty() && x != "." && x != "..")
        && jani_core::config::validate_relative(Path::new(path)).is_ok()
}
fn symbol_key(path: &str, symbol: &str) -> Option<String> {
    if symbol.is_empty() || symbol.len() > 4096 || symbol.chars().any(char::is_control) {
        return None;
    }
    // Local SCIP identifiers are only unique within a document.
    Some(if symbol.starts_with("local ") {
        format!("{path}\n{symbol}")
    } else {
        symbol.to_owned()
    })
}
fn range(occ: &Occurrence) -> Option<[i32; 4]> {
    let range = match &occ.typed_range {
        Some(Typed_range::SingleLineRange(r)) => {
            [r.line, r.start_character, r.line, r.end_character]
        }
        Some(Typed_range::MultiLineRange(r)) => {
            [r.start_line, r.start_character, r.end_line, r.end_character]
        }
        None => match occ.range.as_slice() {
            [line, start, end] => [*line, *start, *line, *end],
            [sl, sc, el, ec] => [*sl, *sc, *el, *ec],
            _ => return None,
        },
        Some(_) => return None,
    };
    (range.iter().all(|x| *x >= 0) && (range[0], range[1]) < (range[2], range[3])).then_some(range)
}
fn check(deadline: Instant, cancelled: Option<&AtomicBool>) -> Result<(), String> {
    if cancelled.is_some_and(|f| f.load(Ordering::SeqCst)) {
        return Err("SCIP graph cancelled".into());
    }
    if Instant::now() >= deadline {
        return Err("SCIP graph deadline exceeded".into());
    }
    Ok(())
}
fn bounded_info(s: &str) -> String {
    if s.len() <= 100 && !s.chars().any(char::is_control) {
        s.to_owned()
    } else {
        "unreported".into()
    }
}
fn load(
    s: &State,
    path: &str,
    snapshot: Option<&str>,
    cancelled: Option<&AtomicBool>,
    permit: Option<&dyn Fn(&str) -> bool>,
    deadline: Instant,
) -> Result<Graph, String> {
    if !canonical(path) || permit.is_some_and(|f| !f(path)) {
        return Err("SCIP artifact path denied".into());
    }
    let bytes = s.read_worktree_file(Path::new(path), MAX_INDEX)?;
    check(deadline, cancelled)?;
    let index_sha = digest(&bytes);
    let manifest = if let Some(path) = snapshot {
        if !canonical(path) || permit.is_some_and(|f| !f(path)) {
            return Err("SCIP snapshot path denied".into());
        }
        let raw = s.read_worktree_file(Path::new(path), 2 * 1024 * 1024)?;
        let value: Value =
            serde_json::from_slice(&raw).map_err(|_| "invalid SCIP snapshot JSON")?;
        if value["format"] != "jani.scip-snapshot/v1"
            || value["indexSha256"].as_str() != Some(index_sha.as_str())
        {
            return Err("SCIP snapshot artifact mismatch".into());
        }
        let files = value["files"]
            .as_object()
            .filter(|f| f.len() <= MAX_DOCUMENTS)
            .ok_or("invalid SCIP snapshot files")?;
        let mut total = 0u64;
        for (path, expected) in files {
            check(deadline, cancelled)?;
            if !canonical(path)
                || permit.is_some_and(|f| !f(path))
                || s.read_allowed(path, false).is_err()
            {
                continue;
            }
            let source = s.read_worktree_file(Path::new(path), MAX_SOURCE)?;
            total += source.len() as u64;
            if total > MAX_TOTAL_SOURCE {
                return Err("SCIP snapshot byte limit".into());
            }
            if expected.as_str() != Some(digest(&source).as_str()) {
                return Err("SCIP snapshot is stale; recapture index".into());
            }
        }
        Some((value, digest(&raw)))
    } else {
        None
    };
    let index = Index::parse_from_bytes(&bytes).map_err(|_| "invalid SCIP protobuf")?;
    let metadata = index.metadata.as_ref().ok_or("SCIP metadata absent")?;
    let root = Url::parse(&metadata.project_root)
        .ok()
        .and_then(|u| u.to_file_path().ok())
        .and_then(|p| p.canonicalize().ok())
        .ok_or("invalid SCIP project root")?;
    if root != s.root {
        return Err("SCIP index belongs to another workspace".into());
    }
    if index.documents.len() > MAX_DOCUMENTS {
        return Err("SCIP document limit exceeded".into());
    }
    let mut g = Graph {
        docs: Vec::new(),
        symbols: BTreeMap::new(),
        relationships: Vec::new(),
        index_sha,
        snapshot_sha: manifest.as_ref().map(|(_, sha)| sha.clone()),
        producer: metadata
            .tool_info
            .as_ref()
            .map(|t| bounded_info(&t.name))
            .unwrap_or_default(),
        version: metadata
            .tool_info
            .as_ref()
            .map(|t| bounded_info(&t.version))
            .unwrap_or_default(),
    };
    let mut seen = BTreeSet::new();
    let mut occurrences = 0usize;
    let mut total_bytes = 0u64;
    for doc in index.documents {
        check(deadline, cancelled)?;
        if !canonical(&doc.relative_path)
            || permit.is_some_and(|f| !f(&doc.relative_path))
            || s.read_allowed(&doc.relative_path, false).is_err()
        {
            continue;
        }
        if !seen.insert(doc.relative_path.clone()) {
            return Err("duplicate visible SCIP document".into());
        }
        let source = match s.read_worktree_file(Path::new(&doc.relative_path), MAX_SOURCE) {
            Ok(source) => source,
            Err(_) if manifest.is_some() => {
                return Err("visible SCIP document missing or unreadable; recapture index".into())
            }
            Err(_) => continue,
        };
        let source_sha = digest(&source);
        if let Some((manifest, _)) = &manifest {
            if manifest["files"][&doc.relative_path].as_str() != Some(source_sha.as_str()) {
                return Err(
                    "visible SCIP document missing from snapshot or stale; recapture index".into(),
                );
            }
        }
        total_bytes += source.len() as u64;
        if total_bytes > MAX_TOTAL_SOURCE {
            return Err("SCIP source verification byte limit".into());
        }
        // If an index embeds text, reject stale/mismatched text. Normally SCIP
        // does not embed text, so current digests are not proof of freshness.
        if !doc.text.is_empty() && doc.text.as_bytes() != source {
            return Err("SCIP embedded source differs from worktree".into());
        }
        let doc_id = g.docs.len();
        let path = &doc.relative_path;
        g.docs.push(Document {
            path: path.clone(),
            sha: source_sha,
            encoding: doc.position_encoding.value(),
        });
        for occurrence in doc.occurrences {
            occurrences += 1;
            if occurrences > MAX_OCCURRENCES {
                return Err("SCIP occurrence limit exceeded".into());
            }
            if occurrences.is_multiple_of(1024) {
                check(deadline, cancelled)?;
            }
            let Some(key) = symbol_key(path, &occurrence.symbol) else {
                continue;
            };
            let Some(range) = range(&occurrence) else {
                continue;
            };
            let roles = occurrence.symbol_roles;
            let site = Site {
                doc: doc_id,
                range,
                roles,
            };
            let entry = g.symbols.entry(key).or_default();
            if roles & 1 != 0 {
                entry.definitions.push(site);
            } else {
                entry.references.push(site);
            }
        }
        for info in doc.symbols {
            let Some(from) = symbol_key(path, &info.symbol) else {
                continue;
            };
            for rel in info.relationships {
                let Some(to) = symbol_key(path, &rel.symbol) else {
                    continue;
                };
                for (enabled, kind) in [
                    (rel.is_reference, "reference_relationship"),
                    (rel.is_implementation, "implementation"),
                    (rel.is_type_definition, "type_definition"),
                    (rel.is_definition, "definition_relationship"),
                ] {
                    if enabled {
                        if g.relationships.len() >= MAX_EDGES {
                            return Err("SCIP relationship limit exceeded".into());
                        }
                        g.relationships.push((from.clone(), to.clone(), kind));
                    }
                }
            }
        }
    }
    Ok(g)
}
#[derive(Default)]
struct Edge {
    references: usize,
    relationship_types: BTreeSet<&'static str>,
    symbols: BTreeSet<String>,
}
fn edges(
    g: &Graph,
    deadline: Instant,
    cancelled: Option<&AtomicBool>,
) -> Result<BTreeMap<(usize, usize), Edge>, String> {
    let mut edges: BTreeMap<(usize, usize), Edge> = BTreeMap::new();
    let mut work = 0usize;
    for (symbol, sites) in &g.symbols {
        let defs: BTreeSet<_> = sites.definitions.iter().map(|s| s.doc).collect();
        let id = digest(symbol.as_bytes());
        for site in &sites.references {
            for to in &defs {
                work += 1;
                if work > MAX_EDGES * 8 {
                    return Err("SCIP edge expansion limit".into());
                }
                if work.is_multiple_of(1024) {
                    check(deadline, cancelled)?;
                }
                if site.doc == *to {
                    continue;
                }
                let edge = edges.entry((site.doc, *to)).or_default();
                edge.references += 1;
                edge.symbols.insert(id.clone());
                if edges.len() > MAX_EDGES {
                    return Err("SCIP edge limit exceeded".into());
                }
            }
        }
    }
    for (from, to, kind) in &g.relationships {
        let Some(from) = g.symbols.get(from) else {
            continue;
        };
        let Some(to) = g.symbols.get(to) else {
            continue;
        };
        let sources: BTreeSet<_> = from.definitions.iter().map(|s| s.doc).collect();
        let targets: BTreeSet<_> = to.definitions.iter().map(|s| s.doc).collect();
        for a in &sources {
            for b in &targets {
                work += 1;
                if work > MAX_EDGES * 8 {
                    return Err("SCIP edge expansion limit".into());
                }
                if work.is_multiple_of(1024) {
                    check(deadline, cancelled)?;
                }
                if a != b {
                    edges
                        .entry((*a, *b))
                        .or_default()
                        .relationship_types
                        .insert(kind);
                    if edges.len() > MAX_EDGES {
                        return Err("SCIP edge limit exceeded".into());
                    }
                }
            }
        }
    }
    Ok(edges)
}
fn site_json(g: &Graph, s: &Site) -> Value {
    let doc = &g.docs[s.doc];
    json!({"path":doc.path,"currentSourceSha256":doc.sha,"range":s.range,"positionEncoding":doc.encoding,"symbolRoles":s.roles})
}
fn edge_json(g: &Graph, from: usize, to: usize, e: &Edge) -> Value {
    json!({"from":g.docs[from].path,"to":g.docs[to].path,"referenceOccurrences":e.references,
        "distinctReferencedSymbols":e.symbols.len(),"relationshipTypes":e.relationship_types})
}
fn target_doc(g: &Graph, path: &str) -> Result<usize, String> {
    g.docs
        .iter()
        .position(|d| d.path == path)
        .ok_or("source not in authorized SCIP graph".into())
}
fn common(g: &Graph) -> Value {
    json!({"format":"jani.scip-dependency/v1","artifactSha256":g.index_sha,"claimedIndexer":g.producer,
        "claimedIndexerVersion":g.version,"visibleDocuments":g.docs.len(),"visibleSymbols":g.symbols.len(),
        "sourceFreshness":if g.snapshot_sha.is_some() {"visible_source_digests_match_snapshot"}else{"not_attested_by_index"},
        "snapshotSha256":g.snapshot_sha,"externalAttestation":false,"compilerExecutedByThisTool":false,
        "scope":"authorized_indexed_documents_only","complete":false,"requiresVerification":true})
}
pub fn query(
    s: &State,
    args: &[String],
    cancelled: Option<&AtomicBool>,
    permit: Option<&dyn Fn(&str) -> bool>,
) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let g = load(
        s,
        &args[0],
        args.get(2).map(String::as_str),
        cancelled,
        permit,
        deadline,
    )?;
    let edges = edges(&g, deadline, cancelled)?;
    let mut result = common(&g);
    result["crossFileEdges"] = json!(edges.len());
    result["symbolsWithDefinition"] = json!(g
        .symbols
        .values()
        .filter(|s| !s.definitions.is_empty())
        .count());
    result["symbolsWithoutVisibleDefinition"] = json!(g
        .symbols
        .values()
        .filter(|s| s.definitions.is_empty())
        .count());
    if let Some(path) = args.get(1).filter(|path| path.as_str() != "-") {
        let target = target_doc(&g, path)?;
        let out = edges
            .iter()
            .filter(|((a, _), _)| *a == target)
            .map(|((a, b), e)| edge_json(&g, *a, *b, e))
            .collect::<Vec<_>>();
        let incoming = edges
            .iter()
            .filter(|((_, b), _)| *b == target)
            .map(|((a, b), e)| edge_json(&g, *a, *b, e))
            .collect::<Vec<_>>();
        let mut reverse: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (a, b) in edges.keys() {
            reverse.entry(*b).or_default().push(*a);
        }
        let mut visited = BTreeSet::from([target]);
        let mut queue = VecDeque::from([target]);
        while let Some(next) = queue.pop_front() {
            check(deadline, cancelled)?;
            for parent in reverse.get(&next).into_iter().flatten() {
                if visited.insert(*parent) {
                    queue.push_back(*parent);
                }
            }
        }
        visited.remove(&target);
        result["source"] = json!(path);
        result["currentSourceSha256"] = json!(g.docs[target].sha);
        result["directDependencies"] = json!(out.iter().take(MAX_RESULTS).collect::<Vec<_>>());
        result["directDependents"] = json!(incoming.iter().take(MAX_RESULTS).collect::<Vec<_>>());
        result["transitiveDependents"] = json!(visited
            .iter()
            .take(MAX_RESULTS)
            .map(|i| &g.docs[*i].path)
            .collect::<Vec<_>>());
        result["truncated"] = json!(
            out.len() > MAX_RESULTS || incoming.len() > MAX_RESULTS || visited.len() > MAX_RESULTS
        );
        result["transitiveDependentCount"] = json!(visited.len());
    } else {
        result["edges"] = json!(edges
            .iter()
            .take(MAX_RESULTS)
            .map(|((a, b), e)| edge_json(&g, *a, *b, e))
            .collect::<Vec<_>>());
        result["truncated"] = json!(edges.len() > MAX_RESULTS);
    }
    check(deadline, cancelled)?;
    Ok(result)
}
pub fn page(
    s: &State,
    args: &[String],
    cancelled: Option<&AtomicBool>,
    permit: Option<&dyn Fn(&str) -> bool>,
) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let offset = args
        .get(1)
        .map(|v| v.parse::<usize>().map_err(|_| "invalid graph offset"))
        .transpose()?
        .unwrap_or(0);
    let g = load(
        s,
        &args[0],
        args.get(2).map(String::as_str),
        cancelled,
        permit,
        deadline,
    )?;
    let edges = edges(&g, deadline, cancelled)?;
    if offset > edges.len() {
        return Err("graph offset exceeds edge count".into());
    }
    let mut result = common(&g);
    result["crossFileEdges"] = json!(edges.len());
    result["offset"] = json!(offset);
    result["edges"] = json!(edges
        .iter()
        .skip(offset)
        .take(MAX_RESULTS)
        .map(|((a, b), e)| edge_json(&g, *a, *b, e))
        .collect::<Vec<_>>());
    result["nextOffset"] =
        json!((offset + MAX_RESULTS < edges.len()).then_some(offset + MAX_RESULTS));
    check(deadline, cancelled)?;
    Ok(result)
}

pub fn symbol(
    s: &State,
    args: &[String],
    cancelled: Option<&AtomicBool>,
    permit: Option<&dyn Fn(&str) -> bool>,
) -> Result<Value, String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let g = load(
        s,
        &args[0],
        args.get(4).map(String::as_str),
        cancelled,
        permit,
        deadline,
    )?;
    let target = target_doc(&g, &args[1])?;
    let line = args[2].parse::<i32>().map_err(|_| "invalid SCIP line")?;
    let column = args[3].parse::<i32>().map_err(|_| "invalid SCIP column")?;
    if line < 0 || column < 0 {
        return Err("SCIP position must be nonnegative".into());
    }
    let mut matches = Vec::new();
    let mut count = 0usize;
    for (key, sites) in &g.symbols {
        check(deadline, cancelled)?;
        if sites
            .definitions
            .iter()
            .chain(&sites.references)
            .any(|site| {
                site.doc == target
                    && (site.range[0], site.range[1]) <= (line, column)
                    && (line, column) < (site.range[2], site.range[3])
            })
        {
            count += 1;
            if matches.len() < 8 {
                let defs = sites
                    .definitions
                    .iter()
                    .take(MAX_RESULTS)
                    .map(|site| site_json(&g, site))
                    .collect::<Vec<_>>();
                let refs = sites
                    .references
                    .iter()
                    .take(MAX_RESULTS)
                    .map(|site| site_json(&g, site))
                    .collect::<Vec<_>>();
                matches.push(json!({"symbolId":digest(key.as_bytes()),"definitions":defs,"references":refs,
                    "definitionCount":sites.definitions.len(),"referenceCount":sites.references.len(),
                    "truncated":sites.definitions.len()>MAX_RESULTS||sites.references.len()>MAX_RESULTS}));
            }
        }
    }
    let mut result = common(&g);
    result["source"] = json!(args[1]);
    result["positionEncoding"] = json!(g.docs[target].encoding);
    result["matches"] = json!(matches);
    result["matchCount"] = json!(count);
    result["truncated"] = json!(count > 8);
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_symbols_do_not_collide_across_files() {
        assert_ne!(symbol_key("a.rs", "local 0"), symbol_key("b.rs", "local 0"));
        assert_eq!(
            symbol_key("a.rs", "scip-rust cargo a 1 symbol."),
            symbol_key("b.rs", "scip-rust cargo a 1 symbol.")
        );
        assert!(!canonical("../x.rs"));
        assert!(!canonical("a\\b.rs"));
    }
}
