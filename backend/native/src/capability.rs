//! Versioned, advisory catalogue for native engineering operations.
//! Discovery is not authority: every invocation still passes the broker.
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    NativeTask,
    RepositoryFile,
}

#[derive(Clone, Copy, Debug)]
pub struct Operation {
    pub name: &'static str,
    pub args: &'static str,
    pub min_args: usize,
    pub max_args: usize,
    pub path_index: Option<usize>,
    pub mutating: bool,
    pub privileged: bool,
    pub scope: Scope,
}

const fn op(
    name: &'static str,
    args: &'static str,
    min_args: usize,
    max_args: usize,
    path_index: Option<usize>,
    mutating: bool,
    privileged: bool,
) -> Operation {
    Operation {
        name,
        args,
        min_args,
        max_args,
        path_index,
        mutating,
        privileged,
        scope: Scope::NativeTask,
    }
}
impl Operation {
    const fn repository_file(mut self) -> Self {
        self.scope = Scope::RepositoryFile;
        self
    }

    /// Map an exact path to its policy resource before any file access.
    /// Reject ambiguous separators and spellings rather than authorizing one
    /// path and then reading another (e.g. a literal backslash on Unix).
    pub fn repository_resource(&self, path: &str) -> Result<String, String> {
        if self.scope != Scope::RepositoryFile
            || path.contains(['\\', ':'])
            || path.chars().any(char::is_control)
            || path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err("invalid canonical repository file path".into());
        }
        jani_core::config::validate_relative(std::path::Path::new(path))?;
        jani_core::types::canonical_resource("repo", path)
    }

    pub fn validate(&self, count: usize) -> Result<(), String> {
        if (self.min_args..=self.max_args).contains(&count) {
            Ok(())
        } else {
            Err(format!(
                "native operation {} requires {}..={} arguments",
                self.name, self.min_args, self.max_args
            ))
        }
    }
}

type Family = (&'static str, &'static str, &'static [Operation]);

const FAMILIES: &[Family] = &[
    (
        "index",
        "Bounded source indexing and dependency metadata.",
        &[
            op("build", "", 0, 0, None, true, false),
            op("search", "QUERY", 1, 1, None, false, false),
            op(
                "candidates",
                "IDENTIFIER [CURSOR]",
                1,
                2,
                None,
                false,
                false,
            ),
            op(
                "dense",
                "INDEX.json QUERY.json [LIMIT]",
                2,
                3,
                Some(0),
                false,
                false,
            )
            .repository_file(),
            op(
                "semantic",
                "QUERY [LIMIT] [CURSOR]",
                1,
                3,
                None,
                false,
                false,
            ),
            op(
                "scip-symbol",
                "INDEX.scip SOURCE_PATH LINE COLUMN [SNAPSHOT.json]",
                4,
                5,
                Some(0),
                false,
                false,
            )
            .repository_file(),
            op(
                "scip-graph",
                "INDEX.scip [SOURCE_PATH|-] [SNAPSHOT.json]",
                1,
                3,
                Some(0),
                false,
                false,
            )
            .repository_file(),
            op(
                "scip-edges",
                "INDEX.scip [OFFSET] [SNAPSHOT.json]",
                1,
                3,
                Some(0),
                false,
                false,
            )
            .repository_file(),
            op("syntax", "PATH [IDENTIFIER]", 1, 2, Some(0), false, false).repository_file(),
            op(
                "cargo-graph",
                "RELATIVE_METADATA_JSON",
                1,
                1,
                Some(0),
                false,
                false,
            ),
        ],
    ),
    (
        "context",
        "Pinned and budgeted task context.",
        &[
            op("pin", "PATH", 1, 1, Some(0), true, false),
            op("assemble", "QUERY [TOKENS]", 1, 2, None, true, false),
            op("show", "", 0, 0, None, false, false),
        ],
    ),
    (
        "planner",
        "Dependency-ordered plans with evidence per node.",
        &[
            op("create", "PLAN.json", 1, 1, Some(0), true, false),
            op("inspect", "", 0, 0, None, false, false),
            op("report", "NODE EVIDENCE", 2, 2, None, true, false),
            op("verify", "NODE", 1, 1, None, true, true),
        ],
    ),
    (
        "pruner",
        "Preview or remove disposable context metadata.",
        &[
            op("preview", "", 0, 0, None, false, false),
            op("run", "", 0, 0, None, true, false),
        ],
    ),
    (
        "checkpoint",
        "Task-scoped plan checkpoints; no replay.",
        &[
            op("create", "", 0, 0, None, true, false),
            op("inspect", "", 0, 0, None, false, false),
            op("resume", "", 0, 0, None, false, false),
        ],
    ),
    (
        "verifier",
        "Select checks; execution requires the command broker.",
        &[
            op("select", "", 0, 0, None, false, false),
            op("run", "", 0, 0, None, false, true),
        ],
    ),
    (
        "impact",
        "Estimate what a source path touches.",
        &[op("analyze", "PATH", 1, 1, Some(0), false, false)],
    ),
    (
        "scheduler",
        "Select dependency-ready plan nodes.",
        &[op("next", "", 0, 0, None, false, false)],
    ),
    (
        "workspace",
        "Inspect worktree metadata; no direct source mutation.",
        &[
            op("status", "", 0, 0, None, false, false),
            op("snapshot", "", 0, 0, None, true, false),
            op("rollback", "", 0, 0, None, false, true),
            op("capabilities", "", 0, 0, None, false, false),
            op("fingerprint", "PATH", 1, 1, Some(0), false, false).repository_file(),
        ],
    ),
    (
        "evidence",
        "Record and check file digests; not outcome proof.",
        &[
            op("record", "ID FILE", 2, 2, Some(1), true, false),
            op("check", "ID", 1, 1, None, false, false),
            op("list", "", 0, 0, None, false, false),
        ],
    ),
    (
        "optimizer",
        "Review audit records for advisory improvements.",
        &[op("review", "", 0, 0, None, false, false)],
    ),
    (
        "simulator",
        "Deterministic simulation, without effects.",
        &[op("run", "[SEED]", 0, 1, None, false, false)],
    ),
];

pub fn operation(tool: &str, name: &str) -> Option<&'static Operation> {
    FAMILIES
        .iter()
        .find(|(family, _, _)| *family == tool)?
        .2
        .iter()
        .find(|op| op.name == name)
}

pub fn catalogue() -> Value {
    json!(FAMILIES
        .iter()
        .map(|(tool, summary, ops)| json!({
            "tool": tool, "summary": summary, "version": 1,
            "operations": ops.iter().map(|op| json!({
                "name": op.name, "args": op.args,
                "minArgs": op.min_args, "maxArgs": op.max_args,
                "pathIndex": op.path_index, "mutating": op.mutating,
                "privileged": op.privileged, "runnable": !op.mutating && !op.privileged,
                "modelCallable": !op.privileged,
                "authorizationRequired": true,
            "adapter": crate::engineering::metadata(tool, op.name),
            "scope": match op.scope {
                Scope::NativeTask => "native_task",
                Scope::RepositoryFile => "repository_file",
            },
            "effect": if op.mutating { "control" } else { "read" },
            "risk": if op.mutating { "R1" } else { "R0" },
            })).collect::<Vec<_>>(),
        }))
        .collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalogue_is_unique_and_covers_native_families() {
        let mut seen = std::collections::BTreeSet::new();
        assert_eq!(FAMILIES.len(), crate::TOOLS.len());
        for (family, _, ops) in FAMILIES {
            assert!(crate::TOOLS.contains(family));
            for op in *ops {
                assert!(seen.insert((*family, op.name)));
                assert!(op.min_args <= op.max_args);
                assert!(op.path_index.is_none_or(|i| i < op.min_args));
            }
        }
        assert!(operation("workspace", "missing").is_none());
        assert!(operation("workspace", "fingerprint")
            .unwrap()
            .validate(0)
            .is_err());
        assert!(operation("workspace", "fingerprint")
            .unwrap()
            .validate(1)
            .is_ok());
        assert!(operation("workspace", "fingerprint")
            .unwrap()
            .validate(2)
            .is_err());
        assert!(operation("planner", "verify").unwrap().privileged);
    }
}
