//! Small, typed, compiled adapter interface. Policy, budgets and auditing remain
//! the caller's (the Rust broker or native operator bridge) responsibility.
use crate::{capability, digest, state::State};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MAX_FILE_BYTES: u64 = 1_048_576;
const TIMEOUT_SECS: u64 = 5;

#[derive(Debug)]
enum AdapterError {
    Invalid(String),
    Denied(String),
    Read(String),
    Cancelled,
    Deadline,
}
impl std::fmt::Display for AdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) => write!(f, "adapter.invalid_request: {message}"),
            Self::Denied(message) => write!(f, "adapter.access_denied: {message}"),
            Self::Read(message) => write!(f, "adapter.read_failed: {message}"),
            Self::Cancelled => f.write_str("adapter.cancelled"),
            Self::Deadline => f.write_str("adapter.deadline_exceeded"),
        }
    }
}

/// This initial environment is a local, task-scoped worktree. No adapter can
/// choose its own root, policy, timeout or cancellation token.
struct Environment<'a> {
    state: &'a State,
    cancelled: Option<&'a AtomicBool>,
    deadline: Instant,
}
impl Environment<'_> {
    fn check(&self) -> Result<(), AdapterError> {
        if self
            .cancelled
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Err(AdapterError::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(AdapterError::Deadline);
        }
        Ok(())
    }
}

trait Adapter: Sync {
    fn id(&self) -> (&'static str, &'static str);
    fn metadata(&self) -> Value;
    fn execute(&self, env: &Environment<'_>, args: &[String]) -> Result<Value, AdapterError>;
}

struct Fingerprint;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FileObservation<'a> {
    path: &'a str,
    sha256: String,
    bytes: usize,
    observation: &'static str,
    does_not_prove_outcome: bool,
}

impl Adapter for Fingerprint {
    fn id(&self) -> (&'static str, &'static str) {
        ("workspace", "fingerprint")
    }
    fn metadata(&self) -> Value {
        json!({
            "adapterId": "workspace.fingerprint",
            "version": 1,
            "environment": "local_worktree",
            "inputSchema": {"type":"array","minItems":1,"maxItems":1,"items":{"type":"string"}},
            "outputSchema": {
                "type":"object", "additionalProperties":false,
                "required":["path","sha256","bytes","observation","doesNotProveOutcome"],
                "properties":{
                    "path":{"type":"string"},
                    "sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                    "bytes":{"type":"integer","minimum":0,"maximum":MAX_FILE_BYTES},
                    "observation":{"const":"file_digest"},
                    "doesNotProveOutcome":{"const":true}
                }
            },
            "maxReadBytes":MAX_FILE_BYTES,
            "deadlineSeconds":TIMEOUT_SECS,
            "cancellation":"cooperative_boundary_checks",
            "evidence":"file_digest_observation",
            "sideEffects":"none_on_source_or_external_systems"
        })
    }
    fn execute(&self, env: &Environment<'_>, args: &[String]) -> Result<Value, AdapterError> {
        env.check()?;
        let path = args
            .first()
            .ok_or_else(|| AdapterError::Invalid("missing path".into()))?;
        let descriptor = capability::operation("workspace", "fingerprint")
            .ok_or_else(|| AdapterError::Invalid("missing operation descriptor".into()))?;
        descriptor
            .validate(args.len())
            .map_err(AdapterError::Invalid)?;
        descriptor
            .repository_resource(path)
            .map_err(AdapterError::Invalid)?;
        env.state
            .read_allowed(path, false)
            .map_err(AdapterError::Denied)?;
        let bytes = env
            .state
            .read_worktree_file(Path::new(path), MAX_FILE_BYTES)
            .map_err(AdapterError::Read)?;
        env.check()?;
        serde_json::to_value(FileObservation {
            path,
            sha256: digest(&bytes),
            bytes: bytes.len(),
            observation: "file_digest",
            does_not_prove_outcome: true,
        })
        .map_err(|_| AdapterError::Invalid("observation serialization".into()))
    }
}

// Runtime lookup of compiled, trusted implementations. No user-supplied code
// is loaded here; signed plugins and MCP retain their existing broker routes.
struct Syntax;
impl Adapter for Syntax {
    fn id(&self) -> (&'static str, &'static str) {
        ("index", "syntax")
    }
    fn metadata(&self) -> Value {
        json!({
            "adapterId":"index.syntax","version":1,"environment":"local_worktree",
            "inputSchema":{"type":"array","minItems":1,"maxItems":2,"items":{"type":"string"}},
            "outputSchema":{"type":"object","required":["path","sha256","syntax","requiresVerification"]},
            "maxReadBytes":MAX_FILE_BYTES,"deadlineSeconds":TIMEOUT_SECS,
            "cancellation":"parser_progress_and_boundary_checks",
            "evidence":"syntax_observation","sideEffects":"none_on_source_or_external_systems"
        })
    }
    fn execute(&self, env: &Environment<'_>, args: &[String]) -> Result<Value, AdapterError> {
        env.check()?;
        let descriptor = capability::operation("index", "syntax")
            .ok_or_else(|| AdapterError::Invalid("missing descriptor".into()))?;
        descriptor
            .validate(args.len())
            .map_err(AdapterError::Invalid)?;
        let path = &args[0];
        descriptor
            .repository_resource(path)
            .map_err(AdapterError::Invalid)?;
        env.state
            .read_allowed(path, false)
            .map_err(AdapterError::Denied)?;
        let bytes = env
            .state
            .read_worktree_file(Path::new(path), MAX_FILE_BYTES)
            .map_err(AdapterError::Read)?;
        let observed = crate::syntax::inspect(
            Path::new(path),
            &bytes,
            args.get(1).map(String::as_str),
            || env.check().is_err(),
        );
        env.check()?;
        let observed = observed.map_err(AdapterError::Invalid)?;
        Ok(
            json!({"path":path,"sha256":digest(&bytes),"syntax":observed,"requiresVerification":true}),
        )
    }
}

static ADAPTERS: &[&dyn Adapter] = &[&Fingerprint, &Syntax];

fn registered(tool: &str, op: &str) -> Option<&'static dyn Adapter> {
    ADAPTERS
        .iter()
        .copied()
        .find(|adapter| adapter.id() == (tool, op))
}

pub(crate) fn metadata(tool: &str, op: &str) -> Option<Value> {
    registered(tool, op).map(Adapter::metadata)
}

pub(crate) fn invoke(
    state: &State,
    tool: &str,
    op: &str,
    args: &[String],
    cancelled: Option<&AtomicBool>,
) -> Option<Result<Value, String>> {
    let adapter = registered(tool, op)?;
    let env = Environment {
        state,
        cancelled,
        deadline: Instant::now() + Duration::from_secs(TIMEOUT_SECS),
    };
    Some(
        adapter
            .execute(&env, args)
            .map_err(|error| error.to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adapter_control_refuses_cancelled_or_expired_execution() {
        let root =
            std::env::temp_dir().join(format!("jani-adapter-{}", jani_core::process::unique_id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("source.txt"), "sample").unwrap();
        let state = State::open(&root, &root.join(".jani"), "tenant-a", "task-a").unwrap();
        let cancelled = AtomicBool::new(true);
        let args = vec!["source.txt".into()];
        let result = invoke(&state, "workspace", "fingerprint", &args, Some(&cancelled)).unwrap();
        assert_eq!(result.unwrap_err(), "adapter.cancelled");
        let env = Environment {
            state: &state,
            cancelled: None,
            deadline: Instant::now(),
        };
        assert!(matches!(
            Fingerprint.execute(&env, &args),
            Err(AdapterError::Deadline)
        ));
        assert!(metadata("workspace", "fingerprint").is_some());
        assert!(metadata("workspace", "unknown").is_none());
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }
}
