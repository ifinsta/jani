use crate::approvals::{ApprovalStore, NewApproval};
use crate::budget::BudgetLedger;
use crate::config::{Config, ExecMode};
use crate::consent::{Consent, ConsentAnswer, ConsentRequest, Question};
use crate::data::{redact_json, Governance};
use crate::exec;
use crate::execpolicy::{self, Basis, Verdict};
use crate::identity::VerifiedIdentity;
use crate::journal::{decision as journal_decision, reason, EventInput, Journal};
use crate::permissions::{Mode, Request as PermissionRequest, Verdict as PermissionVerdict};
use crate::plugins::{self, PluginRegistry};
use crate::policy::{action_profile, contract_allows_action, contract_allows_write, PolicyEngine};
use crate::seen::SeenFiles;
use crate::skills::Catalog;
use crate::tools::{action, Tool};
use crate::types::{
    canonical_resource, json_digest, new_id, sha256_hex, ActionRequest, Classification,
    Constraints, Decision, Effect, NetworkPolicy, PolicyDecision, RiskTier, SandboxProfile,
    ToolResult,
};
use crate::workspace::Workspace;
use jani_store::tasks::{EffectGate, TaskStore};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};

/// Admission for the legacy synchronous effect executor. The semaphore is
/// separate from the storage pool, so an operator wait cannot consume every
/// storage worker. Each admitted effect holds its slot through reconciliation.
pub async fn admit(
    cancelled: Option<&AtomicBool>,
    authority: jani_core::authority::AuthorityWindow,
) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    use std::sync::{Arc, OnceLock};
    use tokio::sync::Semaphore;
    static POOL: OnceLock<Result<Arc<Semaphore>, String>> = OnceLock::new();
    let slots = POOL
        .get_or_init(|| {
            let limit = match std::env::var("JANI_TOOL_WORKERS") {
                Ok(value) => value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=128).contains(n))
                    .ok_or("JANI_TOOL_WORKERS must be in 1..=128")?,
                Err(std::env::VarError::NotPresent) => 8,
                Err(error) => return Err(error.to_string()),
            };
            Ok(Arc::new(Semaphore::new(limit)))
        })
        .clone()?;
    await_slot(slots, cancelled, authority).await
}

async fn await_slot(
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    cancelled: Option<&AtomicBool>,
    authority: jani_core::authority::AuthorityWindow,
) -> Result<tokio::sync::OwnedSemaphorePermit, String> {
    use std::time::Duration;
    let check = || {
        if cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Err("tool admission cancelled".to_string());
        }
        authority
            .require_current()
            .map_err(|error| error.to_string())
    };
    let pending = slots.acquire_owned();
    tokio::pin!(pending);
    loop {
        check()?;
        // Keep the same acquire future so periodic checks retain FIFO order.
        tokio::select! {
            result = &mut pending => {
                let permit = result.map_err(|_| "tool execution pool closed")?;
                check()?;
                return Ok(permit);
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

/// The rules that govern `read`, applied to one file, for callers that show
/// file contents without a `read` call.
pub(crate) fn read_permitted(
    cfg: &Config,
    policy: &PolicyEngine,
    identity: &VerifiedIdentity,
    contract: Option<&crate::types::WorkContract>,
    task_id: &str,
    path: &str,
) -> bool {
    let resource = format!("repo:{path}");
    if let Some(rules) = cfg.permissions.as_ref() {
        let request = PermissionRequest::Read {
            path,
            directory: false,
        };
        if matches!(
            rules.check(Some(&request), Effect::Read),
            PermissionVerdict::Deny { .. } | PermissionVerdict::Ask { .. }
        ) {
            return false;
        }
    }
    if !contract_allows_action(contract, action::REPO_READ, &resource) {
        return false;
    }
    if policy.effective.bundle.is_none() {
        return true;
    }
    let request = ActionRequest {
        task_id: task_id.into(),
        invocation_id: "read-check".into(),
        tenant_id: identity.tenant.clone(),
        principal_id: identity.principal.clone(),
        action: action::REPO_READ.into(),
        resource,
        effect: Effect::Read,
        risk: RiskTier::R0,
        arguments_digest: String::new(),
        idempotency_key: None,
    };
    policy
        .evaluate_with_identity(cfg, Some(identity), &request)
        .decision
        == Decision::Permit
}

pub struct Broker<'a> {
    pub cfg: &'a Config,
    pub policy: &'a PolicyEngine,
    pub identity: &'a VerifiedIdentity,
    pub governance: &'a Governance,
    pub contract: Option<&'a crate::types::WorkContract>,
    pub catalog: &'a Catalog,
    pub plugins: Option<&'a PluginRegistry>,
    pub journal: &'a mut Journal,
    pub approvals: &'a mut ApprovalStore,
    pub budget: &'a mut BudgetLedger,
    pub tasks: Option<&'a mut TaskStore>,
    pub task_epoch: u64,
    pub run_id: String,
    pub task_id: String,
    pub default_profile: SandboxProfile,
    pub default_network: NetworkPolicy,
    pub approval_ids: &'a [String],
    /// Who to ask when `--exec smart` meets a command it cannot classify as safe.
    pub consent: Option<&'a dyn Consent>,
    /// Command prefixes the operator allowed "for this session".
    pub session_exec: &'a mut Vec<Vec<String>>,
    /// The operator's MCP servers, when the run has any.
    pub mcp: Option<&'a mut crate::mcp_client::McpClients>,
    /// Set when the agent asked a question nobody could answer yet; the turn ends on it.
    pub asked: &'a mut Option<Question>,
    /// Cooperative/preemptive cancellation signal for child processes & gates.
    pub cancelled: Option<&'a AtomicBool>,
    /// What this conversation has been shown of each file. When present, a whole
    /// file cannot be replaced unseen. Absent for callers that are not a model.
    pub seen: Option<&'a mut SeenFiles>,
}

struct Call {
    action: Cow<'static, str>,
    effect: Effect,
    risk: RiskTier,
    resource: String,
}

/// Bounded `args` array accepted by the `native_tool` call.
const MAX_NATIVE_ARGS: usize = 5;

fn get_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string argument '{key}'"))
}

const MAX_QUESTION_CHARS: usize = 500;
const MAX_OPTIONS: usize = 6;
const MAX_OPTION_CHARS: usize = 100;

const MAX_FINGERPRINT_BYTES: u64 = 4 * 1024 * 1024;

fn question_from(args: &Value) -> Result<Question, String> {
    let text = get_str(args, "question")?.trim().to_string();
    if text.is_empty() || text.chars().count() > MAX_QUESTION_CHARS {
        return Err(format!(
            "the question must be 1..={MAX_QUESTION_CHARS} characters"
        ));
    }
    let options: Vec<String> = match args.get("options") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s.chars().count() <= MAX_OPTION_CHARS)
                    .ok_or_else(|| format!("each option must be 1..={MAX_OPTION_CHARS} characters"))
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("options must be a list of strings".into()),
    };
    if options.len() > MAX_OPTIONS {
        return Err(format!(
            "at most {MAX_OPTIONS} options; ask a narrower question"
        ));
    }
    Ok(Question { text, options })
}

/// A file change that has been worked out but not made.
struct Proposed {
    content: String,
    /// Set for `edit`.
    replacements: Option<usize>,
}

pub(crate) fn canonical_path(path: &str) -> Result<String, String> {
    let resource = canonical_resource("repo", path)?;
    Ok(resource
        .strip_prefix("repo:")
        .unwrap_or(&resource)
        .to_string())
}

fn edit_args(args: &Value) -> Result<(&str, &str, bool), String> {
    Ok((
        get_str(args, "old_text")?,
        get_str(args, "new_text")?,
        args.get("replace_all")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    ))
}

fn offset_arg(args: &Value) -> usize {
    args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize
}

fn page_data(page: crate::workspace::Page) -> Value {
    let mut data = json!({
        "contents": page.contents,
        "startLine": page.start_line,
        "endLine": page.end_line,
        "totalLines": page.total_lines,
        "truncated": page.next_offset.is_some() || page.cut_line,
        "sha256": page.digest,
    });
    if let Some(next) = page.next_offset {
        data["nextOffset"] = json!(next);
        data["note"] = json!(format!(
            "Only lines {}-{} of {} are shown. Read again with offset={next} for more",
            page.start_line, page.end_line, page.total_lines
        ));
    }
    if page.cut_line {
        data["lineCut"] = json!(true);
        data["note"] = json!(format!(
            "Line {} is too long to show whole; the rest of that line is missing here",
            page.start_line
        ));
    }
    data
}

fn listing_data(listing: crate::workspace::Listing) -> Value {
    let truncated = listing.next_offset.is_some() || listing.incomplete;
    let mut notes = Vec::new();
    if let Some(next) = listing.next_offset {
        notes.push(format!(
            "Showing {} of {} entries. Call again with offset={next}, or narrow with directory or glob",
            listing.entries.len(),
            listing.total
        ));
    }
    if listing.incomplete {
        notes.push("Some entries could not be walked, so this is not everything".into());
    }
    if listing.ignored > 0 {
        notes.push(format!(
            "{} ignored entries (.gitignore) are not shown",
            listing.ignored
        ));
    }
    let mut data = json!({
        "files": listing.entries.join("\n"),
        "total": listing.total,
        "truncated": truncated,
    });
    if let Some(next) = listing.next_offset {
        data["nextOffset"] = json!(next);
    }
    if !notes.is_empty() {
        data["note"] = json!(notes.join(". "));
    }
    data
}

fn found_data(found: crate::workspace::Found) -> Value {
    let mut data = json!({
        "matches": found.matches.join("\n"),
        "count": found.matches.len(),
        "truncated": found.next_offset.is_some() || found.incomplete,
        "filesSearched": found.files_searched,
        "filesSkipped": found.files_skipped,
    });
    if let Some(next) = found.next_offset {
        data["nextOffset"] = json!(next);
        data["note"] = json!(format!(
            "There are more matches. Call again with offset={next}"
        ));
    } else if found.incomplete {
        data["note"] = json!("The search stopped before covering every file; narrow it");
    }
    data
}

/// `%41` as `A`, so that encoding does not hide a secret from inspection.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = |index: usize| {
            bytes
                .get(index)
                .and_then(|byte| char::from(*byte).to_digit(16))
        };
        match (bytes[at], hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                at += 3;
            }
            (byte, _, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn get_argv(value: &Value) -> Result<Vec<String>, String> {
    value
        .get("argv")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing array 'argv'".to_string())?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "argv requires string elements".to_string())
        })
        .collect()
}

fn safe_label(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '*' | '?'))
    {
        return Err("resource label contains unsupported characters".into());
    }
    Ok(())
}

impl<'a> Broker<'a> {
    fn call_for(&self, tool: Tool, args: &Value) -> Result<Call, String> {
        match tool {
            Tool::SkillRead => {
                let name = get_str(args, "name")?;
                safe_label(name)?;
                Ok(Call {
                    action: Cow::Borrowed(action::SKILL_READ),
                    effect: Effect::Read,
                    risk: RiskTier::R0,
                    resource: format!("skill:{name}"),
                })
            }
            Tool::List => {
                let directory = args.get("directory").and_then(Value::as_str).unwrap_or(".");
                Ok(Call {
                    action: Cow::Borrowed(action::REPO_LIST),
                    effect: Effect::Read,
                    risk: RiskTier::R0,
                    resource: canonical_resource("repo", directory)?,
                })
            }
            Tool::Read => Ok(Call {
                action: Cow::Borrowed(action::REPO_READ),
                effect: Effect::Read,
                risk: RiskTier::R0,
                resource: canonical_resource("repo", get_str(args, "path")?)?,
            }),
            Tool::ViewImage => Ok(Call {
                action: Cow::Borrowed(action::REPO_READ),
                effect: Effect::Read,
                risk: RiskTier::R0,
                resource: canonical_resource("repo", get_str(args, "path")?)?,
            }),
            Tool::Search => {
                get_str(args, "pattern")?;
                let directory = args.get("directory").and_then(Value::as_str).unwrap_or(".");
                Ok(Call {
                    action: Cow::Borrowed(action::REPO_SEARCH),
                    effect: Effect::Read,
                    risk: RiskTier::R0,
                    resource: canonical_resource("repo", directory)?,
                })
            }
            Tool::Edit => {
                get_str(args, "old_text")?;
                get_str(args, "new_text")?;
                Ok(Call {
                    action: Cow::Borrowed(action::REPO_WRITE),
                    effect: Effect::LocalWrite,
                    risk: RiskTier::R2,
                    resource: canonical_resource("repo", get_str(args, "path")?)?,
                })
            }
            Tool::Write => {
                get_str(args, "content")?;
                Ok(Call {
                    action: Cow::Borrowed(action::REPO_WRITE),
                    effect: Effect::LocalWrite,
                    risk: RiskTier::R2,
                    resource: canonical_resource("repo", get_str(args, "path")?)?,
                })
            }
            Tool::NativeTool => {
                let native = get_str(args, "tool")?;
                let operation = get_str(args, "operation")?;
                let descriptor = jani_native::capability::operation(native, operation)
                    .ok_or("unknown native capability or operation")?;
                let extra = args
                    .get("args")
                    .and_then(Value::as_array)
                    .ok_or("native args must be an array")?;
                descriptor.validate(extra.len())?;
                if descriptor.privileged {
                    return Err("native privileged action is not available to the model".into());
                }
                if descriptor.scope == jani_native::capability::Scope::RepositoryFile {
                    let path = extra[descriptor.path_index.ok_or("missing path index")?]
                        .as_str()
                        .ok_or("native path must be a string")?;
                    return Ok(Call {
                        action: Cow::Borrowed(action::REPO_READ),
                        effect: Effect::Read,
                        risk: RiskTier::R0,
                        resource: descriptor.repository_resource(path)?,
                    });
                }
                let is_mutation = descriptor.mutating;
                Ok(Call {
                    action: Cow::Borrowed(if is_mutation {
                        action::NATIVE_CONTROL
                    } else {
                        action::NATIVE_READ
                    }),
                    effect: if is_mutation {
                        Effect::Control
                    } else {
                        Effect::Read
                    },
                    risk: if is_mutation {
                        RiskTier::R1
                    } else {
                        RiskTier::R0
                    },
                    resource: format!(
                        "native:{}:{}:{native}:{operation}",
                        self.identity.tenant, self.task_id
                    ),
                })
            }
            Tool::Ask => {
                question_from(args)?;
                Ok(Call {
                    action: action::AGENT_ASK.into(),
                    // Asking changes nothing: read-level, so it needs no write or exec grant.
                    effect: Effect::Read,
                    risk: RiskTier::R0,
                    resource: "question".into(),
                })
            }
            Tool::Checklist => {
                crate::checklist::parse(args)?;
                Ok(Call {
                    action: action::AGENT_CHECKLIST.into(),
                    // Showing a list changes nothing, so it needs no write or exec grant.
                    // A contract or signed policy still has to permit it.
                    effect: Effect::Read,
                    risk: RiskTier::R0,
                    resource: "checklist".into(),
                })
            }
            Tool::Remember => {
                get_str(args, "topic")?;
                get_str(args, "note")?;
                Ok(Call {
                    action: action::MEMORY_WRITE.into(),
                    // Writes to the operator's state directory, not the worktree, so it is
                    // a control action: it needs a policy that permits `memory.write`, not
                    // the operator's file-editing grant.
                    effect: Effect::Control,
                    risk: RiskTier::R1,
                    resource: "memory:notes".into(),
                })
            }
            Tool::Command => {
                let argv = get_argv(args)?;
                let program = argv.first().ok_or("empty executable")?;
                safe_label(program)?;
                let (effect, risk) = action_profile(action::COMMAND_EXEC);
                Ok(Call {
                    action: Cow::Borrowed(action::COMMAND_EXEC),
                    effect,
                    risk,
                    resource: format!("command:{program}"),
                })
            }
            Tool::Fetch => {
                let target = crate::fetch::check_url(&self.cfg.allow_fetch, get_str(args, "url")?)?;
                Ok(Call {
                    action: Cow::Borrowed(action::WEB_FETCH),
                    effect: Effect::Read,
                    risk: RiskTier::R1,
                    resource: target.resource(),
                })
            }
            Tool::WebSearch => {
                let (effect, risk) = action_profile(action::WEB_SEARCH);
                Ok(Call {
                    action: Cow::Borrowed(action::WEB_SEARCH),
                    effect,
                    risk,
                    resource: crate::fetch::SEARCH_RESOURCE.into(),
                })
            }
            Tool::Mcp => {
                let tool = self.mcp_tool(args)?;
                let part = tool
                    .name
                    .rsplit_once("__")
                    .map_or(tool.name.as_str(), |(_, part)| part);
                // Only the operator's word makes a call a read.
                let (effect, risk) = if tool.read_only {
                    (Effect::Read, RiskTier::R1)
                } else {
                    (Effect::Control, RiskTier::R2)
                };
                Ok(Call {
                    action: Cow::Owned(format!("{}{}.{part}", action::MCP_PREFIX, tool.server)),
                    effect,
                    risk,
                    resource: format!("mcp:{}:{part}", tool.server),
                })
            }
            Tool::Plugin => {
                let plugin_id = get_str(args, "plugin_id")?;
                let cap_name = get_str(args, "capability")?;
                safe_label(plugin_id)?;
                safe_label(cap_name)?;
                let registry = self.plugins.ok_or("plugin registry unavailable")?;
                let (_, cap) = registry.capability(plugin_id, cap_name)?;
                let inner = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
                plugins::enforce_human_commit_invariant(cap, &inner)?;
                let mut effect = cap.effect;
                let mut risk = cap.risk_tier;
                if plugins::is_commit_or_merge_cap(&cap.name) {
                    effect = Effect::ExternalWrite;
                    if risk < RiskTier::R3 {
                        risk = RiskTier::R3;
                    }
                }
                Ok(Call {
                    action: Cow::Owned(format!(
                        "{}{plugin_id}.{cap_name}",
                        action::CONNECTOR_PREFIX
                    )),
                    effect,
                    risk,
                    resource: format!("connector:{plugin_id}:{cap_name}"),
                })
            }
        }
    }

    /// Why a fetch is turned away before anything else is considered. The URL
    /// leaves this machine, so one carrying a recognisable secret does not.
    fn refused_fetch(&self, args: &Value) -> Result<(), (&'static str, String)> {
        let refused = |why: String| (reason::FETCH_REFUSED, why);
        if self.cfg.allow_fetch.is_empty() {
            return Err(refused(
                "web fetch is not enabled; the operator starts Jani with --allow-fetch HOST".into(),
            ));
        }
        let url = get_str(args, "url").map_err(refused)?;
        for text in [url.to_string(), percent_decoded(url)] {
            let seen = self
                .governance
                .classify_tool_output("web-url", "web:url", &text);
            if seen.secrets_found > 0 {
                return Err((
                    reason::FETCH_URL_SECRET,
                    "the URL looks like it contains a secret, so it was not sent".into(),
                ));
            }
        }
        crate::fetch::check_url(&self.cfg.allow_fetch, url).map_err(refused)?;
        Ok(())
    }

    fn check_web_search(&self, args: &Value) -> Result<(), (&'static str, String)> {
        let refuse = |error| (reason::WEB_SEARCH_REFUSED, error);
        let key = crate::fetch::search_key(self.cfg).ok_or_else(|| refuse("Web search requires --web-search and BRAVE_SEARCH_API_KEY in a local unmanaged session.".into()))?;
        let query =
            crate::fetch::search_query(get_str(args, "query").map_err(refuse)?).map_err(refuse)?;
        for text in [query.to_owned(), percent_decoded(query)] {
            let classified = self.governance.classify_tool_output(
                "web-search-query",
                crate::fetch::SEARCH_RESOURCE,
                &text,
            );
            if classified.original >= Classification::Confidential
                || key.to_str().is_ok_and(|key| text.contains(key))
            {
                return Err((reason::WEB_SEARCH_SENSITIVE, "The search query may contain sensitive data and was not sent. Use public search terms only.".into()));
            }
        }
        Ok(())
    }

    /// A redirect keeps the permission the original request got only if it stays
    /// on the same resource. Anywhere else has to be permitted outright.
    fn may_follow(&self, from: &str, next: &crate::fetch::Target) -> Result<(), String> {
        let resource = next.resource();
        if resource == from {
            return Ok(());
        }
        if !contract_allows_action(self.contract, action::WEB_FETCH, &resource) {
            return Err("the work contract does not grant it".into());
        }
        let request = ActionRequest {
            task_id: self.task_id.clone(),
            invocation_id: new_id("inv"),
            tenant_id: self.identity.tenant.clone(),
            principal_id: self.identity.principal.clone(),
            action: action::WEB_FETCH.into(),
            resource,
            effect: Effect::Read,
            risk: RiskTier::R1,
            arguments_digest: sha256_hex(next.url().as_bytes()),
            idempotency_key: None,
        };
        let decision = self
            .policy
            .evaluate_with_identity(self.cfg, Some(self.identity), &request);
        if decision.decision == Decision::Permit {
            Ok(())
        } else {
            Err("policy does not permit it outright; fetch that address itself".into())
        }
    }

    fn permission_request<'v>(
        &'v self,
        tool: Tool,
        args: &'v Value,
    ) -> Result<Option<PermissionRequest<'v>>, String> {
        match tool {
            Tool::Read | Tool::ViewImage => Ok(Some(PermissionRequest::Read {
                path: get_str(args, "path")?,
                directory: false,
            })),
            Tool::SkillRead => Ok(self
                .catalog
                .worktree_path(get_str(args, "name")?)
                .map(|path| PermissionRequest::Read {
                    path,
                    directory: false,
                })),
            Tool::List => Ok(Some(PermissionRequest::Read {
                path: args.get("directory").and_then(Value::as_str).unwrap_or("."),
                directory: true,
            })),
            Tool::Search => Ok(Some(PermissionRequest::Read {
                path: args.get("directory").and_then(Value::as_str).unwrap_or("."),
                directory: true,
            })),
            Tool::Write | Tool::Edit => Ok(Some(PermissionRequest::Write {
                path: get_str(args, "path")?,
            })),
            Tool::Command => Ok(Some(PermissionRequest::Command {
                argv: get_argv(args)?,
            })),
            Tool::NativeTool => {
                let native = get_str(args, "tool")?;
                let operation = get_str(args, "operation")?;
                let extra = args
                    .get("args")
                    .and_then(Value::as_array)
                    .ok_or("native args must be an array")?;
                let index = jani_native::capability::operation(native, operation)
                    .ok_or("unknown native capability or operation")?
                    .path_index;
                Ok(index
                    .and_then(|index| extra.get(index))
                    .map(|path| {
                        path.as_str()
                            .map(|path| PermissionRequest::Read {
                                path,
                                directory: false,
                            })
                            .ok_or_else(|| "native path argument must be a string".to_string())
                    })
                    .transpose()?)
            }
            // Notes, questions and task lists touch no path or command: nothing for
            // settings permissions to match.
            // Fetch hosts are the operator's `--allow-fetch` list alone.
            Tool::Plugin
            | Tool::Remember
            | Tool::Ask
            | Tool::Checklist
            | Tool::Fetch
            | Tool::WebSearch => Ok(None),
            Tool::Mcp => {
                let tool = self.mcp_tool(args)?;
                Ok(Some(PermissionRequest::Mcp {
                    server: &tool.server,
                    tool: &tool.tool,
                }))
            }
        }
    }

    // Arguments intentionally mirror the journal schema; splitting them would
    // make call sites harder to audit.
    #[allow(clippy::too_many_arguments)]
    fn audit(
        &mut self,
        invocation_id: &str,
        call: &Call,
        decision: &str,
        reason_code: &str,
        classification: Classification,
        approval_id: Option<&str>,
        receipt_id: Option<&str>,
    ) -> Result<(), String> {
        self.journal.record(EventInput {
            tenant_id: &self.identity.tenant,
            task_id: &self.task_id,
            run_id: &self.run_id,
            invocation_id,
            actor_id: &self.identity.principal,
            worker_id: &self.identity.principal,
            action: call.action.as_ref(),
            resource_digest: &sha256_hex(call.resource.as_bytes()),
            decision,
            reason_code,
            policy_revision: &self.policy.effective.revision,
            approval_id,
            sandbox_receipt_id: receipt_id,
            data_classification: classification,
        })?;
        Ok(())
    }

    /// `--exec smart`: classify the command and, when it is not safe on its own,
    /// get the operator's answer. Returns what the sandbox may additionally
    /// write, or the finished (refused) result.
    fn smart_exec(
        &mut self,
        invocation_id: &str,
        call: &Call,
        args: &Value,
        decision: &mut PolicyDecision,
    ) -> Result<exec::ExecGrant, Box<ToolResult>> {
        let refuse = |this: &mut Self, code: &str, reason: String| {
            let denial = PolicyDecision {
                decision: Decision::Deny,
                reason_code: code.into(),
                decision_id: decision.decision_id.clone(),
                policy_revision: decision.policy_revision.clone(),
                constraints: Constraints {
                    reason: Some(reason.clone()),
                    ..Default::default()
                },
            };
            Box::new(this.deny(invocation_id, call, &denial, reason))
        };
        let argv = match get_argv(args) {
            Ok(argv) => argv,
            Err(error) => return Err(refuse(self, "invalid_tool_request", error)),
        };
        let profile = decision
            .constraints
            .sandbox_profile
            .as_deref()
            .and_then(SandboxProfile::parse)
            .unwrap_or(self.default_profile);
        let network = decision
            .constraints
            .network
            .as_deref()
            .and_then(NetworkPolicy::parse)
            .unwrap_or(self.default_network);
        // Trust follows containment: only a sandbox that makes the worktree
        // read-only (apart from the write scope) and cuts the network counts.
        let (confined, network_cut) = execpolicy::confinement(self.cfg, profile, network);
        let rules = match execpolicy::load_rules(&self.cfg.state_dir) {
            Ok(rules) => rules,
            Err(error) => {
                return Err(refuse(
                    self,
                    "exec_rules_unreadable",
                    format!(
                        "operator command rules could not be read, so no command runs: {error}"
                    ),
                ))
            }
        };
        let verdict = execpolicy::classify(
            &argv,
            &execpolicy::Context {
                cfg: self.cfg,
                confined,
                network_cut,
                rules: &rules,
                session: self.session_exec,
            },
        );
        let granted = || exec::ExecGrant {
            preauthorized: true,
            extra_writable: if confined {
                execpolicy::build_outputs(&argv, &self.cfg.root)
            } else {
                Vec::new()
            },
            ..Default::default()
        };
        match verdict {
            Verdict::Allow(basis) => {
                decision.reason_code = basis.code().into();
                Ok(granted())
            }
            Verdict::Deny { reason } => Err(refuse(self, "exec_policy_denied", reason)),
            Verdict::Ask { reason, suggest } => {
                let line = argv.join(" ");
                if self.policy.effective.bundle.is_some() {
                    // Managed mode: only a signed approval from a second person counts.
                    if decision.decision == Decision::Permit {
                        *decision = PolicyDecision {
                            decision: Decision::RequireApproval,
                            reason_code: "exec_approval_required".into(),
                            decision_id: decision.decision_id.clone(),
                            policy_revision: decision.policy_revision.clone(),
                            constraints: Constraints {
                                approval_class: Some("exec-unclassified".into()),
                                reason: Some(format!("`{line}`: {reason}")),
                                ..decision.constraints.clone()
                            },
                        };
                    }
                    return Ok(granted());
                }
                let Some(consent) = self.consent else {
                    return Err(refuse(
                        self,
                        "exec_consent_required",
                        format!(
                            "`{line}` was not run: {reason}. Nobody is attached who can allow it. Continue independently authorized work; if this is only a verification check already declared for host acceptance, report it as not run and return the scoped change for acceptance instead of asking again. If the command is essential and no authorized alternative exists, tell the operator; they can allow it with `jani exec allow -- {}` or run it in `jani ui`. Do not try a variant of the command to get around this",
                            suggest.join(" ")
                        ),
                    ));
                };
                let answer = consent.ask(&ConsentRequest::command(
                    argv.clone(),
                    reason.clone(),
                    suggest.clone(),
                ));
                if let Err(expired) = self
                    .policy
                    .authority_window(Some(self.identity))
                    .require_current()
                {
                    return Err(refuse(self, expired.reason(), expired.to_string()));
                }
                match answer {
                    ConsentAnswer::Deny => {
                        if self
                            .cancelled
                            .is_some_and(|flag| flag.load(Ordering::SeqCst))
                        {
                            return Err(refuse(
                                self,
                                reason::CANCELLED_BY_OPERATOR,
                                format!("cancelled before executing `{line}`"),
                            ));
                        }
                        Err(refuse(
                            self,
                            "exec_operator_declined",
                            format!("the operator declined `{line}`. Do not retry it or a variant; continue without it or report what you need"),
                        ))
                    }
                    ConsentAnswer::Once => {
                        decision.reason_code = Basis::OperatorOnce.code().into();
                        Ok(granted())
                    }
                    ConsentAnswer::Session => {
                        self.session_exec.push(suggest);
                        decision.reason_code = Basis::OperatorSession.code().into();
                        Ok(granted())
                    }
                    ConsentAnswer::Always => {
                        match execpolicy::add_rule(
                            &self.cfg.state_dir,
                            true,
                            suggest,
                            &self.identity.principal,
                        ) {
                            Ok(_) => {
                                decision.reason_code = Basis::OperatorAlways.code().into();
                                Ok(granted())
                            }
                            Err(error) => Err(refuse(
                                self,
                                "exec_rule_not_saved",
                                format!(
                                    "the rule could not be saved, so `{line}` was not run: {error}"
                                ),
                            )),
                        }
                    }
                }
            }
        }
    }

    fn mcp_tool(&self, args: &Value) -> Result<&crate::mcp_client::McpTool, String> {
        let name = get_str(args, "name")?;
        self.mcp
            .as_deref()
            .and_then(|clients| clients.tool(name))
            .ok_or_else(|| "unknown MCP tool".into())
    }

    /// Run an MCP call without asking only when the operator's configuration or
    /// an answer in this session allows it, or the mode is Bypass.
    fn mcp_consent(
        &mut self,
        invocation_id: &str,
        call: &Call,
        args: &Value,
        decision: &mut PolicyDecision,
    ) -> Result<(), Box<ToolResult>> {
        let refuse = |this: &mut Self, code: &str, reason: String| {
            let denial = PolicyDecision {
                decision: Decision::Deny,
                reason_code: code.into(),
                decision_id: decision.decision_id.clone(),
                policy_revision: decision.policy_revision.clone(),
                constraints: Constraints {
                    reason: Some(reason.clone()),
                    ..Default::default()
                },
            };
            Box::new(this.deny(invocation_id, call, &denial, reason))
        };
        let tool = match self.mcp_tool(args) {
            Ok(tool) => tool.clone(),
            Err(error) => return Err(refuse(self, "invalid_tool_request", error)),
        };
        if self.cfg.live_mode() == Mode::Bypass {
            decision.reason_code = "mcp_bypass_permissions".into();
            return Ok(());
        }
        let session = self
            .mcp
            .as_deref()
            .is_some_and(|clients| clients.session.contains(&tool.name));
        if tool.read_only || tool.allowed || session {
            decision.reason_code = if session {
                "mcp_operator_session".into()
            } else {
                "mcp_operator_configured".into()
            };
            return Ok(());
        }
        let name = tool.name.clone();
        if self.cfg.live_mode() == Mode::Auto {
            return Err(refuse(
                self,
                "mcp_auto_mode",
                format!(
                    "`{name}` was not called: it may change something, and Auto mode does not ask, so this was blocked. Continue without it, or tell the operator; they can switch to Manual (`/mode`, Shift+Tab) or list the tool under \"allow\" for this server in mcp.json. Do not try another route"
                ),
            ));
        }
        let Some(consent) = self.consent else {
            return Err(refuse(
                self,
                "mcp_consent_required",
                format!(
                    "`{name}` was not called: it may change something and nobody is attached who can allow it. Tell the operator; they can list the tool under \"allow\" for this server in mcp.json, or work in the interactive terminal or `jani ui`. Do not try another route"
                ),
            ));
        };
        let shown = self
            .governance
            .inspect_model_output(&args["arguments"].to_string(), "mcp-consent")
            .unwrap_or_else(|_| "(arguments withheld by data rules)".into());
        let excerpt = crate::process::truncate(&shown, 2000);
        let mut reason = format!(
            "the MCP server '{}' will receive these arguments",
            tool.server
        );
        if excerpt.len() < shown.len() {
            reason.push_str(", which are longer than shown");
        }
        let answer = consent.ask(&ConsentRequest::tool(name.clone(), excerpt, reason));
        if let Err(expired) = self
            .policy
            .authority_window(Some(self.identity))
            .require_current()
        {
            return Err(refuse(self, expired.reason(), expired.to_string()));
        }
        match answer {
            ConsentAnswer::Deny => Err(refuse(
                self,
                "mcp_operator_declined",
                format!("the operator declined `{name}`. Do not retry it; continue without it or report what you need"),
            )),
            ConsentAnswer::Once => {
                decision.reason_code = "mcp_operator_once".into();
                Ok(())
            }
            // Lasting permission is written in mcp.json by the operator.
            ConsentAnswer::Session | ConsentAnswer::Always => {
                if let Some(clients) = self.mcp.as_deref_mut() {
                    clients.session.insert(name);
                }
                decision.reason_code = "mcp_operator_session".into();
                Ok(())
            }
        }
    }

    /// A fingerprint of what is at `path` now. Only an ordinary file of modest
    /// size is read; anything else is told apart by its kind, size and time.
    fn edit_target(&self, path: &str) -> Option<String> {
        let target = self.cfg.root.join(path);
        let meta = std::fs::symlink_metadata(&target).ok()?;
        if meta.is_file() && meta.len() <= MAX_FINGERPRINT_BYTES {
            return std::fs::read(target).ok().map(|bytes| sha256_hex(&bytes));
        }
        Some(format!(
            "{:?}:{}:{:?}",
            meta.file_type(),
            meta.len(),
            meta.modified().ok()
        ))
    }

    /// What the edit would change, and the fingerprint of the file it was
    /// compared with. Showing the current file is a read: the same protected
    /// paths, read rules and contract apply as when the agent reads it.
    fn edit_preview(&self, path: &str, after: &str) -> (crate::preview::Preview, Option<String>) {
        use crate::preview::Preview;
        let seen = self.edit_target(path);
        let before = if self.cfg.root.join(path).exists() {
            let resource = format!("repo:{path}");
            let ruled_out = self.cfg.permissions.as_ref().is_some_and(|policy| {
                let request = PermissionRequest::Read {
                    path,
                    directory: false,
                };
                matches!(
                    policy.check(Some(&request), Effect::Read),
                    PermissionVerdict::Deny { .. } | PermissionVerdict::Ask { .. }
                )
            });
            if ruled_out || !contract_allows_action(self.contract, action::REPO_READ, &resource) {
                return (
                    Preview::unavailable(
                        "Reading this file is restricted, so the change is not shown here.",
                    ),
                    seen,
                );
            }
            match (Workspace { cfg: self.cfg }).read(path) {
                Ok(text) => Some(text),
                Err(_) => {
                    return (
                        Preview::unavailable(
                            "The current file cannot be shown (protected, too large or not text).",
                        ),
                        seen,
                    )
                }
            }
        } else {
            None
        };
        // As strict as showing the result of a read: restricted content, and
        // anything above the contract's ceiling, is withheld.
        let resource = format!("repo:{path}");
        let ceiling = self
            .contract
            .and_then(|contract| contract.spec.data_classification);
        let preview = crate::preview::of(before.as_deref(), after, &|text| {
            let found = self
                .governance
                .classify_tool_output("tool-output", &resource, text)
                .effective;
            if found >= Classification::Restricted || ceiling.is_some_and(|max| found > max) {
                return None;
            }
            self.governance
                .inspect_model_output(text, "edit-preview")
                .ok()
        });
        (preview, seen)
    }

    /// Manual mode: put an edit to the operator and act on the answer. "Session"
    /// switches the live mode to Edit automatically, so the next edit does not ask.
    fn edit_consent(
        &mut self,
        invocation_id: &str,
        call: &Call,
        proposed: &Proposed,
        decision: &mut PolicyDecision,
    ) -> Result<(), Box<ToolResult>> {
        let path = call
            .resource
            .strip_prefix("repo:")
            .unwrap_or(&call.resource)
            .to_string();
        let refuse = |this: &mut Self, code: &str, reason: String| {
            let denial = PolicyDecision {
                decision: Decision::Deny,
                reason_code: code.into(),
                decision_id: decision.decision_id.clone(),
                policy_revision: decision.policy_revision.clone(),
                constraints: Constraints {
                    reason: Some(reason.clone()),
                    ..Default::default()
                },
            };
            Box::new(this.deny(invocation_id, call, &denial, reason))
        };
        let Some(consent) = self.consent else {
            return Err(refuse(
                self,
                "edit_consent_required",
                format!(
                    "`{path}` was not changed: Manual mode asks the operator before every edit and nobody is attached who can answer. Tell the operator; they can restart with --permission-mode acceptEdits or work in `jani ui` or the interactive terminal. Do not try another route to change the file"
                ),
            ));
        };
        let bytes = proposed.content.len();
        let summary = match proposed.replacements {
            Some(1) => format!("change one place in {path}"),
            Some(n) => format!("change {n} places in {path}"),
            None if self.cfg.root.join(&path).exists() => {
                format!("overwrite {path} ({bytes} bytes)")
            }
            None => format!("create {path} ({bytes} bytes)"),
        };
        let mut request = ConsentRequest::edit(path.clone(), summary);
        let (preview, seen) = self.edit_preview(&path, &proposed.content);
        request.preview = Some(preview);
        let answer = consent.ask(&request);
        if let Err(expired) = self
            .policy
            .authority_window(Some(self.identity))
            .require_current()
        {
            return Err(refuse(self, expired.reason(), expired.to_string()));
        }
        // The approval was for a change from what the operator saw. If the file
        // moved while they were deciding, ask again rather than overwrite it.
        if answer != ConsentAnswer::Deny && self.edit_target(&path) != seen {
            return Err(refuse(
                self,
                "edit_target_changed",
                format!("`{path}` changed while the operator was deciding, so nothing was written. Read it again before editing"),
            ));
        }
        match answer {
            ConsentAnswer::Deny => {
                if self
                    .cancelled
                    .is_some_and(|flag| flag.load(Ordering::SeqCst))
                {
                    return Err(refuse(
                        self,
                        reason::CANCELLED_BY_OPERATOR,
                        format!("cancelled before editing `{path}`"),
                    ));
                }
                Err(refuse(
                    self,
                    "edit_operator_declined",
                    format!("the operator declined the edit to `{path}`. Do not retry it or work around it; continue without it or report what you need"),
                ))
            }
            ConsentAnswer::Once => {
                decision.reason_code = "edit_operator_once".into();
                Ok(())
            }
            ConsentAnswer::Session | ConsentAnswer::Always => {
                // Edits have no saved rule; "always" means the same as "session".
                let _ = self.cfg.permission_mode.set(Mode::AcceptEdits);
                decision.reason_code = "edit_operator_session".into();
                Ok(())
            }
        }
    }

    fn deny(
        &mut self,
        invocation_id: &str,
        call: &Call,
        decision: &PolicyDecision,
        reason: String,
    ) -> ToolResult {
        let audit = self.audit(
            invocation_id,
            call,
            journal_decision::DENY,
            &decision.reason_code,
            Classification::Internal,
            None,
            None,
        );
        let error = match audit {
            Ok(()) => reason,
            Err(audit_error) => format!("{reason}; audit unavailable: {audit_error}"),
        };
        ToolResult::denied(invocation_id, call.effect, &decision.decision_id, error)
    }

    fn reject(
        &mut self,
        invocation_id: &str,
        action: &str,
        resource: String,
        reason_code: &str,
        reason: String,
    ) -> ToolResult {
        let call = Call {
            action: Cow::Owned(action.to_string()),
            effect: Effect::Read,
            risk: RiskTier::R0,
            resource,
        };
        let audit = self.audit(
            invocation_id,
            &call,
            journal_decision::DENY,
            reason_code,
            Classification::Internal,
            None,
            None,
        );
        let error = match audit {
            Ok(()) => reason,
            Err(audit_error) => format!("{reason}; audit unavailable: {audit_error}"),
        };
        ToolResult::denied(invocation_id, call.effect, "no-decision", error)
    }

    fn consume_approval(
        &mut self,
        call: &Call,
        payload_digest: &str,
        risk: RiskTier,
        approval_class: &str,
    ) -> Result<Option<String>, String> {
        let ids = self.approval_ids.to_vec();
        for id in ids {
            let Some(request) = self.approvals.find_live(&id)? else {
                continue;
            };
            if request.tenant_id != self.identity.tenant || request.task_id != self.task_id {
                continue;
            }
            if request.capability != call.action.as_ref() || request.resource != call.resource {
                continue;
            }
            if request.payload_digest != payload_digest {
                continue;
            }
            self.budget.check_tool_budget()?;
            let consumed = self.approvals.consume(
                &id,
                &self.identity.tenant,
                &self.task_id,
                call.action.as_ref(),
                &call.resource,
                payload_digest,
            );
            if let Ok(consumed) = consumed {
                return Ok(Some(consumed.approval_id));
            }
        }
        self.approvals.refresh()?;
        if let Some(existing) = self.approvals.find_pending(
            &self.identity.tenant,
            &self.task_id,
            call.action.as_ref(),
            &call.resource,
            payload_digest,
        ) {
            return Ok(Some(existing.approval_id.clone()));
        }
        let created = self.approvals.create(NewApproval {
            tenant_id: &self.identity.tenant,
            task_id: &self.task_id,
            requester: &self.identity.principal,
            capability: call.action.as_ref(),
            resource: &call.resource,
            payload_digest,
            risk,
            approval_class,
            required_role: "approver",
            ttl_seconds: 900,
        })?;
        Ok(Some(created.approval_id))
    }

    pub fn invoke(&mut self, invocation_id: &str, tool: &str, args: &Value) -> ToolResult {
        let authority = self.policy.authority_window(Some(self.identity));
        // An MCP call travels the same road as every other tool; its name and
        // arguments are carried together.
        let wrapped;
        let known = if tool.starts_with(crate::mcp_client::PREFIX) {
            let configured = self
                .mcp
                .as_deref()
                .is_some_and(|clients| clients.tool(tool).is_some());
            let usable =
                args.is_object() && args.to_string().len() <= crate::mcp_client::MAX_ARGUMENT_BYTES;
            if configured && !usable {
                return self.reject(
                    invocation_id,
                    action::TOOL_INVALID_ARGUMENTS,
                    format!("tool:{tool}"),
                    reason::INVALID_TOOL_ARGUMENTS,
                    "MCP arguments must be a JSON object of modest size".into(),
                );
            }
            wrapped = json!({"name": tool, "arguments": args});
            configured.then_some((Tool::Mcp, &wrapped))
        } else {
            Tool::from_name(tool).map(|known| (known, args))
        };
        let Some((tool, args)) = known else {
            return self.reject(
                invocation_id,
                "tool.unknown",
                format!("tool:{tool}"),
                "unknown_tool",
                format!("unknown tool: {tool}"),
            );
        };
        if let Some(schema) = crate::model::tool_schema(tool.name()) {
            if let Err(error) = crate::schema::validate(args, &schema) {
                return self.reject(
                    invocation_id,
                    action::TOOL_INVALID_ARGUMENTS,
                    format!("tool:{}", tool.name()),
                    reason::INVALID_TOOL_ARGUMENTS,
                    format!("invalid tool arguments: {error}"),
                );
            }
        }
        if tool == Tool::ViewImage && (self.cfg.governed() || self.cfg.vision == Some(false)) {
            return self.reject(
                invocation_id,
                action::REPO_READ,
                "repo:image".into(),
                reason::IMAGES_NOT_AVAILABLE,
                "this run does not send images".into(),
            );
        }
        if tool == Tool::Fetch {
            if let Err((code, why)) = self.refused_fetch(args) {
                return self.reject(
                    invocation_id,
                    action::WEB_FETCH,
                    "web:refused".into(),
                    code,
                    why,
                );
            }
        }
        if tool == Tool::WebSearch {
            if let Err((code, why)) = self.check_web_search(args) {
                return self.reject(
                    invocation_id,
                    action::WEB_SEARCH,
                    crate::fetch::SEARCH_RESOURCE.into(),
                    code,
                    why,
                );
            }
        }
        if tool == Tool::Plugin {
            // Who may use a plugin is the operator's to narrow, and it is checked on
            // every call so a switch flipped elsewhere takes effect at once.
            if let (Some(registry), Some(plugin_id)) =
                (self.plugins, args.get("plugin_id").and_then(Value::as_str))
            {
                if let Err(why) = registry.access_check(self.cfg, self.identity, plugin_id) {
                    let capability = args
                        .get("capability")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    return self.reject(
                        invocation_id,
                        &format!("{}{plugin_id}.{capability}", action::CONNECTOR_PREFIX),
                        format!("connector:{plugin_id}:{capability}"),
                        reason::PLUGIN_NOT_AVAILABLE,
                        why,
                    );
                }
            }
        }
        let call = match self.call_for(tool, args) {
            Ok(call) => call,
            Err(error) => {
                return self.reject(
                    invocation_id,
                    action::TOOL_INVALID_ARGUMENTS,
                    format!("tool:{}", tool.name()),
                    reason::INVALID_TOOL_REQUEST,
                    error,
                );
            }
        };
        if let Err(expired) = authority.require_current() {
            return self.reject(
                invocation_id,
                &call.action,
                call.resource,
                expired.reason(),
                expired.to_string(),
            );
        }
        let payload_digest = json_digest(args);
        if self
            .cancelled
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            let cancel_action = call.action.into_owned();
            return self.reject(
                invocation_id,
                &cancel_action,
                call.resource,
                reason::CANCELLED_BY_OPERATOR,
                "cancelled by operator".into(),
            );
        }

        if !contract_allows_action(self.contract, call.action.as_ref(), &call.resource) {
            let decision = PolicyDecision {
                decision: Decision::Deny,
                reason_code: "contract_capability_denied".into(),
                decision_id: new_id("dec"),
                policy_revision: self.policy.effective.revision.clone(),
                constraints: Constraints::default(),
            };
            return self.deny(
                invocation_id,
                &call,
                &decision,
                "work contract does not grant this capability".into(),
            );
        }
        if call.action == action::REPO_WRITE {
            let path = call
                .resource
                .strip_prefix("repo:")
                .unwrap_or(&call.resource);
            if !contract_allows_write(self.contract, path) {
                let decision = PolicyDecision {
                    decision: Decision::Deny,
                    reason_code: "contract_write_scope_denied".into(),
                    decision_id: new_id("dec"),
                    policy_revision: self.policy.effective.revision.clone(),
                    constraints: Constraints::default(),
                };
                return self.deny(
                    invocation_id,
                    &call,
                    &decision,
                    "resource is outside the signed work-contract write scope".into(),
                );
            }
        }

        // The live permission mode. Plan is read-only for every tool, with or
        // without settings rules, and it narrows even a signed policy.
        let live_mode = self.cfg.live_mode();
        if live_mode == Mode::Plan && !matches!(call.effect, Effect::Read | Effect::ModelInvoke) {
            let decision = PolicyDecision {
                decision: Decision::Deny,
                reason_code: "plan_mode_read_only".into(),
                decision_id: new_id("dec"),
                policy_revision: self.policy.effective.revision.clone(),
                constraints: Constraints::default(),
            };
            return self.deny(
                invocation_id,
                &call,
                &decision,
                "Plan mode is read-only, so nothing was changed. Write the change into your plan instead; the operator leaves Plan mode (Shift+Tab, /mode or the mode picker) when they approve it".into(),
            );
        }

        // Project permission rules are a narrowing layer. They run before the
        // signed policy so a deny is recorded with its own reason, and an ask
        // can add an approval requirement but never remove one.
        let mut settings_ask: Option<String> = None;
        {
            let cfg = self.cfg;
            if let Some(policy) = cfg.permissions.as_ref() {
                let verdict = match self.permission_request(tool, args) {
                    Ok(request) => policy.check_in_mode(request.as_ref(), call.effect, live_mode),
                    Err(error) => PermissionVerdict::Deny {
                        rule: "settings request".into(),
                        reason: format!(
                            "settings permissions could not evaluate this call: {error}"
                        ),
                    },
                };
                match verdict {
                    PermissionVerdict::Deny { rule, reason } => {
                        let decision = PolicyDecision {
                            decision: Decision::Deny,
                            reason_code: "settings_permission_denied".into(),
                            decision_id: new_id("dec"),
                            policy_revision: self.policy.effective.revision.clone(),
                            constraints: Constraints {
                                reason: Some(format!("{reason} ({rule})")),
                                ..Default::default()
                            },
                        };
                        return self.deny(
                            invocation_id,
                            &call,
                            &decision,
                            format!("{reason} ({rule})"),
                        );
                    }
                    PermissionVerdict::Ask { rule } => settings_ask = Some(rule),
                    PermissionVerdict::Allow | PermissionVerdict::Unrestricted => {}
                }
            }
        }

        let request = ActionRequest {
            task_id: self.task_id.clone(),
            invocation_id: invocation_id.to_string(),
            tenant_id: self.identity.tenant.clone(),
            principal_id: self.identity.principal.clone(),
            action: call.action.to_string(),
            resource: call.resource.clone(),
            effect: call.effect,
            risk: call.risk,
            arguments_digest: payload_digest.clone(),
            idempotency_key: None,
        };
        let mut decision =
            self.policy
                .evaluate_with_identity(self.cfg, Some(self.identity), &request);
        if decision.decision == Decision::Permit {
            if let Some(rule) = settings_ask.as_ref() {
                decision = PolicyDecision {
                    decision: Decision::RequireApproval,
                    reason_code: "settings_permission_approval_required".into(),
                    decision_id: decision.decision_id.clone(),
                    policy_revision: decision.policy_revision.clone(),
                    constraints: Constraints {
                        approval_class: Some("settings-permission".into()),
                        reason: Some(format!(
                            "settings permission rule '{rule}' requires approval"
                        )),
                        ..decision.constraints.clone()
                    },
                };
            }
        }
        // Settle what a file change would do before anyone is asked about it. An
        // edit that matches nothing, or a write that would destroy content the
        // model has not seen, is refused here.
        let mut proposed: Option<Proposed> = None;
        if matches!(tool, Tool::Write | Tool::Edit) && decision.decision != Decision::Deny {
            match self.proposed_change(tool, &call, args) {
                Ok(change) => proposed = Some(change),
                Err((code, why)) => {
                    let refusal = PolicyDecision {
                        decision: Decision::Deny,
                        reason_code: code.into(),
                        decision_id: decision.decision_id.clone(),
                        policy_revision: decision.policy_revision.clone(),
                        constraints: Constraints::default(),
                    };
                    return self.deny(invocation_id, &call, &refusal, why);
                }
            }
        }
        // Local edits follow the mode: Manual asks, Auto and Edit automatically
        // allow inside the startup scope, Bypass has no scope. Governed runs
        // (a signed policy is loaded) use signed approvals instead of prompts.
        if call.action == action::REPO_WRITE
            && decision.decision == Decision::Permit
            && self.policy.effective.bundle.is_none()
        {
            match live_mode {
                Mode::Manual => {
                    if let Some(change) = proposed.as_ref() {
                        if let Err(result) =
                            self.edit_consent(invocation_id, &call, change, &mut decision)
                        {
                            return *result;
                        }
                    }
                }
                Mode::Auto => decision.reason_code = "edit_auto_mode".into(),
                Mode::Bypass => decision.reason_code = "edit_bypass_permissions".into(),
                Mode::AcceptEdits | Mode::Plan => {}
            }
        }
        let mut exec_grant: Option<exec::ExecGrant> = None;
        if matches!(tool, Tool::Command)
            && (self.cfg.exec_mode == ExecMode::Smart || live_mode == Mode::Bypass)
            && decision.decision != Decision::Deny
        {
            match self.smart_exec(invocation_id, &call, args, &mut decision) {
                Ok(grant) => exec_grant = Some(grant),
                Err(result) => return *result,
            }
        }
        // Without a signed policy, a call that may change something is the
        // operator's to allow, in every mode short of Bypass.
        if tool == Tool::Mcp
            && decision.decision == Decision::Permit
            && self.policy.effective.bundle.is_none()
        {
            if let Err(result) = self.mcp_consent(invocation_id, &call, args, &mut decision) {
                return *result;
            }
        }
        let mut approved_id: Option<String> = None;
        match decision.decision {
            Decision::Deny => {
                return self.deny(
                    invocation_id,
                    &call,
                    &decision,
                    decision
                        .constraints
                        .reason
                        .clone()
                        .unwrap_or_else(|| "denied by policy".into()),
                );
            }
            Decision::RequireApproval => {
                let approval_class = decision
                    .constraints
                    .approval_class
                    .clone()
                    .unwrap_or_else(|| format!("risk-{}", call.risk.as_str()));
                match self.consume_approval(&call, &payload_digest, call.risk, &approval_class) {
                    Ok(Some(approval_id)) => {
                        let Some((status, required_role, expires_at)) =
                            self.approvals.find(&approval_id).map(|request| {
                                (
                                    request.status.clone(),
                                    request.required_role.clone(),
                                    request.expires_at,
                                )
                            })
                        else {
                            return ToolResult::denied(
                                invocation_id,
                                call.effect,
                                &decision.decision_id,
                                "approval store lost the request",
                            );
                        };
                        if status != crate::types::ApprovalStatus::Approved
                            && status != crate::types::ApprovalStatus::Consumed
                        {
                            let _ = self.audit(
                                invocation_id,
                                &call,
                                journal_decision::APPROVAL_REQUIRED,
                                journal_decision::APPROVAL_REQUIRED,
                                Classification::Internal,
                                Some(&approval_id),
                                None,
                            );
                            return ToolResult {
                                invocation_id: invocation_id.into(),
                                status: crate::types::tool_status::APPROVAL_REQUIRED.into(),
                                effect: call.effect,
                                data: Some(json!({
                                    "approvalId": approval_id,
                                    "approvalClass": approval_class,
                                    "requiredRole": required_role,
                                    "expiresAt": expires_at,
                                })),
                                error: Some(
                                    "this action requires a signed human approval before it can run"
                                        .into(),
                                ),
                                decision_id: decision.decision_id,
                                classification: Classification::Internal,
                                sandbox: None,
                                approval_id: Some(approval_id),
                                retryable: false,
                            };
                        }
                        // Approved and consumed: fall through to execution.
                        approved_id = Some(approval_id);
                    }
                    Ok(None) => {}
                    Err(error) => {
                        return ToolResult::denied(
                            invocation_id,
                            call.effect,
                            &decision.decision_id,
                            error,
                        );
                    }
                }
            }
            Decision::Permit => {}
        }

        let approval_id = approved_id;
        if let Some(tasks) = self.tasks.as_deref() {
            if let Err(error) =
                tasks.require_epoch(&self.identity.tenant, &self.task_id, self.task_epoch)
            {
                return self.reject(
                    invocation_id,
                    &call.action,
                    call.resource,
                    "stale_task_epoch",
                    error,
                );
            }
        }
        if let Err(expired) = authority.require_current() {
            return self.reject(
                invocation_id,
                &call.action,
                call.resource,
                expired.reason(),
                expired.to_string(),
            );
        }

        if let Err(error) = self.budget.reserve_tool_call() {
            let audit = self.audit(
                invocation_id,
                &call,
                journal_decision::DENY,
                reason::BUDGET_EXHAUSTED,
                Classification::Internal,
                approval_id.as_deref(),
                None,
            );
            let error = match audit {
                Ok(()) => error,
                Err(audit_error) => format!("{error}; audit unavailable: {audit_error}"),
            };
            return ToolResult::denied(invocation_id, call.effect, &decision.decision_id, error);
        }
        if let Err(error) = self.audit(
            invocation_id,
            &call,
            journal_decision::PERMIT,
            &decision.reason_code,
            Classification::Internal,
            approval_id.as_deref(),
            None,
        ) {
            return ToolResult::denied(
                invocation_id,
                call.effect,
                &decision.decision_id,
                format!("audit unavailable; refusing to execute: {error}"),
            );
        }

        let idempotency_key = args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let (Some(key), Some(tasks)) = (idempotency_key.as_deref(), self.tasks.as_deref_mut()) {
            match tasks.begin_effect(
                &self.identity.tenant,
                &self.task_id,
                self.task_epoch,
                key,
                tool.name(),
                &call.resource,
                &payload_digest,
            ) {
                Ok(EffectGate::Proceed) => {}
                Ok(EffectGate::AlreadyApplied(cached)) => {
                    if let Err(expired) = authority.require_current() {
                        return self.reject(
                            invocation_id,
                            &call.action,
                            call.resource,
                            expired.reason(),
                            expired.to_string(),
                        );
                    }
                    let data = cached.unwrap_or_else(|| json!({"idempotent_replay": true}));
                    if let Err(error) = self.audit(
                        invocation_id,
                        &call,
                        journal_decision::EXECUTED,
                        "idempotent_replay",
                        Classification::Internal,
                        approval_id.as_deref(),
                        None,
                    ) {
                        return ToolResult::denied(
                            invocation_id,
                            call.effect,
                            &decision.decision_id,
                            format!("audit unavailable; cached output withheld: {error}"),
                        );
                    }
                    if let Some(tasks) = self.tasks.as_deref() {
                        if let Err(error) = tasks.require_epoch(
                            &self.identity.tenant,
                            &self.task_id,
                            self.task_epoch,
                        ) {
                            return ToolResult::denied(
                                invocation_id,
                                call.effect,
                                &decision.decision_id,
                                error,
                            );
                        }
                    }
                    return ToolResult {
                        invocation_id: invocation_id.into(),
                        status: crate::types::tool_status::OK.into(),
                        effect: call.effect,
                        data: Some(data),
                        error: None,
                        decision_id: decision.decision_id,
                        classification: Classification::Internal,
                        sandbox: None,
                        approval_id,
                        retryable: false,
                    };
                }
                Ok(EffectGate::InFlight) => {
                    return ToolResult::denied(
                        invocation_id,
                        call.effect,
                        &decision.decision_id,
                        "effect with this idempotency_key is already in flight",
                    );
                }
                Err(error) => {
                    return ToolResult::denied(
                        invocation_id,
                        call.effect,
                        &decision.decision_id,
                        format!("idempotency guard refused execution: {error}"),
                    );
                }
            }
        }

        if let Err(expired) = authority.require_current() {
            let mut error = expired.to_string();
            if let (Some(key), Some(tasks)) =
                (idempotency_key.as_deref(), self.tasks.as_deref_mut())
            {
                if let Err(failure) = tasks.finish_effect_fenced(
                    &self.identity.tenant,
                    &self.task_id,
                    self.task_epoch,
                    key,
                    false,
                    Some(&json!({"reason": expired.reason()})),
                ) {
                    error.push_str(&format!(
                        "; unstarted claim requires reconciliation: {failure}"
                    ));
                }
            }
            return self.reject(
                invocation_id,
                &call.action,
                call.resource,
                expired.reason(),
                error,
            );
        }

        if let Some(tasks) = self.tasks.as_deref() {
            if let Err(error) =
                tasks.require_epoch(&self.identity.tenant, &self.task_id, self.task_epoch)
            {
                return self.reject(
                    invocation_id,
                    &call.action,
                    call.resource,
                    "stale_task_epoch",
                    error,
                );
            }
        }
        let execution = self.execute(tool, args, &decision, exec_grant.unwrap_or_default());
        let (data, receipt, error) = match execution {
            Ok(output) => output,
            Err(error) => {
                let expired = authority.require_current().err();
                if let (Some(key), Some(tasks)) = (
                    idempotency_key.as_deref(),
                    self.tasks.as_deref_mut().filter(|_| expired.is_none()),
                ) {
                    let _ = tasks.finish_effect_fenced(
                        &self.identity.tenant,
                        &self.task_id,
                        self.task_epoch,
                        key,
                        false,
                        Some(&json!({"error": &error})),
                    );
                }
                let _ = self.audit(
                    invocation_id,
                    &call,
                    journal_decision::FAILED,
                    reason::EXECUTION_FAILED,
                    Classification::Internal,
                    approval_id.as_deref(),
                    None,
                );
                return ToolResult {
                    invocation_id: invocation_id.into(),
                    status: crate::types::tool_status::ERROR.into(),
                    effect: call.effect,
                    data: None,
                    error: Some(expired.map_or(error, |expiry| {
                        format!("{expiry}; an admitted action may require reconciliation")
                    })),
                    decision_id: decision.decision_id,
                    classification: Classification::Internal,
                    sandbox: None,
                    approval_id,
                    retryable: false,
                };
            }
        };

        let original_contents = data["contents"].as_str().map(str::to_owned);
        let raw = crate::data::json_strings(&data);
        let classified = self
            .governance
            .classify_tool_output("tool-output", &call.resource, &raw);
        let mut data = data;
        let redacted_fields = redact_json(&mut data);
        if classified.original != classified.effective {
            if let Some(object) = data.as_object_mut() {
                object.insert(
                    "_governance".into(),
                    json!({
                        "originalClassification": classified.original.as_str(),
                        "effectiveClassification": classified.effective.as_str(),
                        "secretsRedacted": classified.secrets_found,
                        "fieldsRedacted": redacted_fields,
                    }),
                );
            }
        }

        if let Some(max) = self
            .contract
            .and_then(|contract| contract.spec.data_classification)
        {
            if classified.effective > max {
                if let (Some(key), Some(tasks)) = (
                    idempotency_key.as_deref(),
                    self.tasks
                        .as_deref_mut()
                        .filter(|_| authority.require_current().is_ok()),
                ) {
                    let _ = tasks.finish_effect_fenced(
                        &self.identity.tenant,
                        &self.task_id,
                        self.task_epoch,
                        key,
                        false,
                        Some(&json!({"error": "contract_data_classification_denied"})),
                    );
                }
                let _ = self.audit(
                    invocation_id,
                    &call,
                    journal_decision::FAILED,
                    reason::CONTRACT_DATA_CLASSIFICATION_DENIED,
                    classified.effective,
                    approval_id.as_deref(),
                    receipt.as_ref().map(|r| r.sandbox_id.as_str()),
                );
                return ToolResult {
                    invocation_id: invocation_id.into(),
                    status: crate::types::tool_status::DENIED.into(),
                    effect: call.effect,
                    data: None,
                    error: Some(format!(
                        "result classification {} exceeds the work contract ceiling {}",
                        classified.effective, max
                    )),
                    decision_id: decision.decision_id,
                    classification: classified.effective,
                    sandbox: receipt,
                    approval_id,
                    retryable: false,
                };
            }
        }

        // A late failure can follow an effect that already happened. Keep its claim unfinished.
        let current = authority.require_current().is_ok();
        let mut persistence_error = None;
        let completed = error.is_none()
            && (!matches!(tool, Tool::Command) || data["command_succeeded"] == true);
        if let (Some(key), Some(tasks)) = (
            idempotency_key.as_deref(),
            self.tasks.as_deref_mut().filter(|_| current || completed),
        ) {
            persistence_error = tasks
                .finish_effect_fenced(
                    &self.identity.tenant,
                    &self.task_id,
                    self.task_epoch,
                    key,
                    error.is_none(),
                    current.then_some(&data),
                )
                .err();
        }

        let receipt_id = receipt.as_ref().map(|r| r.sandbox_id.clone());
        let audit_error = self
            .audit(
                invocation_id,
                &call,
                if error.is_some() {
                    journal_decision::FAILED
                } else {
                    journal_decision::EXECUTED
                },
                if error.is_some() {
                    reason::TOOL_REPORTED_ERROR
                } else {
                    reason::OK
                },
                classified.effective,
                approval_id.as_deref(),
                receipt_id.as_deref(),
            )
            .err();

        if let Err(expired) = authority.require_current() {
            return ToolResult {
                invocation_id: invocation_id.into(),
                status: crate::types::tool_status::ERROR.into(),
                effect: call.effect,
                data: None,
                error: Some(format!(
                    "{expired}; the action started before expiry and may have effects"
                )),
                decision_id: decision.decision_id,
                classification: classified.effective,
                sandbox: None,
                approval_id,
                retryable: false,
            };
        }

        let ownership_error = self.tasks.as_deref().and_then(|tasks| {
            tasks
                .require_epoch(&self.identity.tenant, &self.task_id, self.task_epoch)
                .err()
        });
        if let Some(error) = persistence_error
            .or(ownership_error)
            .or(audit_error.clone())
        {
            return ToolResult {
                invocation_id: invocation_id.into(),
                status: crate::types::tool_status::ERROR.into(),
                effect: call.effect,
                data: None,
                error: Some(format!(
                    "action may have executed; reconciliation required: {error}"
                )),
                decision_id: decision.decision_id,
                classification: classified.effective,
                sandbox: receipt,
                approval_id,
                retryable: false,
            };
        }

        let mut result = ToolResult {
            invocation_id: invocation_id.into(),
            status: if error.is_some() {
                crate::types::tool_status::ERROR.into()
            } else {
                crate::types::tool_status::OK.into()
            },
            effect: call.effect,
            data: Some(data),
            error: match (error, audit_error) {
                (Some(error), Some(audit)) => Some(format!(
                    "{error}; audit append failed after execution: {audit}"
                )),
                (Some(error), None) => Some(error),
                (None, Some(audit)) => {
                    Some(format!("action executed but audit append failed: {audit}"))
                }
                (None, None) => None,
            },
            decision_id: decision.decision_id,
            classification: classified.effective,
            sandbox: receipt,
            approval_id,
            retryable: false,
        };
        if tool == Tool::Read && result.status == crate::types::tool_status::OK {
            self.note_read(
                &call,
                &mut result,
                original_contents.as_deref(),
                classified.secrets_found == 0,
            );
        }
        result
    }

    /// Whether the rules that govern `read` would let this file be read.
    fn readable(&self, path: &str) -> bool {
        read_permitted(
            self.cfg,
            self.policy,
            self.identity,
            self.contract,
            &self.task_id,
            path,
        )
    }

    /// Keep the current file so the operator can undo this change.
    fn keep_for_undo(
        &self,
        workspace: &Workspace<'_>,
        path: &str,
        after: &[u8],
    ) -> Result<(), String> {
        let before = workspace.current(path)?;
        crate::undo::record(
            self.cfg,
            &crate::undo::Change {
                tenant: &self.identity.tenant,
                task: &self.task_id,
                run: &self.run_id,
                path,
                before: before.as_deref(),
                after,
            },
        )
        .map_err(|error| format!("not changed, because it could not be made undoable: {error}"))
    }

    fn proposed_change(
        &self,
        tool: Tool,
        call: &Call,
        args: &Value,
    ) -> Result<Proposed, (&'static str, String)> {
        let path = call
            .resource
            .strip_prefix("repo:")
            .unwrap_or(&call.resource);
        let workspace = Workspace { cfg: self.cfg };
        if tool == Tool::Edit {
            // Whether old_text matches says something about the file, so an edit
            // needs the same permission to look as a read.
            if !self.readable(path) {
                return Err((
                    "edit_requires_read",
                    format!("`{path}` may not be read under the current rules, so it cannot be edited by matching its text"),
                ));
            }
            let (old, new, all) = edit_args(args).map_err(|e| ("edit_invalid", e))?;
            let plan = workspace
                .plan_edit(path, old, new, all)
                .map_err(|e| ("edit_not_applicable", e))?;
            return Ok(Proposed {
                content: plan.after,
                replacements: Some(plan.replacements),
            });
        }
        let content = get_str(args, "content").map_err(|e| ("edit_invalid", e))?;
        self.check_replace(path)
            .map_err(|e| ("write_would_lose_content", e))?;
        Ok(Proposed {
            content: content.to_string(),
            replacements: None,
        })
    }

    fn check_replace(&self, path: &str) -> Result<(), String> {
        let Some(seen) = self.seen.as_deref() else {
            return Ok(());
        };
        match (Workspace { cfg: self.cfg }).digest(path) {
            Ok(current) => seen.may_replace(path, current.as_deref()),
            // Something is there that cannot be compared, so it is not replaced.
            Err(error)
                if std::fs::symlink_metadata(self.cfg.root.join(path))
                    .is_ok_and(|meta| meta.is_file()) =>
            {
                Err(error)
            }
            Err(_) => Ok(()),
        }
    }

    /// Count a page as seen only if it reaches the model exactly as it is on disk.
    fn note_read(
        &mut self,
        call: &Call,
        result: &mut ToolResult,
        original: Option<&str>,
        no_secrets: bool,
    ) {
        let fits = serde_json::to_string(result)
            .is_ok_and(|text| text.len() + 1_000 <= crate::agent::MAX_TOOL_OUTPUT_BYTES);
        let Some(seen) = self.seen.as_deref_mut() else {
            return;
        };
        let Some(data) = result.data.as_ref() else {
            return;
        };
        let (Some(digest), Some(total)) = (data["sha256"].as_str(), data["totalLines"].as_u64())
        else {
            return;
        };
        let line = |key: &str| data[key].as_u64().unwrap_or(0) as usize;
        let faithful =
            no_secrets && fits && data["lineCut"] != true && data["contents"].as_str() == original;
        let lines = if fits {
            (line("startLine"), line("endLine"))
        } else {
            (0, 0)
        };
        let path = call
            .resource
            .strip_prefix("repo:")
            .unwrap_or(&call.resource);
        seen.read(path, digest, total as usize, lines, faithful);
    }

    fn execute(
        &mut self,
        tool: Tool,
        args: &Value,
        decision: &PolicyDecision,
        grant: exec::ExecGrant,
    ) -> Result<(Value, Option<crate::types::SandboxReceipt>, Option<String>), String> {
        let workspace = Workspace { cfg: self.cfg };
        match tool {
            Tool::ViewImage => {
                let path = canonical_path(get_str(args, "path")?)?;
                let bytes = workspace.read_bytes(&path, crate::images::MAX_IMAGE_BYTES)?;
                let image = crate::images::keep(&self.cfg.state_dir, &path, &bytes)?;
                Ok((
                    json!({"image": image, "note": "The image follows in the next message"}),
                    None,
                    None,
                ))
            }
            Tool::Fetch => {
                let target = crate::fetch::check_url(&self.cfg.allow_fetch, get_str(args, "url")?)?;
                let from = target.resource();
                let value = crate::fetch::fetch(
                    &self.cfg.allow_fetch,
                    target,
                    offset_arg(args),
                    &|next| self.may_follow(&from, next),
                    self.cancelled,
                )?;
                Ok((value, None, None))
            }
            Tool::WebSearch => {
                let key = crate::fetch::search_key(self.cfg)
                    .ok_or("Web search is unavailable for this session.")?;
                let limit = args
                    .get("limit")
                    .map_or(Some(5), |value| {
                        value.as_u64().and_then(|limit| usize::try_from(limit).ok())
                    })
                    .ok_or("Invalid web search limit.")?;
                let value =
                    crate::fetch::web_search(get_str(args, "query")?, limit, key, self.cancelled)?;
                Ok((value, None, None))
            }
            Tool::Mcp => {
                let name = get_str(args, "name")?;
                let cancelled = self.cancelled;
                let clients = self
                    .mcp
                    .as_deref_mut()
                    .ok_or("no MCP server is configured")?;
                let image_state = (!self.cfg.governed() && self.cfg.vision == Some(true))
                    .then_some(self.cfg.state_dir.as_path());
                let (value, failed) =
                    clients.call(name, &args["arguments"], cancelled, image_state)?;
                Ok((value, None, failed))
            }
            Tool::SkillRead => {
                let name = get_str(args, "name")?;
                let body = self.catalog.read(name)?;
                Ok((json!({"skill": name, "contents": body}), None, None))
            }
            Tool::List => {
                let directory = args.get("directory").and_then(Value::as_str).unwrap_or(".");
                let glob = args.get("glob").and_then(Value::as_str);
                let listing = workspace.list(directory, glob, offset_arg(args))?;
                Ok((listing_data(listing), None, None))
            }
            Tool::Read => {
                let path = get_str(args, "path")?;
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(1);
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map(|n| n.min(usize::MAX as u64) as usize);
                let page = workspace.read_page(path, offset as usize, limit)?;
                Ok((page_data(page), None, None))
            }
            Tool::Search => {
                let pattern = get_str(args, "pattern")?;
                let directory = args.get("directory").and_then(Value::as_str).unwrap_or(".");
                let glob = args.get("glob").and_then(Value::as_str);
                let found =
                    workspace.search(pattern, directory, glob, offset_arg(args), &|path| {
                        self.readable(path)
                    })?;
                Ok((found_data(found), None, None))
            }
            Tool::Write => {
                let path = canonical_path(get_str(args, "path")?)?;
                let content = get_str(args, "content")?;
                self.check_replace(&path)?;
                workspace.check_write(&path, content.len())?;
                self.keep_for_undo(&workspace, &path, content.as_bytes())?;
                let result = workspace.write(&path, content)?;
                if let Some(seen) = self.seen.as_deref_mut() {
                    seen.authored(&path, &sha256_hex(content.as_bytes()));
                }
                Ok((json!({"result": result}), None, None))
            }
            Tool::Edit => {
                let path = canonical_path(get_str(args, "path")?)?;
                let (old, new, all) = edit_args(args)?;
                let plan = workspace.plan_edit(&path, old, new, all)?;
                workspace.check_write(&path, 0)?;
                self.keep_for_undo(&workspace, &path, plan.after.as_bytes())?;
                workspace.apply_edit(&path, &plan)?;
                if let Some(seen) = self.seen.as_deref_mut() {
                    if seen.knows(&path, &sha256_hex(plan.before.as_bytes())) {
                        seen.authored(&path, &sha256_hex(plan.after.as_bytes()));
                    } else {
                        seen.forget(&path);
                    }
                }
                Ok((
                    json!({"result": format!(
                        "edited {path}: {} replacement(s); not proof of task completion",
                        plan.replacements
                    )}),
                    None,
                    None,
                ))
            }
            Tool::NativeTool => {
                let name = get_str(args, "tool")?;
                let operation = get_str(args, "operation")?;
                let extra = args
                    .get("args")
                    .and_then(Value::as_array)
                    .ok_or("native args must be an array")?;
                if extra.len() > MAX_NATIVE_ARGS {
                    return Err("native argument count exceeds limit".into());
                }
                let mut parts = vec![operation.to_string()];
                for item in extra {
                    parts.push(
                        item.as_str()
                            .ok_or("native args must be strings")?
                            .to_owned(),
                    );
                }
                if jani_native::privileged(name, operation) {
                    return Err(
                        "native tool cannot perform user-only or ungoverned operations".into(),
                    );
                }
                let data = jani_native::run_with_read_authority(
                    &self.cfg.root,
                    &self.cfg.state_dir,
                    &self.identity.tenant,
                    &self.task_id,
                    name,
                    &parts,
                    false,
                    self.cfg.permissions.as_ref(),
                    self.cancelled,
                    &|path| self.readable(path),
                )?;
                Ok((data, None, None))
            }
            Tool::Checklist => {
                let steps = crate::checklist::parse(args)?;
                Ok((
                    json!({"steps": steps.len(), "note": "The operator can see this list."}),
                    None,
                    None,
                ))
            }
            Tool::Ask => {
                let question = question_from(args)?;
                match self.consent.and_then(|c| c.ask_question(&question)) {
                    Some(answer) => Ok((json!({"answer": answer}), None, None)),
                    None => {
                        // Nobody can answer now. The turn ends on the question and the
                        // work continues when someone does.
                        *self.asked = Some(question);
                        Ok((
                            json!({
                                "status": "waiting_for_operator",
                                "note": "Nobody is available to answer right now. Your question was recorded and this turn is ending. Do not guess: when the operator answers you will continue from here."
                            }),
                            None,
                            None,
                        ))
                    }
                }
            }
            Tool::Remember => {
                // Notes are secret-scrubbed like any model output before they are kept,
                // and what is stored is what comes back, so the model sees the redaction.
                let note = self
                    .governance
                    .inspect_model_output(get_str(args, "note")?, "memory-note")?;
                let saved = crate::memory::add(
                    &self.cfg.state_dir,
                    get_str(args, "topic")?,
                    &note,
                    &self.task_id,
                )?;
                Ok((
                    json!({"saved": true, "id": saved.id, "topic": saved.topic, "note": saved.note}),
                    None,
                    None,
                ))
            }
            Tool::Command => {
                let argv = get_argv(args)?;
                let timeout = args
                    .get("timeout_secs")
                    .and_then(Value::as_u64)
                    .ok_or("timeout_secs must be a positive integer")?;
                let profile = decision
                    .constraints
                    .sandbox_profile
                    .as_deref()
                    .and_then(SandboxProfile::parse)
                    .unwrap_or(self.default_profile);
                let network = decision
                    .constraints
                    .network
                    .as_deref()
                    .and_then(NetworkPolicy::parse)
                    .unwrap_or(self.default_network);
                let (value, receipt) = exec::run_confined(
                    self.cfg,
                    &argv,
                    timeout,
                    profile,
                    network,
                    &exec::ExecGrant {
                        authority: self.policy.authority_window(Some(self.identity)),
                        ..grant
                    },
                    self.cancelled,
                )?;
                Ok((value, Some(receipt), None))
            }
            Tool::Plugin => {
                let plugin_id = get_str(args, "plugin_id")?;
                let cap_name = get_str(args, "capability")?;
                let inner = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let registry = self.plugins.ok_or("plugin registry unavailable")?;
                let (value, receipt) = registry.invoke_sidecar(
                    self.cfg,
                    plugin_id,
                    cap_name,
                    &inner,
                    self.governance,
                    crate::process::ProcessGate {
                        cancelled: self.cancelled,
                        authority: self.policy.authority_window(Some(self.identity)),
                    },
                )?;
                Ok((value, Some(receipt), None))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::identity::VerifiedIdentity;
    use crate::journal;
    use crate::policy::{
        EffectiveLimits, EffectivePolicy, PolicyBundle, PolicyMetadata, PolicyRule, PolicySpec,
    };
    use crate::skills::Catalog;
    use crate::types::{ContractBudget, ContractMetadata, ContractSpec, WorkContract};
    use std::fs;
    use std::path::PathBuf;

    fn policy(approval_on_write: bool) -> PolicyEngine {
        let rule = |action: &str,
                    resource: &str,
                    effect: Effect,
                    risk: RiskTier,
                    approval: Option<&str>| PolicyRule {
            action: action.into(),
            resource: resource.into(),
            max_risk: Some(risk),
            effect: Some(effect),
            approval: approval.map(str::to_string),
            roles: vec![],
            sandbox_profile: None,
        };
        let bundle = PolicyBundle {
            api_version: "jani.dev/v1alpha1".into(),
            kind: "OrganizationPolicy".into(),
            metadata: PolicyMetadata {
                organization: "org-test".into(),
                revision: "pol-test".into(),
                issuer: "test".into(),
                tenant: Some("t1".into()),
                department: None,
                issued_at: None,
                expires_at: None,
            },
            spec: PolicySpec {
                rules: vec![
                    rule("repo.read", "repo:src/**", Effect::Read, RiskTier::R1, None),
                    rule(
                        "repo.write",
                        "**",
                        Effect::LocalWrite,
                        RiskTier::R2,
                        approval_on_write.then_some("write-review"),
                    ),
                ],
                ..Default::default()
            },
            signature: None,
        };
        PolicyEngine {
            effective: EffectivePolicy {
                revision: bundle.metadata.revision.clone(),
                tenant: bundle.metadata.tenant.clone(),
                bundle: Some(bundle),
                enterprise: true,
            },
        }
    }

    fn contract(
        capabilities: &[&str],
        write_paths: &[&str],
        ceiling: Option<Classification>,
    ) -> WorkContract {
        WorkContract {
            api_version: "jani.dev/v1alpha1".into(),
            kind: "WorkContract".into(),
            metadata: ContractMetadata {
                task_id: "task-1".into(),
                tenant: "t1".into(),
                principal: "p1".into(),
                workspace: ".".into(),
            },
            spec: ContractSpec {
                purpose: "SOFTWARE_DEV".into(),
                capabilities: capabilities.iter().map(|c| c.to_string()).collect(),
                write_paths: write_paths.iter().map(|p| p.to_string()).collect(),
                sandbox_profile: None,
                data_classification: ceiling,
                budget: ContractBudget::default(),
                acceptance: vec![],
                acceptance_checks: vec![],
            },
        }
    }

    struct TestEnv {
        dir: PathBuf,
        cfg: Config,
        identity: VerifiedIdentity,
        policy: PolicyEngine,
        governance: Governance,
        contract: Option<WorkContract>,
        catalog: Catalog,
        journal: Journal,
        approvals: ApprovalStore,
        budget: BudgetLedger,
        session_exec: Vec<Vec<String>>,
        asked: Option<Question>,
        consent: Option<Box<dyn Consent>>,
    }

    impl TestEnv {
        fn new(
            contract: Option<WorkContract>,
            limits: &EffectiveLimits,
            approval_on_write: bool,
        ) -> Self {
            let dir =
                std::env::temp_dir().join(format!("jani-broker-{}", crate::process::unique_id()));
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("src/one.txt"), "hello\n").unwrap();

            let mut cfg = Config::baseline();
            cfg.root = dir.clone();
            cfg.state_dir = dir.clone();
            cfg.tenant = "t1".into();
            cfg.principal = "p1".into();
            cfg.task_id = Some("task-1".into());
            cfg.allow_write = true;
            cfg.write_paths = vec![PathBuf::from("src")];

            let identity = VerifiedIdentity {
                principal: "p1".into(),
                tenant: "t1".into(),
                subject_type: "human".into(),
                issuer: "test".into(),
                roles: Vec::new(),
                groups: Vec::new(),
                approval_scopes: Vec::new(),
                verified: true,
                expires_at: None,
            };
            let policy = policy(approval_on_write);
            let governance = Governance::new(policy.data_policy(), "t1", "p1", "SOFTWARE_DEV");
            let journal = Journal::open(&dir).unwrap();
            let approvals = ApprovalStore::open(&dir).unwrap();
            let budget = BudgetLedger::new(&dir, "task-1", limits).unwrap();
            Self {
                dir,
                cfg,
                identity,
                policy,
                governance,
                contract,
                catalog: Catalog::default(),
                journal,
                approvals,
                budget,
                session_exec: Vec::new(),
                asked: None,
                consent: None,
            }
        }

        fn broker(&mut self) -> Broker<'_> {
            Broker {
                cfg: &self.cfg,
                policy: &self.policy,
                identity: &self.identity,
                governance: &self.governance,
                contract: self.contract.as_ref(),
                catalog: &self.catalog,
                plugins: None,
                journal: &mut self.journal,
                approvals: &mut self.approvals,
                budget: &mut self.budget,
                tasks: None,
                task_epoch: 1,
                run_id: "run-test".into(),
                task_id: "task-1".into(),
                default_profile: SandboxProfile::TrustedDev,
                default_network: NetworkPolicy::Deny,
                approval_ids: &self.cfg.approval_ids,
                consent: self.consent.as_deref(),
                session_exec: &mut self.session_exec,
                mcp: None,
                asked: &mut self.asked,
                cancelled: None,
                seen: None,
            }
        }
    }

    fn events(dir: &std::path::Path) -> Vec<crate::types::AuditEvent> {
        journal::read_events(&dir.join(journal::JOURNAL_FILE)).unwrap()
    }

    fn cleanup(env: TestEnv) {
        let dir = env.dir.clone();
        drop(env);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn native_engineering_fingerprint_uses_repo_policy_and_settings() {
        let mut env = TestEnv::new(
            Some(contract(&["repo.read"], &[], None)),
            &EffectiveLimits::default(),
            false,
        );
        let request = |path: &str| {
            json!({
                "tool":"workspace","operation":"fingerprint","args":[path]
            })
        };
        {
            let mut broker = env.broker();
            let good = broker.invoke("fingerprint-ok", "native_tool", &request("src/one.txt"));
            assert_eq!(good.status, "ok", "{:?}", good.error);
            let data = good.data.unwrap();
            assert_eq!(data["sha256"], crate::types::sha256_hex(b"hello\n"));
            assert_eq!(data["bytes"], 6);
            assert_eq!(data["doesNotProveOutcome"], true);
            let unknown = broker.invoke(
                "fingerprint-unknown",
                "native_tool",
                &json!({"tool":"workspace","operation":"fake","args":[]}),
            );
            assert_eq!(unknown.status, "denied");
            let malformed = broker.invoke(
                "fingerprint-arity",
                "native_tool",
                &json!({"tool":"workspace","operation":"fingerprint","args":[]}),
            );
            assert_eq!(malformed.status, "denied");
            let outside =
                broker.invoke("fingerprint-outside", "native_tool", &request("other.txt"));
            assert_eq!(outside.status, "denied");
        }
        env.cfg.permissions = Some(permission_policy(
            crate::permissions::Mode::Manual,
            &[],
            &[],
            &["Read(./src/one.txt)"],
        ));
        let denied = env.broker().invoke(
            "fingerprint-settings",
            "native_tool",
            &request("src/one.txt"),
        );
        assert_eq!(denied.status, "denied");
        let audit = events(&env.dir);
        assert!(audit
            .iter()
            .any(|e| e.action == "repo.read" && e.decision == journal::decision::EXECUTED));
        assert!(audit
            .iter()
            .any(|e| e.action == "repo.read" && e.decision == "deny"));
        assert!(audit
            .iter()
            .any(|e| e.action == "tool.invalid_arguments" && e.decision == "deny"));
        cleanup(env);
    }

    #[test]
    fn malformed_and_unknown_tool_requests_are_audited_and_denied() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        {
            let mut broker = env.broker();
            let malformed = broker.invoke("inv-1", "write", &json!({"path": "src/two.txt"}));
            assert_eq!(malformed.status, "denied");
            assert!(malformed
                .error
                .as_deref()
                .unwrap()
                .contains("invalid tool arguments"));
            let unknown = broker.invoke("inv-2", "shell", &json!({}));
            assert_eq!(unknown.status, "denied");
            assert!(unknown.error.as_deref().unwrap().contains("unknown tool"));
        }
        let events = events(&env.dir);
        assert!(events
            .iter()
            .any(|e| e.action == "tool.invalid_arguments" && e.decision == "deny"));
        assert!(events
            .iter()
            .any(|e| e.action == "tool.unknown" && e.reason_code == "unknown_tool"));
        cleanup(env);
    }

    #[test]
    fn contract_capabilities_and_write_scope_are_enforced() {
        let mut env = TestEnv::new(
            Some(contract(&["repo.read"], &["src"], None)),
            &EffectiveLimits::default(),
            false,
        );
        {
            let mut broker = env.broker();
            let read = broker.invoke("inv-1", "read", &json!({"path": "src/one.txt"}));
            assert_eq!(read.status, "ok");
            let write = broker.invoke(
                "inv-2",
                "write",
                &json!({"path": "src/two.txt", "content": "x"}),
            );
            assert_eq!(write.status, "denied");
            assert!(write
                .error
                .as_deref()
                .unwrap()
                .contains("work contract does not grant"));
        }
        cleanup(env);

        let mut env = TestEnv::new(
            Some(contract(&["repo.write"], &["tests"], None)),
            &EffectiveLimits::default(),
            false,
        );
        {
            let mut broker = env.broker();
            let write = broker.invoke(
                "inv-3",
                "write",
                &json!({"path": "src/two.txt", "content": "x"}),
            );
            assert_eq!(write.status, "denied");
            assert!(write
                .error
                .as_deref()
                .unwrap()
                .contains("signed work-contract write scope"));
        }
        cleanup(env);
    }

    #[test]
    fn tool_output_secrets_are_redacted_and_marked() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        fs::write(
            env.dir.join("src/notes.txt"),
            "password = \"supersecret123\"\n",
        )
        .unwrap();
        let result = {
            let mut broker = env.broker();
            broker.invoke("inv-1", "read", &json!({"path": "src/notes.txt"}))
        };
        assert_eq!(result.status, "ok");
        let data = result.data.unwrap();
        let contents = data["contents"].as_str().unwrap();
        assert!(contents.contains("[REDACTED]"));
        assert!(!contents.contains("supersecret123"));
        assert_eq!(data["_governance"]["secretsRedacted"], 1);
        assert_eq!(result.classification, Classification::Confidential);
        cleanup(env);
    }

    #[test]
    fn contract_classification_ceiling_blocks_output() {
        let mut env = TestEnv::new(
            Some(contract(
                &["repo.read"],
                &[],
                Some(Classification::Internal),
            )),
            &EffectiveLimits::default(),
            false,
        );
        fs::write(env.dir.join("src/pii.txt"), "contact alice@example.com\n").unwrap();
        let result = {
            let mut broker = env.broker();
            broker.invoke("inv-1", "read", &json!({"path": "src/pii.txt"}))
        };
        assert_eq!(result.status, "denied");
        assert!(result.data.is_none());
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("exceeds the work contract ceiling"));
        assert!(events(&env.dir).iter().any(|e| {
            e.reason_code == "contract_data_classification_denied" && e.decision == "failed"
        }));
        cleanup(env);
    }

    #[test]
    fn exhausted_budget_denies_and_audits() {
        let limits = EffectiveLimits {
            max_tool_calls: Some(1),
            ..Default::default()
        };
        let mut env = TestEnv::new(None, &limits, false);
        {
            let mut broker = env.broker();
            let first = broker.invoke("inv-1", "read", &json!({"path": "src/one.txt"}));
            assert_eq!(first.status, "ok");
            let second = broker.invoke("inv-2", "read", &json!({"path": "src/one.txt"}));
            assert_eq!(second.status, "denied");
            assert!(second
                .error
                .as_deref()
                .unwrap()
                .contains("tool-call budget exhausted"));
        }
        assert!(events(&env.dir)
            .iter()
            .any(|e| e.reason_code == "budget_exhausted" && e.decision == "deny"));
        cleanup(env);
    }

    #[test]
    fn approvals_are_exactly_bound_and_single_use() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), true);
        let args = json!({"path": "src/approved.txt", "content": "ok"});
        let approval_id = {
            let mut broker = env.broker();
            let pending = broker.invoke("inv-1", "write", &args);
            assert_eq!(pending.status, "approval_required");
            pending.data.unwrap()["approvalId"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert!(env
            .approvals
            .decide(&approval_id, "t1", "p1", "human", "approver", true)
            .is_err());
        env.approvals
            .decide(&approval_id, "t1", "p2", "human", "approver", true)
            .unwrap();
        env.cfg.approval_ids = vec![approval_id.clone()];
        {
            let mut broker = env.broker();
            let executed = broker.invoke("inv-2", "write", &args);
            assert_eq!(executed.status, "ok");
            assert_eq!(executed.approval_id.as_deref(), Some(approval_id.as_str()));
        }
        {
            let mut broker = env.broker();
            let reused = broker.invoke("inv-3", "write", &args);
            assert_eq!(reused.status, "approval_required");
            assert_ne!(
                reused.data.unwrap()["approvalId"].as_str().unwrap(),
                approval_id
            );
        }
        cleanup(env);
    }

    #[test]
    fn operator_write_scope_denies_even_when_policy_allows() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        let result = {
            let mut broker = env.broker();
            broker.invoke(
                "inv-1",
                "write",
                &json!({"path": "tests/escape.rs", "content": "x"}),
            )
        };
        assert_eq!(result.status, "denied");
        let error = result.error.as_deref().unwrap();
        assert!(error.contains("operator-approved write scope"));
        assert!(error.contains("configured scopes: \"src\""));
        assert!(error.contains("restart Jani"));
        assert!(!env.dir.join("tests/escape.rs").exists());
        cleanup(env);
    }

    #[test]
    fn operator_write_disabled_explains_startup_grant() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        env.cfg.allow_write = false;
        let result = env.broker().invoke(
            "inv-disabled",
            "write",
            &json!({"path": "src/one.txt", "content": "changed"}),
        );
        assert_eq!(result.status, "denied");
        let error = result.error.as_deref().unwrap();
        assert!(error.contains("restart Jani"));
        assert!(error.contains("--allow-write"));
        assert!(error.contains("--write-path"));
        assert_eq!(
            fs::read_to_string(env.dir.join("src/one.txt")).unwrap(),
            "hello\n"
        );
        cleanup(env);
    }

    fn permission_policy(
        mode: crate::permissions::Mode,
        allow: &[&str],
        ask: &[&str],
        deny: &[&str],
    ) -> crate::permissions::Policy {
        let owned = |rules: &[&str]| {
            rules
                .iter()
                .map(|rule| rule.to_string())
                .collect::<Vec<_>>()
        };
        crate::permissions::Policy::compile(mode, &owned(allow), &owned(ask), &owned(deny)).unwrap()
    }

    #[test]
    fn settings_deny_blocks_reads_and_is_audited() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        env.cfg.permissions = Some(permission_policy(
            crate::permissions::Mode::Manual,
            &[],
            &[],
            &["Read(./src/one.txt)"],
        ));
        let result = {
            let mut broker = env.broker();
            broker.invoke("inv-1", "read", &json!({"path": "src/one.txt"}))
        };
        assert_eq!(result.status, "denied");
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("settings permission rule"));
        assert!(events(&env.dir)
            .iter()
            .any(|e| e.reason_code == "settings_permission_denied"));
        cleanup(env);
    }

    #[test]
    fn settings_allowlist_restricts_commands_without_widening_them() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        env.cfg.allow_exec = true;
        env.cfg.permissions = Some(permission_policy(
            crate::permissions::Mode::Manual,
            &["Bash(cargo test *)"],
            &[],
            &[],
        ));
        let result = {
            let mut broker = env.broker();
            broker.invoke(
                "inv-1",
                "command",
                &json!({"argv": ["cargo", "fmt", "--check"], "timeout_secs": 30}),
            )
        };
        assert_eq!(result.status, "denied");
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("settings allowlist"));
        cleanup(env);

        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        env.cfg.allow_exec = false;
        env.cfg.permissions = Some(permission_policy(
            crate::permissions::Mode::Manual,
            &["Bash(cargo test *)"],
            &[],
            &[],
        ));
        let result = {
            let mut broker = env.broker();
            broker.invoke(
                "inv-2",
                "command",
                &json!({"argv": ["cargo", "test"], "timeout_secs": 30}),
            )
        };
        assert_eq!(result.status, "denied");
        assert!(result
            .error
            .as_deref()
            .unwrap()
            .contains("command execution is not enabled"));
        cleanup(env);
    }

    #[test]
    fn settings_ask_forces_an_external_approval() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        env.cfg.permissions = Some(permission_policy(
            crate::permissions::Mode::Manual,
            &[],
            &["Write(./src/**)"],
            &[],
        ));
        let result = {
            let mut broker = env.broker();
            broker.invoke(
                "inv-1",
                "write",
                &json!({"path": "src/asked.txt", "content": "x"}),
            )
        };
        assert_eq!(result.status, "approval_required");
        assert_eq!(
            result.data.unwrap()["approvalClass"].as_str(),
            Some("settings-permission")
        );
        cleanup(env);
    }

    #[test]
    fn plan_mode_blocks_writes_and_commands() {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        env.cfg.allow_exec = true;
        env.cfg.permission_mode = std::sync::Arc::new(crate::permissions::ModeCell::new(
            crate::permissions::Mode::Plan,
            false,
        ));
        let write = {
            let mut broker = env.broker();
            broker.invoke(
                "inv-1",
                "write",
                &json!({"path": "src/plan.txt", "content": "x"}),
            )
        };
        assert_eq!(write.status, "denied");
        assert!(write
            .error
            .as_deref()
            .unwrap()
            .contains("Plan mode is read-only"));
        let command = {
            let mut broker = env.broker();
            broker.invoke(
                "inv-2",
                "command",
                &json!({"argv": ["cargo", "check"], "timeout_secs": 30}),
            )
        };
        assert_eq!(command.status, "denied");
        assert!(command
            .error
            .as_deref()
            .unwrap()
            .contains("Plan mode is read-only"));
        let read = {
            let mut broker = env.broker();
            broker.invoke("inv-3", "read", &json!({"path": "src/one.txt"}))
        };
        assert_eq!(read.status, "ok");
        cleanup(env);
    }

    // ---- smart command execution ---------------------------------------

    #[cfg(unix)]
    use crate::config::ExecMode;
    #[cfg(unix)]
    use crate::consent::{Consent, ConsentAnswer, ConsentRequest};
    #[cfg(unix)]
    use std::sync::{Arc, Mutex};

    #[cfg(unix)]
    /// Answers from a script and remembers what it was asked.
    struct Scripted {
        answers: Mutex<std::collections::VecDeque<ConsentAnswer>>,
        asked: Arc<Mutex<Vec<Vec<String>>>>,
    }

    #[cfg(unix)]
    impl Consent for Scripted {
        fn ask(&self, request: &ConsentRequest) -> ConsentAnswer {
            self.asked.lock().unwrap().push(request.argv.clone());
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(ConsentAnswer::Deny)
        }
    }

    #[cfg(unix)]
    fn smart_env(answers: &[ConsentAnswer]) -> (TestEnv, Arc<Mutex<Vec<Vec<String>>>>) {
        let mut env = TestEnv::new(None, &EffectiveLimits::default(), false);
        // Local, unmanaged: no signed bundle, so the operator answers at the keyboard.
        env.policy.effective.bundle = None;
        env.policy.effective.enterprise = false;
        env.cfg.exec_mode = ExecMode::Smart;
        env.cfg.allow_exec = true;
        let asked = Arc::new(Mutex::new(Vec::new()));
        env.consent = Some(Box::new(Scripted {
            answers: Mutex::new(answers.iter().copied().collect()),
            asked: asked.clone(),
        }));
        (env, asked)
    }

    #[cfg(unix)]
    fn command(broker: &mut Broker<'_>, id: &str, argv: &[&str]) -> ToolResult {
        broker.invoke(id, "command", &json!({"argv": argv, "timeout_secs": 20}))
    }

    #[cfg(unix)]
    fn permit_reasons(dir: &std::path::Path) -> Vec<String> {
        events(dir)
            .iter()
            .filter(|e| e.action == action::COMMAND_EXEC)
            .map(|e| format!("{}:{}", e.decision, e.reason_code))
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn smart_mode_runs_inspection_unasked_and_journals_why() {
        let (mut env, asked) = smart_env(&[]);
        {
            let mut broker = env.broker();
            let result = command(&mut broker, "inv-1", &["ls", "src"]);
            assert_eq!(result.status, "ok", "{:?}", result.error);
            assert!(result.data.unwrap()["stdout"]
                .as_str()
                .unwrap()
                .contains("one.txt"));
        }
        assert!(asked.lock().unwrap().is_empty(), "inspection must not ask");
        assert!(permit_reasons(&env.dir)
            .iter()
            .any(|r| r == "permit:exec_safe_inspection"));
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn smart_mode_refuses_the_unknown_when_nobody_can_answer_and_does_not_run_it() {
        let (mut env, _) = smart_env(&[]);
        env.consent = None;
        {
            let mut broker = env.broker();
            let result = command(&mut broker, "inv-1", &["touch", "src/made.txt"]);
            assert_eq!(result.status, "denied");
            let error = result.error.unwrap();
            assert!(error.contains("jani exec allow"), "{error}");
            assert!(error.contains("Do not try a variant"), "{error}");
        }
        assert!(
            !env.dir.join("src/made.txt").exists(),
            "the command must not have run"
        );
        assert!(permit_reasons(&env.dir)
            .iter()
            .any(|r| r == "deny:exec_consent_required"));
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn consent_returned_after_expiry_neither_persists_a_rule_nor_runs_the_command() {
        struct LateConsent(u64);
        impl Consent for LateConsent {
            fn ask(&self, _: &ConsentRequest) -> ConsentAnswer {
                while crate::types::now_unix() < self.0 {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                ConsentAnswer::Always
            }
        }
        let (mut env, _) = smart_env(&[]);
        let expires = crate::types::now_unix() + 2;
        env.identity.expires_at = Some(expires);
        env.consent = Some(Box::new(LateConsent(expires)));
        let result = command(
            &mut env.broker(),
            "late-consent",
            &["touch", "src/late.txt"],
        );
        assert_eq!(result.status, "denied");
        assert!(result
            .error
            .unwrap()
            .contains("identity assertion has expired"));
        assert!(!env.dir.join("src/late.txt").exists());
        assert!(!env.dir.join("exec-rules.json").exists());
        assert!(permit_reasons(&env.dir).contains(&"deny:identity_expired".into()));
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn command_timeout_after_expiry_keeps_the_effect_unresolved() {
        let (mut env, _) = smart_env(&[ConsentAnswer::Once]);
        env.identity.expires_at = Some(crate::types::now_unix() + 2);
        let mut tasks = TaskStore::open(&env.dir).unwrap();
        tasks
            .checkpoint(
                &env.identity.tenant,
                "task-1",
                1,
                "running",
                None,
                None,
                &env.identity.principal,
                "testing",
                &env.dir.display().to_string(),
                &[],
            )
            .unwrap();
        let args =
            json!({"argv": ["sleep", "5"], "timeout_secs": 3, "idempotency_key": "late-command"});
        let result = {
            let mut broker = env.broker();
            broker.tasks = Some(&mut tasks);
            broker.invoke("late-command", "command", &args)
        };
        assert_eq!(result.status, "error", "{:?}", result.error);
        assert!(result
            .error
            .unwrap()
            .contains("action started before expiry"));
        assert!(result.data.is_none());
        assert_eq!(
            tasks
                .begin_effect(
                    "t1",
                    "task-1",
                    1,
                    "late-command",
                    "command",
                    "fixture",
                    &json_digest(&args)
                )
                .unwrap(),
            EffectGate::InFlight
        );
        drop(tasks);
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn the_operators_answer_decides_and_always_becomes_a_saved_rule() {
        let (mut env, asked) = smart_env(&[
            ConsentAnswer::Deny,
            ConsentAnswer::Once,
            ConsentAnswer::Session,
            ConsentAnswer::Always,
        ]);
        {
            let mut broker = env.broker();
            // Declined: not run, and the model is told not to retry variants.
            let declined = command(&mut broker, "inv-1", &["touch", "src/a.txt"]);
            assert_eq!(declined.status, "denied");
            assert!(declined.error.unwrap().contains("declined"));
            // Once: runs, and the next identical command asks again.
            assert_eq!(
                command(&mut broker, "inv-2", &["touch", "src/b.txt"]).status,
                "ok"
            );
            // Session: runs now and for the same prefix without asking again.
            assert_eq!(
                command(&mut broker, "inv-3", &["touch", "src/c.txt"]).status,
                "ok"
            );
            assert_eq!(
                command(&mut broker, "inv-4", &["touch", "src/c.txt"]).status,
                "ok"
            );
            // Different prefix still asks (this one answers Always).
            assert_eq!(
                command(&mut broker, "inv-5", &["mkdir", "src/d"]).status,
                "ok"
            );
            // `mkdir -p src/d` is not the saved prefix `mkdir src/d`, so it asks again; the script
            // is out of answers and the default is to decline.
            assert_eq!(
                command(&mut broker, "inv-6", &["mkdir", "-p", "src/d"]).status,
                "denied"
            );
        }
        // Asked: touch a (Deny), touch b (Once), touch c (Session), mkdir d (Always), mkdir -p d (default Deny).
        // The second `touch src/c.txt` was covered by the session grant and did not ask.
        assert_eq!(
            asked.lock().unwrap().len(),
            5,
            "{:?}",
            asked.lock().unwrap()
        );
        assert!(!env.dir.join("src/a.txt").exists());
        assert!(env.dir.join("src/b.txt").exists() && env.dir.join("src/c.txt").exists());
        let rules = execpolicy::load_rules(&env.cfg.state_dir).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].argv, vec!["mkdir", "src/d"]);
        assert_eq!(rules[0].by, "p1", "the rule records who made it");
        let reasons = permit_reasons(&env.dir);
        for want in [
            "deny:exec_operator_declined",
            "permit:exec_operator_once",
            "permit:exec_operator_session",
            "permit:exec_session_grant",
            "permit:exec_operator_always",
        ] {
            assert!(
                reasons.iter().any(|r| r == want),
                "{want} missing in {reasons:?}"
            );
        }
        // A saved rule outlives the session: a fresh broker with nobody to ask still runs it.
        env.consent = None;
        env.session_exec.clear();
        {
            let mut broker = env.broker();
            assert_eq!(
                command(&mut broker, "inv-9", &["mkdir", "src/d"]).status,
                "ok"
            );
        }
        assert!(permit_reasons(&env.dir)
            .iter()
            .any(|r| r == "permit:exec_operator_rule"));
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn hard_denies_are_never_put_to_the_operator() {
        let (mut env, asked) = smart_env(&[ConsentAnswer::Always, ConsentAnswer::Always]);
        {
            let mut broker = env.broker();
            for (i, argv) in [vec!["sudo", "ls"], vec!["rm", "-rf", "../.."]]
                .iter()
                .enumerate()
            {
                let result = command(&mut broker, &format!("inv-{i}"), argv);
                assert_eq!(result.status, "denied", "{argv:?}");
            }
        }
        assert!(
            asked.lock().unwrap().is_empty(),
            "a hard deny is not a question"
        );
        assert!(execpolicy::load_rules(&env.cfg.state_dir)
            .unwrap()
            .is_empty());
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_operator_rules_stop_all_commands_rather_than_reading_as_empty() {
        let (mut env, _) = smart_env(&[]);
        fs::write(env.cfg.state_dir.join("exec-rules.json"), "{ not json").unwrap();
        {
            let mut broker = env.broker();
            let result = command(&mut broker, "inv-1", &["ls"]);
            assert_eq!(result.status, "denied");
            assert!(result.error.unwrap().contains("could not be read"));
        }
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn under_a_signed_policy_the_unknown_needs_a_signed_approval_not_a_keyboard_answer() {
        let (mut env, asked) = smart_env(&[ConsentAnswer::Always]);
        // Put the signed bundle back, with a rule that permits command.exec.
        env.policy = policy(false);
        if let Some(bundle) = env.policy.effective.bundle.as_mut() {
            bundle.spec.rules.push(PolicyRule {
                action: "command.exec".into(),
                resource: "**".into(),
                effect: None,
                max_risk: None,
                approval: None,
                roles: vec![],
                sandbox_profile: None,
            });
        }
        {
            let mut broker = env.broker();
            let result = command(&mut broker, "inv-1", &["touch", "src/x.txt"]);
            assert_eq!(result.status, "approval_required", "{:?}", result.error);
            assert_eq!(result.data.unwrap()["approvalClass"], "exec-unclassified");
        }
        assert!(
            asked.lock().unwrap().is_empty(),
            "keyboard consent must not stand in for a signed approval"
        );
        assert!(!env.dir.join("src/x.txt").exists());
        cleanup(env);
    }

    #[test]
    fn idempotency_key_deduplicates_replayed_writes_across_epochs() {
        let mut env = TestEnv::new(
            Some(contract(&["repo.write", "repo.read"], &["src"], None)),
            &EffectiveLimits::default(),
            false,
        );
        env.cfg.allow_write = true;
        env.cfg.write_paths = vec![PathBuf::from("src")];
        let mut tasks = TaskStore::open(&env.dir).unwrap();
        tasks
            .checkpoint(
                &env.identity.tenant,
                "task-1",
                1,
                "running",
                None,
                None,
                &env.identity.principal,
                "testing",
                &env.dir.display().to_string(),
                &[],
            )
            .unwrap();
        let next_epoch = tasks
            .claim_resume_epoch(&env.identity.tenant, "task-1")
            .unwrap();
        assert_eq!(next_epoch, 2);

        {
            let mut broker = Broker {
                cfg: &env.cfg,
                policy: &env.policy,
                identity: &env.identity,
                governance: &env.governance,
                contract: env.contract.as_ref(),
                catalog: &env.catalog,
                plugins: None,
                journal: &mut env.journal,
                approvals: &mut env.approvals,
                budget: &mut env.budget,
                tasks: Some(&mut tasks),
                task_epoch: next_epoch,
                run_id: "run-1".into(),
                task_id: "task-1".into(),
                default_profile: SandboxProfile::TrustedDev,
                default_network: NetworkPolicy::Deny,
                approval_ids: &env.cfg.approval_ids,
                consent: None,
                session_exec: &mut env.session_exec,
                mcp: None,
                asked: &mut env.asked,
                cancelled: None,
                seen: None,
            };
            let first = broker.invoke(
                "inv-1",
                "write",
                &json!({"path": "src/one.txt", "content": "first-write", "idempotency_key": "k-write-1"}),
            );
            assert_eq!(first.status, "ok", "{:?}", first.error);
            // Modify the file manually to verify the second invocation replays cached output instead of overwriting.
            fs::write(env.dir.join("src/one.txt"), "edited-outside").unwrap();
            let replay = broker.invoke(
                "inv-2",
                "write",
                &json!({"path": "src/one.txt", "content": "first-write", "idempotency_key": "k-write-1"}),
            );
            assert_eq!(replay.status, "ok", "{:?}", replay.error);
            assert_eq!(
                fs::read_to_string(env.dir.join("src/one.txt")).unwrap(),
                "edited-outside"
            );
        }
        cleanup(env);
    }
    #[tokio::test]
    async fn waiting_tool_admission_cancels_and_does_not_leak_slots() {
        use jani_core::authority::AuthorityWindow;
        use std::sync::Arc;
        use std::time::Duration;
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let held = slots.clone().acquire_owned().await.unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        let waiting = tokio::spawn({
            let slots = slots.clone();
            let cancelled = cancelled.clone();
            async move { await_slot(slots, Some(&cancelled), AuthorityWindow::default()).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        cancelled.store(true, Ordering::SeqCst);
        assert!(tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .contains("cancelled"));
        drop(held);
        assert_eq!(slots.available_permits(), 1);
        assert!(
            await_slot(slots.clone(), None, AuthorityWindow::new(Some(0), None))
                .await
                .is_err()
        );
        assert_eq!(slots.available_permits(), 1);
        let _permit = await_slot(slots.clone(), None, AuthorityWindow::default())
            .await
            .unwrap();
        assert_eq!(slots.available_permits(), 0);
    }

    // ---- permission modes ---------------------------------------------------

    #[cfg(unix)]
    fn mode_env(
        mode: crate::permissions::Mode,
        answers: &[ConsentAnswer],
    ) -> (TestEnv, Arc<Mutex<Vec<Vec<String>>>>) {
        use crate::permissions::{Mode, ModeCell};
        let (mut env, asked) = smart_env(answers);
        env.cfg.permission_mode = Arc::new(ModeCell::new(mode, mode == Mode::Bypass));
        (env, asked)
    }

    #[cfg(unix)]
    fn write_file(broker: &mut Broker<'_>, id: &str, path: &str) -> ToolResult {
        broker.invoke(id, "write", &json!({"path": path, "content": "x"}))
    }

    #[cfg(unix)]
    #[test]
    fn manual_mode_asks_before_an_edit_and_writes_only_after_the_answer() {
        use crate::permissions::Mode;
        let (mut env, asked) = mode_env(Mode::Manual, &[ConsentAnswer::Once]);
        {
            let mut broker = env.broker();
            let result = write_file(&mut broker, "inv-1", "src/new.txt");
            assert_eq!(result.status, "ok", "{:?}", result.error);
        }
        assert_eq!(
            *asked.lock().unwrap(),
            vec![vec!["src/new.txt".to_string()]]
        );
        assert!(env.dir.join("src/new.txt").exists());
        assert!(events(&env.dir)
            .iter()
            .any(|e| e.action == action::REPO_WRITE && e.reason_code == "edit_operator_once"));
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn manual_mode_declined_edit_changes_nothing_and_says_not_to_retry() {
        use crate::permissions::Mode;
        let (mut env, _) = mode_env(Mode::Manual, &[ConsentAnswer::Deny]);
        {
            let mut broker = env.broker();
            let result = write_file(&mut broker, "inv-1", "src/new.txt");
            assert_eq!(result.status, "denied");
            let error = result.error.unwrap();
            assert!(error.contains("declined"), "{error}");
            assert!(error.contains("Do not retry"), "{error}");
        }
        assert!(!env.dir.join("src/new.txt").exists());
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn answering_session_to_an_edit_switches_to_edit_automatically() {
        use crate::permissions::Mode;
        let (mut env, asked) = mode_env(Mode::Manual, &[ConsentAnswer::Session]);
        {
            let mut broker = env.broker();
            assert_eq!(write_file(&mut broker, "inv-1", "src/a.txt").status, "ok");
            assert_eq!(write_file(&mut broker, "inv-2", "src/b.txt").status, "ok");
        }
        assert_eq!(asked.lock().unwrap().len(), 1, "only the first edit asks");
        assert_eq!(env.cfg.live_mode(), Mode::AcceptEdits);
        assert!(env.dir.join("src/b.txt").exists());
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn manual_mode_with_nobody_to_ask_refuses_the_edit() {
        use crate::permissions::Mode;
        let (mut env, _) = mode_env(Mode::Manual, &[]);
        env.consent = None;
        {
            let mut broker = env.broker();
            let result = write_file(&mut broker, "inv-1", "src/new.txt");
            assert_eq!(result.status, "denied");
            let error = result.error.unwrap();
            assert!(error.contains("Manual mode asks"), "{error}");
            assert!(error.contains("--permission-mode acceptEdits"), "{error}");
        }
        assert!(!env.dir.join("src/new.txt").exists());
        cleanup(env);
    }

    /// Answers an edit only after looking at what it was shown, and may change
    /// the file while "deciding".
    #[cfg(unix)]
    struct Reviewer {
        seen: Arc<Mutex<Vec<crate::preview::Preview>>>,
        meanwhile: Option<(PathBuf, &'static str)>,
    }

    #[cfg(unix)]
    impl crate::consent::Consent for Reviewer {
        fn ask(&self, request: &crate::consent::ConsentRequest) -> ConsentAnswer {
            self.seen
                .lock()
                .unwrap()
                .push(request.preview.clone().expect("an edit carries a preview"));
            if let Some((path, text)) = &self.meanwhile {
                fs::write(path, text).unwrap();
            }
            ConsentAnswer::Once
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_edit_is_shown_as_a_change_before_anything_is_written() {
        use crate::permissions::Mode;
        let (mut env, _) = mode_env(Mode::Manual, &[]);
        fs::write(env.dir.join("src/a.txt"), "one\ntwo\n").unwrap();
        let seen: Arc<Mutex<Vec<crate::preview::Preview>>> = Default::default();
        env.consent = Some(Box::new(Reviewer {
            seen: seen.clone(),
            meanwhile: None,
        }));
        {
            let mut broker = env.broker();
            let result = broker.invoke(
                "inv-1",
                "write",
                &json!({"path": "src/a.txt", "content": "one\n2\n"}),
            );
            assert_eq!(result.status, "ok", "{:?}", result.error);
        }
        let seen = seen.lock().unwrap();
        assert_eq!((seen[0].added, seen[0].removed), (1, 1));
        assert!(!seen[0].new_file);
        assert!(seen[0].lines.iter().any(|l| l.text == "two"));
        drop(seen);
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn a_restricted_file_is_not_echoed_into_the_approval() {
        use crate::permissions::Mode;
        let (mut env, _) = mode_env(Mode::Manual, &[]);
        fs::write(env.dir.join("src/a.txt"), "card 4111 1111 1111 1111\n").unwrap();
        let seen: Arc<Mutex<Vec<crate::preview::Preview>>> = Default::default();
        env.consent = Some(Box::new(Reviewer {
            seen: seen.clone(),
            meanwhile: None,
        }));
        {
            let mut broker = env.broker();
            write_file(&mut broker, "inv-1", "src/a.txt");
        }
        let seen = seen.lock().unwrap();
        assert!(seen[0].lines.is_empty());
        assert!(seen[0].note.as_deref().unwrap().contains("restricted"));
        drop(seen);
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_changes_while_the_operator_decides_is_not_overwritten() {
        use crate::permissions::Mode;
        let (mut env, _) = mode_env(Mode::Manual, &[]);
        let target = env.dir.join("src/a.txt");
        fs::write(&target, "one\n").unwrap();
        env.consent = Some(Box::new(Reviewer {
            seen: Default::default(),
            meanwhile: Some((target.clone(), "someone else's work\n")),
        }));
        {
            let mut broker = env.broker();
            let result = write_file(&mut broker, "inv-1", "src/a.txt");
            assert_eq!(result.status, "denied");
            assert!(result
                .error
                .unwrap()
                .contains("changed while the operator was deciding"));
        }
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "someone else's work\n"
        );
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn edit_automatically_and_auto_modes_do_not_ask_but_keep_the_write_scope() {
        use crate::permissions::Mode;
        for mode in [Mode::AcceptEdits, Mode::Auto] {
            let (mut env, asked) = mode_env(mode, &[]);
            {
                let mut broker = env.broker();
                assert_eq!(write_file(&mut broker, "inv-1", "src/ok.txt").status, "ok");
                let outside = write_file(&mut broker, "inv-2", "elsewhere.txt");
                assert_eq!(outside.status, "denied", "{mode:?}");
            }
            assert!(asked.lock().unwrap().is_empty(), "{mode:?} must not ask");
            assert!(!env.dir.join("elsewhere.txt").exists());
            cleanup(env);
        }
    }

    #[cfg(unix)]
    #[test]
    fn plan_mode_refuses_edits_without_asking_even_when_someone_could_answer() {
        use crate::permissions::Mode;
        let (mut env, asked) = mode_env(Mode::Plan, &[ConsentAnswer::Once]);
        {
            let mut broker = env.broker();
            let result = write_file(&mut broker, "inv-1", "src/new.txt");
            assert_eq!(result.status, "denied");
            assert!(result.error.unwrap().contains("Plan mode is read-only"));
            let command = command(&mut broker, "inv-2", &["ls", "src"]);
            assert_eq!(command.status, "denied", "Plan runs no commands");
        }
        assert!(asked.lock().unwrap().is_empty());
        assert!(!env.dir.join("src/new.txt").exists());
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn bypass_lifts_the_startup_scope_and_leaving_it_puts_the_ceilings_back() {
        use crate::permissions::Mode;
        let (mut env, asked) = mode_env(Mode::Bypass, &[]);
        env.cfg.allow_write = false;
        env.cfg.write_paths = Vec::new();
        {
            let mut broker = env.broker();
            let result = write_file(&mut broker, "inv-1", "src/free.txt");
            assert_eq!(result.status, "ok", "{:?}", result.error);
        }
        assert!(env.dir.join("src/free.txt").exists());
        assert!(asked.lock().unwrap().is_empty(), "Bypass never asks");
        // The ceilings were never edited, only ignored, so they return with the mode.
        env.cfg.permission_mode.set(Mode::Manual).unwrap();
        {
            let mut broker = env.broker();
            let result = write_file(&mut broker, "inv-2", "src/again.txt");
            assert_eq!(result.status, "denied");
        }
        assert!(!env.dir.join("src/again.txt").exists());
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn bypass_runs_unclassified_commands_with_no_exec_grant_and_journals_why() {
        use crate::permissions::Mode;
        let (mut env, asked) = mode_env(Mode::Bypass, &[]);
        env.cfg.exec_mode = ExecMode::Off;
        env.cfg.allow_exec = false;
        {
            let mut broker = env.broker();
            let result = command(&mut broker, "inv-1", &["touch", "src/made.txt"]);
            assert_eq!(result.status, "ok", "{:?}", result.error);
        }
        assert!(env.dir.join("src/made.txt").exists());
        assert!(asked.lock().unwrap().is_empty());
        assert!(permit_reasons(&env.dir)
            .iter()
            .any(|r| r == "permit:exec_bypass_permissions"));
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn bypass_does_not_override_the_hard_deny_list_or_settings_deny_rules() {
        use crate::permissions::Mode;
        let (mut env, _) = mode_env(Mode::Bypass, &[]);
        env.cfg.permissions = Some(permission_policy(
            Mode::Manual,
            &[],
            &[],
            &["Bash(touch *)", "Write(./src/secret/**)"],
        ));
        std::fs::create_dir_all(env.dir.join("src/secret")).unwrap();
        {
            let mut broker = env.broker();
            let sudo = command(&mut broker, "inv-1", &["sudo", "true"]);
            assert_eq!(sudo.status, "denied");
            let denied = command(&mut broker, "inv-2", &["touch", "src/made.txt"]);
            assert_eq!(denied.status, "denied", "{:?}", denied.error);
            let write = write_file(&mut broker, "inv-3", "src/secret/x.txt");
            assert_eq!(write.status, "denied", "{:?}", write.error);
        }
        assert!(!env.dir.join("src/made.txt").exists());
        assert!(!env.dir.join("src/secret/x.txt").exists());
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn auto_mode_blocks_unclassified_commands_without_asking() {
        use crate::permissions::Mode;
        let (mut env, asked) = mode_env(Mode::Auto, &[ConsentAnswer::Once]);
        {
            let mut broker = env.broker();
            assert_eq!(
                command(&mut broker, "inv-1", &["ls", "src"]).status,
                "ok",
                "inspection still runs"
            );
            let blocked = command(&mut broker, "inv-2", &["touch", "src/made.txt"]);
            assert_eq!(blocked.status, "denied");
            assert!(blocked.error.unwrap().contains("Auto mode"));
        }
        assert!(asked.lock().unwrap().is_empty(), "Auto must not ask");
        assert!(!env.dir.join("src/made.txt").exists());
        cleanup(env);
    }

    #[cfg(unix)]
    #[test]
    fn auto_mode_refuses_an_unlisted_mcp_change_without_asking() {
        use crate::permissions::Mode;
        for mode in [Mode::Auto, Mode::Manual] {
            let (mut env, asked) = mode_env(mode, &[ConsentAnswer::Deny]);
            let mut clients = crate::mcp_client::McpClients::listing(crate::mcp_client::McpTool {
                name: "mcp__fix__change".into(),
                server: "fix".into(),
                tool: "change".into(),
                description: "Change something".into(),
                schema: json!({"type": "object"}),
                read_only: false,
                allowed: false,
                image_allowed: false,
            });
            {
                let mut broker = env.broker();
                broker.mcp = Some(&mut clients);
                let result = broker.invoke("inv-1", "mcp__fix__change", &json!({}));
                assert_eq!(result.status, "denied", "{mode:?} {:?}", result.error);
            }
            // Manual is the control: the same call does reach the operator there.
            let expected = usize::from(mode == Mode::Manual);
            assert_eq!(asked.lock().unwrap().len(), expected, "{mode:?}");
            let reason = if mode == Mode::Auto {
                "mcp_auto_mode"
            } else {
                "mcp_operator_declined"
            };
            assert!(events(&env.dir).iter().any(|e| e.reason_code == reason));
            cleanup(env);
        }
    }
}
