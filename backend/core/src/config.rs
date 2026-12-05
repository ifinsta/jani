use crate::permissions::{Mode, ModeCell, Policy as PermissionPolicy};
use crate::settings::Settings;
use crate::types::{ModelProtocol, NetworkPolicy, RuntimeMode, SandboxMode};
use std::env;
use std::fmt;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub type JResult<T> = Result<T, String>;

/// Values shared by `baseline`, the environment fallback in `apply_env` and
/// the `--help` text so a default only ever changes in one place.
pub mod defaults {
    pub const MODEL: &str = "gpt-5";
    pub const API_BASE: &str = "https://api.openai.com/v1";
    pub const MAX_OUTPUT_TOKENS: usize = 16_384;
    /// How much conversation is kept before older output is cleared.
    pub const CONTEXT_TOKENS: usize = 65_536;
    pub const MIN_CONTEXT_TOKENS: usize = 8_000;
    pub const MAX_CONTEXT_TOKENS: usize = 2_000_000;
    pub const MAX_STEPS: usize = 100;
    pub const REPAIR_ROUNDS: usize = 3;
    pub const TENANT: &str = "local";
    pub const PRINCIPAL: &str = "local-operator";
    pub const PURPOSE: &str = "SOFTWARE_DEV";
    pub const PROVIDER_REGION: &str = "local";
    pub const PROVIDER_CLASS: &str = "openai-compatible";
    pub const MCP_AGENT: &str = "jani";
    pub const UPDATE_INTERVAL_SECONDS: u64 = 300;
    pub const STATE_DIR_NAME: &str = ".jani";
    pub const SETTINGS_FILE_NAME: &str = "settings.json";
}

/// Operator-facing caps for update watcher flags.
pub const MAX_UPDATE_INTERVAL_SECONDS: u64 = 86_400;
pub const MAX_UPDATE_CYCLES: u64 = 1_000_000;

/// Home directory: USERPROFILE first on Windows, HOME first elsewhere.
pub fn home_dir() -> Option<PathBuf> {
    let (primary, fallback) = if cfg!(windows) {
        ("USERPROFILE", "HOME")
    } else {
        ("HOME", "USERPROFILE")
    };
    env::var_os(primary)
        .or_else(|| env::var_os(fallback))
        .map(PathBuf::from)
}

/// Directory components never traversed or indexed during repository scans.
/// Includes the state directory by name so a renamed state root stays skipped.
/// Callers may layer their own exclusions on top of this shared baseline.
pub const IGNORED_COMPONENTS: &[&str] = &[
    ".git",
    defaults::STATE_DIR_NAME,
    "target",
    "node_modules",
    "__pycache__",
];

pub fn ignored_component(component: &str) -> bool {
    IGNORED_COMPONENTS.contains(&component)
}

/// A model the running session may switch to. Profiles resolved from settings
/// carry their own transport and credential binding; the key is never rendered.
#[derive(Clone)]
pub struct ModelChoice {
    pub label: String,
    pub model: String,
    pub api_base: String,
    pub protocol: ModelProtocol,
    pub max_output_tokens: usize,
    /// The operator named the limit (flag, environment or settings), so it is
    /// also sent to providers that have their own default.
    pub output_limit_explicit: bool,
    pub profile: Option<String>,
    pub credential_origin: String,
    key: Option<String>,
}

impl fmt::Debug for ModelChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelChoice")
            .field("label", &self.label)
            .field("model", &self.model)
            .field("api_base", &self.api_base)
            .field("protocol", &self.protocol)
            .field("max_output_tokens", &self.max_output_tokens)
            .field("profile", &self.profile)
            .field("credential_origin", &self.credential_origin)
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl ModelChoice {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            label: cfg
                .settings_profile
                .clone()
                .unwrap_or_else(|| cfg.model.clone()),
            model: cfg.model.clone(),
            api_base: cfg.api_base.clone(),
            protocol: cfg.protocol,
            max_output_tokens: cfg.max_output_tokens,
            output_limit_explicit: cfg.output_limit_explicit,
            profile: cfg.settings_profile.clone(),
            credential_origin: cfg.credential_origin.clone(),
            key: cfg.api_key.clone(),
        }
    }

    pub fn api_key(&self) -> Option<&str> {
        self.key.as_deref()
    }
}

/// How much the model may run. Authority is the operator's: settings files
/// and the model can lower it, never raise it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ExecMode {
    /// No commands at all.
    #[default]
    Off,
    /// Only the fixed list of test runners and git commands (`--allow-exec`).
    Allowlist,
    /// Classify each command: read-only inspection runs, builds and tests run
    /// when a sandbox contains them, and anything else asks the operator.
    Smart,
}

impl ExecMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "off" | "none" => Some(Self::Off),
            "allowlist" | "fixed" => Some(Self::Allowlist),
            "smart" | "auto" => Some(Self::Smart),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Allowlist => "allowlist",
            Self::Smart => "smart",
        }
    }
}

#[derive(Clone, Debug)]
pub struct FederationMemberBinding {
    pub contract_set_digest: String,
    pub delegation_set_digest: String,
    pub expires_at: u64,
    pub evidence_binding: Option<String>,
    pub tls_ca: Option<(PathBuf, String)>,
}

#[derive(Clone)]
pub struct Config {
    pub command: String,
    pub sub: Option<String>,
    pub positional: Vec<String>,
    pub prompt: Option<String>,
    pub model: String,
    pub api_base: String,
    pub api_key: Option<String>,
    pub credential_origin: String,
    pub protocol: ModelProtocol,
    pub protocol_explicit: bool,
    pub max_output_tokens: usize,
    pub output_limit_explicit: bool,
    pub model_profile: Option<String>,
    pub model_choices: Vec<ModelChoice>,
    pub settings_path: Option<PathBuf>,
    pub settings_profile: Option<String>,
    pub settings_warnings: Vec<String>,
    pub credential_env_names: Vec<String>,
    pub permissions: Option<PermissionPolicy>,
    /// The live permission mode, shared with every interface. Switching it never
    /// changes the startup ceilings below, except while it is Bypass.
    pub permission_mode: Arc<ModeCell>,
    /// Mode named by `permissions.defaultMode`; settings can never name Bypass.
    pub settings_permission_mode: Option<Mode>,
    /// Mode named by `--permission-mode` (the only source that may name Bypass).
    pub cli_permission_mode: Option<Mode>,
    /// `--dangerously-bypass-permissions` was typed on the command line.
    pub bypass_flag: bool,
    pub max_steps: usize,
    pub context_tokens: usize,
    /// Whether `AGENTS.md` is shown to the model.
    pub project_instructions: bool,
    /// `--mcp-config` or `JANI_MCP_CONFIG`.
    pub mcp_config: Option<PathBuf>,
    /// `--no-mcp-servers`.
    pub mcp_disabled: bool,
    /// The MCP servers this run may use.
    pub mcp_servers: Vec<crate::mcp_servers::McpServer>,
    /// `--allow-fetch` and `JANI_ALLOW_FETCH`: the web hosts the agent may fetch
    /// from. Empty means no fetch tool.
    pub allow_fetch: Vec<crate::web::AllowedHost>,
    /// Explicit startup grant to send public search queries to Brave.
    pub web_search: bool,
    /// `--image`: pictures sent with the first prompt.
    pub images: Vec<PathBuf>,
    /// `--vision`, `--no-vision` or `JANI_VISION`. Unset: images the operator
    /// attaches are sent, and the agent may then open others.
    pub vision: Option<bool>,
    pub root: PathBuf,
    pub allow_write: bool,
    pub allow_exec: bool,
    pub exec_mode: ExecMode,
    /// `jani deliver`: acceptance checks the host runs after the agent finishes.
    pub accept: Vec<String>,
    pub repair_rounds: usize,
    pub repair_rounds_explicit: bool,
    pub branch: Option<String>,
    pub no_worktree: bool,
    pub no_commit: bool,
    pub push_remote: Option<String>,
    pub open_pr: bool,
    /// `jani eval`: repetitions per case, output directory, case-name filter.
    /// `jani work run`: keep polling for tasks, or stop after one.
    pub watch: bool,
    pub once: bool,
    pub repeat: usize,
    pub only: Option<String>,
    pub write_paths: Vec<PathBuf>,
    /// Diagnostic-only provenance of startup scopes; never used to authorize writes.
    pub write_path_origins: Vec<(PathBuf, &'static str)>,
    pub exec_programs: Vec<String>,
    pub mode: RuntimeMode,
    pub tenant: String,
    pub principal: String,
    pub purpose: String,
    pub contract_path: Option<PathBuf>,
    pub policy_path: Option<PathBuf>,
    pub policy_keys: Vec<String>,
    pub identity_keys: Vec<String>,
    pub revoked_keys: Vec<String>,
    pub verifier_keys: Vec<String>,
    pub lab_keys: Vec<String>,
    pub identity_path: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub sandbox_mode: SandboxMode,
    pub sandbox_explicit: bool,
    pub sandbox_net: NetworkPolicy,
    pub plugin_dir: Option<PathBuf>,
    pub plugin_keys: Vec<String>,
    /// A signed plugin catalog (an https URL or a file) the operator may install from.
    pub plugin_catalog: Option<String>,
    pub mcp_contract_path: Option<PathBuf>,
    pub mcp_federation_path: Option<PathBuf>,
    pub mcp_federation_digest: Option<String>,
    /// Internal, never parsed from external arguments. Set only after
    /// verifying the complete federation manifest and all its sources.
    pub mcp_federation_member: Option<FederationMemberBinding>,

    pub mcp_contract_digest: Option<String>,
    pub mcp_work_contract_digest: Option<String>,
    pub mcp_assignment_path: Option<PathBuf>,
    pub mcp_dispatch_dir: Option<PathBuf>,
    pub mcp_read_approvals_path: Option<PathBuf>,
    pub mcp_completion_path: Option<PathBuf>,
    pub mcp_assignment_expected_digest: Option<String>,
    pub mcp_assignment_keys: Vec<String>,
    pub mcp_assignment_revocation_path: Option<PathBuf>,
    pub mcp_delegation_digest: Option<String>,
    pub mcp_delegation_path: Option<PathBuf>,
    pub mcp_input_path: Option<PathBuf>,
    pub mcp_response_path: Option<PathBuf>,
    pub mcp_token_path: Option<PathBuf>,
    pub mcp_agent: String,
    pub mcp_agent_only: bool,
    pub mcp_supervise: bool,
    pub mcp_session_binding: Option<String>,
    pub mcp_contract_keys: Vec<String>,
    pub mcp_delegation_keys: Vec<String>,
    pub mcp_receipt_keys: Vec<String>,
    pub approval_ids: Vec<String>,
    pub audit_anchor: Option<PathBuf>,
    pub signing_key_path: Option<PathBuf>,
    pub signing_key_id: Option<String>,
    pub out_path: Option<PathBuf>,
    pub event_path: Option<PathBuf>,
    pub provider_region: String,
    pub provider_class: String,
    pub action: Option<String>,
    pub resource: Option<String>,
    pub task_id: Option<String>,
    pub run_id: Option<String>,
    pub approve: bool,
    pub reject: bool,
    pub role: Option<String>,
    pub update_source: Option<String>,
    pub update_keys: Vec<String>,
    pub update_targets: Vec<PathBuf>,
    pub update_force: bool,
    pub allow_insecure_local_update: bool,
    pub update_interval_seconds: u64,
    pub update_cycles: u64,
    pub ui_port: u16,
    pub ui_unix_socket: Option<PathBuf>,
}

fn default_command(interactive: bool) -> &'static str {
    if interactive {
        "repl"
    } else {
        "help"
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    env::var(name).ok().filter(|s| !s.trim().is_empty())
}

fn take_value(args: &[String], i: &mut usize, flag: &str) -> JResult<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

/// Images one prompt may carry.
pub const MAX_ATTACHED_IMAGES: usize = 8;

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect()
}

pub fn help() -> String {
    use crate::env;
    format!(
        r#"Jani — skill-aware AI coding agent

USAGE:
  jani                              Interactive terminal (stdin must be a terminal)
  jani --version
  jani --help
  jani doctor [OPTIONS]
  jani skills [OPTIONS]
  jani run "TASK" [OPTIONS]
  jani resume --task TASK_ID [OPTIONS]
  jani verify --contract FILE [OPTIONS]
  jani dispatch --event FILE --contract FILE [OPTIONS]
  jani dispatch dry-run --event FILE --contract FILE [OPTIONS]
  jani --print "TASK" [OPTIONS]
  jani deliver "TASK" [--accept CMD]... [OPTIONS]
  jani work add "TASK" [--accept CMD]... | list | show ID | run [--once|--watch] | answer ID TEXT | cancel ID | retry ID
  jani memory list|add TOPIC NOTE|forget ID [OPTIONS]
  jani undo [list] [--task ID] [--run ID] [OPTIONS]
  jani eval run|validate SUITE_DIR [--repeat N] [--out DIR] [OPTIONS]
  jani eval compare A_RESULTS.json B_RESULTS.json
  jani repl [OPTIONS]
  jani sandbox doctor|check [OPTIONS]
  jani sandbox run --sandbox MODE [--write-path DIR] -- PROGRAM ARGS...
  jani plugins list|inspect|verify [ID] [OPTIONS]
  jani policy check|explain [OPTIONS]
  jani audit verify [--run RUN_ID] [OPTIONS]
  jani recovery status [OPTIONS]     Read-only unreconciled-run inventory
  jani evidence RUN_ID [OPTIONS]     Verified audit-only run receipt
  jani inspect RUN_ID [OPTIONS]
  jani approvals list|decide APPROVAL_ID --approve|--reject [OPTIONS]
  jani budget show [--task TASK_ID] [OPTIONS]
  jani identity whoami [OPTIONS]
  jani contract validate FILE [OPTIONS]
  jani agent register|status|sleep|wake AGENT [OPTIONS]
  jani alerts send AGENT EVENT SOURCE REFERENCE SEVERITY DEDUPE_KEY [OPTIONS]
  jani alerts list|claim AGENT [OPTIONS]
  jani alerts accept|retry AGENT ALERT_ID RECEIPT [OPTIONS]
  jani alerts resolve AGENT ALERT_ID EVIDENCE_REF [OPTIONS]
  jani wake poll|once|watch AGENT [OPTIONS]
  jani mirror inspect|critique|recommendations|record RUN_ID [OPTIONS]
  jani mirror workflows|history [OPTIONS]
  jani mirror compare RUN_A RUN_B [OPTIONS]
  jani lab propose RUN_ID [OPTIONS]
  jani lab evaluate SIGNED_TRIALS.json --lab-key ID:HEX [OPTIONS]
  jani mcp verify|discover|discover-live|discover-agent|discover-agent-live|recovery-status|work-verify|approval-context|certification-context|certify|federation-verify [OPTIONS]
  jani mcp dispatch-enqueue PROFILE|dispatch-once|dispatch-watch|dispatch-status --mcp-dispatch-dir DIR [OPTIONS]
  jani mcp authorize|call|call-agent|validate-response OP RESOURCE [OPTIONS]
  jani native TOOL OPERATION [ARGUMENTS] [--task TASK] [OPTIONS]
  jani update check|install|watch [OPTIONS]   Verified release-channel delivery
  jani update recover --to ORIGINAL          Restore the verified Windows self-update backup
  jani ui [--port N | --unix-socket PATH] [OPTIONS]  Local web workspace (loopback or owner-only socket, token required)

Jani has no embedded coordination engine. It works directly in a Git
worktree. Skills are advisory. Every tool call passes through a policy
enforcement point; enterprise mode is deny-first and fail-closed.

OPTIONS:
  --mode MODE             local-unmanaged (default) or enterprise
  --tenant ID             Requested tenant; enterprise derives it from --identity
  --principal ID          Requested principal; enterprise derives it from --identity
  --purpose PURPOSE       Data purpose (default {purpose})
  --contract FILE         JSON work contract (can only restrict, never grant)
  --policy FILE           Signed organization policy bundle (required in enterprise)
  --policy-key KEY        Trusted policy/manifest key, ID:HEX or HEX; repeatable
  --identity-key KEY      Trusted identity assertion key, ID:HEX or HEX; repeatable
  --revoked-key ID        Revoke a signer ID or sha256:HEX public key fingerprint; repeatable
  --verifier-key KEY      Trusted verification receipt key, ID:HEX or HEX; repeatable
  --signing-key FILE      Ed25519 secret key hex file for signing verification receipts
  --key-id ID             Key identifier embedded in signed verification receipts
  --out PATH              Optional output path for verification receipt JSON
  --event FILE            Event payload JSON for `jani dispatch`
  --lab-key ID:HEX        Independent verifier public key; repeatable
  --identity FILE         Signed identity assertion (required for enterprise runs)
  --state-dir PATH        Journal, approvals and receipts (default {state_dir})
  --sandbox MODE          off | auto | bwrap | seatbelt | windows-job | appcontainer
                          (default off locally, auto in enterprise)
  --sandbox-net POLICY    deny | loopback | host (default deny)
  --plugin-dir PATH       Trusted, administrator-approved plugin manifest directory
  --plugin-key KEY        Trusted plugin publisher key, ID:HEX or HEX; repeatable
  --plugin-catalog SRC    Signed plugin catalog to install from: an https URL or a file
  --mcp-federation FILE   Operator-pinned source registry (restricted reads)
  --mcp-federation-digest SHA256  Exact registry file digest
  --mcp-contract FILE     Signed MCP governance contract
  --mcp-completion-certificate FILE  Independent signed completion certificate
  --mcp-read-approvals FILE    Bounded array of manager-signed read approvals
  --mcp-dispatch-dir DIR      Private operator-owned MCP dispatch profiles
  --mcp-assignment FILE         Signed manager MCP assignment
  --mcp-assignment-key ID:HEX   Trusted manager assignment public key
  --mcp-assignment-revocation FILE  Signed revocation for mcp assignment-revoke
  --mcp-work-contract-digest SHA256  Pin the enterprise restricted work contract
  --mcp-contract-digest SHA256   Pin the discovered signed contract
  --mcp-delegation-digest SHA256 Pin the discovered signed delegation
  --mcp-delegation FILE   Signed task-specific initiator grant
  --mcp-contract-key KEY  Trusted contract signer's Ed25519 public key
  --mcp-delegation-key K  Trusted authorization signer's public key
  --mcp-receipt-key KEY   Trusted MCP response signer public key
  --mcp-agent ID          Delegated agent identity label (default {mcp_agent})
  --mcp-agent-only        Run/resume with only live governed PUBLIC read MCP tools
  --mcp-supervise         Linux: bounded crash restart of restricted run/resume (last flag)
  --mcp-arguments FILE    Tool arguments JSON (must include exact resource)
  --mcp-response FILE     MCP response JSON for offline receipt validation
  --mcp-token-file FILE   OAuth access token file for HTTP call (not shown in logs)
  --approval ID           Pre-approved request ID to consume; repeatable
  --audit-anchor PATH     Append-only digest anchor sink for journal events
  --provider-region R     Provider processing region label
  --provider-class C      Provider trust class label
  --model MODEL           Model ID (JANI_MODEL)
  --api-base URL          API base (JANI_API_BASE)
  --protocol P            {protocols} (auto-detected from API host)
  --max-output-tokens N   Output ceiling per reply, 1..{max_tokens_ceiling}. Anthropic requests default
                          to {max_tokens}; OpenAI-compatible providers keep their own default
  --settings FILE         Settings JSON (default {state_dir}/{settings_file}, then ~/{state_dir}/{settings_file}; {e_settings})
  --model-profile NAME    Model profile from settings (default top-level model)
  --repo PATH             Assigned Git worktree; defaults to current directory
  --no-project-instructions
                          Do not show AGENTS.md (or CLAUDE.md) to the model
  --mcp-config FILE       MCP servers to use, from a file outside the worktree (default
                          mcp.json beside the user settings; JANI_MCP_CONFIG)
  --no-mcp-servers        Start no MCP server
  --image FILE            run, repl: send this PNG, JPEG, GIF or WEBP with the first
                          prompt (repeatable; /image adds more in a session)
  --vision / --no-vision  The model takes images, so the agent may open them with
                          view_image; or send none at all ({e_vision}=on|off). Images
                          are not available to governed runs
  --allow-fetch HOST      Let the agent fetch web pages from HOST (repeatable): docs.rs,
                          *.example.com or localhost:3000; HTTPS only except the local
                          machine (JANI_ALLOW_FETCH). Settings files cannot add hosts
  --web-search            Search public web pages using BRAVE_SEARCH_API_KEY (local only)
  --context-tokens N      Conversation kept before older tool output is cleared,
                          8000..2000000 (default 65536; JANI_CONTEXT_TOKENS)
  --max-steps N           Maximum model turns (default {max_steps}, ceiling {max_steps_ceiling})
  --allow-write           Enable gated file editing
  --permission-mode MODE  Start in default (Manual), acceptEdits, plan or auto; switch live with
                          Shift+Tab or /mode ({e_permission_mode} sets it too). Modes change how
                          often Jani asks, never the startup edit and command limits
  --dangerously-bypass-permissions
                          Local mode only: no prompts and the startup write/exec limits are lifted
                          (deny rules, the hard-deny list, protected paths and audit stay). Refused
                          in enterprise mode and with a signed policy, identity or contract; adds Bypass
                          to the Shift+Tab cycle. Never settable from settings, env or the web UI
  --write-path PATH       Approved relative edit scope; repeat as necessary
  --allow-exec            Enable allowlisted test/git commands
  --accept CMD            deliver: a check the host runs after the agent finishes (repeatable)
  --repair-rounds N       deliver: times a failing check is fed back to the agent (default {repair_rounds})
  --branch NAME           deliver: branch for the work (default jani/<delivery id>)
  --no-worktree           deliver: work in the checkout itself, not a git worktree
  --no-commit             deliver: leave the changes uncommitted
  --push REMOTE           deliver: push the branch to REMOTE when done
  --pr                    deliver: open a pull request with `gh` after pushing
  --repeat N              eval: runs per case (default 1)
  --only TEXT             eval: run only cases whose name contains TEXT
  --watch / --once        work run: keep polling for tasks / stop after one
  --exec MODE             Command execution: off (default), allowlist (= --allow-exec) or smart:
                          read-only inspection runs, builds/tests run when a sandbox contains
                          them, anything else asks the operator. See docs/EXECUTION.md
  --exec-program NAME     Additional test runner: pytest/python/node/go/dotnet/npm

COMMAND OPTIONS:
  --action NAME           Action to evaluate for `policy check`
  --resource RESOURCE     Canonical resource for `policy check`
  --run RUN_ID            Journal run to verify or inspect
  --task TASK_ID          Task to show in `budget show`
  --approve / --reject    Decision for `approvals decide`
  --role ROLE           Approver role recorded by `approvals decide` (e.g. approver)
  --source URL            Update origin serving the releases/ tree ({e_update_source})
  --update-key KEY        Trusted release signer's Ed25519 public key, ID:HEX or HEX; repeatable
  --to PATH               Binary to replace in addition to this executable; repeatable
  --force                 Install even when the channel is not newer
  --allow-insecure-local-update  Allow plain-HTTP update origin strictly on loopback hosts
  --interval SECONDS      Watch poll interval (default {interval})
  --cycles N              Watch cycles before exit; 0 means forever (default)

ENVIRONMENT:
  {e_api_key} or {e_openai_api_key}  AI provider credential
  {e_api_base}              API base URL (default {api_base})
  {e_model} or {e_openai_model}      Model ID (default {model})
  {e_protocol}              {protocols}
  {e_max_output_tokens}     Provider output ceiling
  {e_write_paths}           Comma-separated relative edit scope
  {e_exec_programs}         Optional extra test runners
  {e_skill_dirs}            Extra skill directories, path-list separated
  {e_mode}, {e_tenant}, {e_principal}, {e_purpose}
  {e_policy}, {e_policy_keys}, {e_identity}, {e_contract}
  {e_state_dir}, {e_sandbox}, {e_sandbox_net}
  {e_plugin_dir}, {e_plugin_keys}, {e_plugin_catalog}, {e_provider_region}, {e_provider_class}
  {e_settings}            Alternate settings file
  {e_user_settings}       Override the user-wide settings path
  {e_update_source}       HTTPS (or loopback HTTP) origin for `jani update`
  {e_update_keys}         Comma-separated trusted release signer keys for `jani update`

SETTINGS:
  Jani loads settings from --settings / {e_settings} when given, otherwise
  <worktree>/{state_dir}/{settings_file} when present, otherwise the user-wide
  ~/{state_dir}/{settings_file} (%USERPROFILE%\{state_dir}\{settings_file} on Windows;
  {e_user_settings} overrides that path). Only the first file found is used,
  with no merging. It supplies a top-level model selector (a profile name or
  model ID), named model profiles, maxSteps and Claude-style permissions. A
  profile may set model, apiBase, protocol, maxOutputTokens, apiKeyEnv or an
  inline apiKey. Precedence is CLI, then environment, then settings; a
  profile's own credential binding is authoritative so a generic key is never
  sent to another provider.
  permissions.defaultMode is default, acceptEdits, plan or auto; allow/ask/deny take
  rules such as Bash(cargo test *) and Read(./.env). Settings rules can only
  narrow the CLI grants, contract and signed policy: they never enable writes,
  commands or policy approvals. Prefer apiKeyEnv over an inline apiKey.
  Auto-discovered worktree settings cannot set apiBase or apiKeyEnv, including
  in unused profiles. Put these in user settings, or explicitly choose the
  reviewed file with --settings / {e_settings} to allow credential routing.

Skills are advisory instructions, not an executable security policy.
Jani itself enforces tool flags. Execution is NOT an OS sandbox unless a
verified backend is selected and attested.
"#,
        api_base = defaults::API_BASE,
        model = defaults::MODEL,
        purpose = defaults::PURPOSE,
        mcp_agent = defaults::MCP_AGENT,
        max_tokens = defaults::MAX_OUTPUT_TOKENS,
        max_steps = defaults::MAX_STEPS,
        repair_rounds = defaults::REPAIR_ROUNDS,
        interval = defaults::UPDATE_INTERVAL_SECONDS,
        state_dir = defaults::STATE_DIR_NAME,
        settings_file = defaults::SETTINGS_FILE_NAME,
        max_tokens_ceiling = crate::settings::MAX_OUTPUT_TOKENS,
        max_steps_ceiling = crate::settings::MAX_STEPS,
        protocols = crate::types::ModelProtocol::ALL_NAMES.join(", "),
        e_api_key = env::API_KEY,
        e_openai_api_key = env::OPENAI_API_KEY,
        e_api_base = env::API_BASE,
        e_model = env::MODEL,
        e_openai_model = env::OPENAI_MODEL,
        e_protocol = env::PROTOCOL,
        e_max_output_tokens = env::MAX_OUTPUT_TOKENS,
        e_write_paths = env::WRITE_PATHS,
        e_permission_mode = env::PERMISSION_MODE,
        e_vision = env::VISION,
        e_exec_programs = env::EXEC_PROGRAMS,
        e_skill_dirs = env::SKILL_DIRS,
        e_mode = env::MODE,
        e_tenant = env::TENANT,
        e_principal = env::PRINCIPAL,
        e_purpose = env::PURPOSE,
        e_policy = env::POLICY,
        e_policy_keys = env::POLICY_KEYS,
        e_identity = env::IDENTITY,
        e_contract = env::CONTRACT,
        e_state_dir = env::STATE_DIR,
        e_sandbox = env::SANDBOX,
        e_sandbox_net = env::SANDBOX_NET,
        e_plugin_dir = env::PLUGIN_DIR,
        e_plugin_keys = env::PLUGIN_KEYS,
        e_plugin_catalog = env::PLUGIN_CATALOG,
        e_provider_region = env::PROVIDER_REGION,
        e_provider_class = env::PROVIDER_CLASS,
        e_settings = env::SETTINGS,
        e_user_settings = env::USER_SETTINGS,
        e_update_source = env::UPDATE_SOURCE,
        e_update_keys = env::UPDATE_KEYS,
    )
}

#[derive(Default)]
struct CredentialBinding {
    profile_selected: bool,
    env_name: Option<String>,
    inline_key: Option<String>,
}

fn resolve_credential(
    profile_selected: bool,
    env_name: Option<&str>,
    inline_key: Option<&str>,
) -> (Option<String>, String) {
    if let Some(name) = env_name {
        return match env_nonempty(name) {
            Some(value) => (Some(value), format!("env {name}")),
            None => match inline_key {
                Some(value) => (Some(value.to_string()), "settings (inline)".into()),
                None => (None, format!("env {name} is empty")),
            },
        };
    }
    if profile_selected && inline_key.is_some() {
        return (inline_key.map(str::to_string), "settings (inline)".into());
    }
    if let Some((name, value)) = env_nonempty(crate::env::API_KEY)
        .map(|value| (crate::env::API_KEY, value))
        .or_else(|| {
            env_nonempty(crate::env::OPENAI_API_KEY)
                .map(|value| (crate::env::OPENAI_API_KEY, value))
        })
    {
        return (Some(value), format!("env {name}"));
    }
    if inline_key.is_some() {
        return (inline_key.map(str::to_string), "settings (inline)".into());
    }
    (None, "no credential configured".into())
}

/// The same rule startup applies to `apiBase`, reused when a session switches to
/// a settings profile at runtime.
pub fn validate_api_base(api_base: &str) -> JResult<()> {
    if api_base.contains('?') || api_base.contains('#') {
        return Err("API base must not contain query or fragment".into());
    }
    let authority = crate::net::url_authority(api_base);
    if authority.is_empty() {
        return Err("API base must have a host without userinfo, backslashes or whitespace".into());
    }
    if api_base.starts_with("https://") {
        return Ok(());
    }
    // Plain HTTP is only ever allowed for an explicit loopback endpoint.
    if api_base.starts_with("http://")
        && crate::net::is_loopback_authority(authority)
        && crate::net::authority_has_port(authority)
    {
        return Ok(());
    }
    Err("API base must be HTTPS or an explicit localhost URL".into())
}

impl Config {
    pub fn parse() -> JResult<Self> {
        Self::parse_from(
            env::args().skip(1).collect(),
            std::io::stdin().is_terminal(),
        )
    }

    fn parse_from(mut args: Vec<String>, interactive: bool) -> JResult<Self> {
        // Resolve the bare default before parsing. Setting the command afterwards
        // would take the early help/version path inside `from_args`, silently
        // skipping project settings and environment overrides.
        if args.is_empty() {
            args.push(default_command(interactive).into());
        }
        Self::from_args(&args)
    }

    pub fn baseline() -> Self {
        let root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            command: "help".into(),
            sub: None,
            positional: Vec::new(),
            prompt: None,
            model: defaults::MODEL.into(),
            api_base: defaults::API_BASE.into(),
            api_key: None,
            credential_origin: "no credential configured".into(),
            protocol: ModelProtocol::OpenAi,
            protocol_explicit: false,
            max_output_tokens: defaults::MAX_OUTPUT_TOKENS,
            output_limit_explicit: false,
            model_profile: None,
            model_choices: Vec::new(),
            settings_path: None,
            settings_profile: None,
            settings_warnings: Vec::new(),
            credential_env_names: Vec::new(),
            permissions: None,
            // Library and non-interactive callers keep the pre-modes behaviour:
            // edits inside the startup scope do not prompt.
            permission_mode: Arc::new(ModeCell::new(Mode::AcceptEdits, false)),
            settings_permission_mode: None,
            cli_permission_mode: None,
            bypass_flag: false,
            max_steps: defaults::MAX_STEPS,
            context_tokens: defaults::CONTEXT_TOKENS,
            project_instructions: true,
            mcp_config: None,
            mcp_disabled: false,
            mcp_servers: Vec::new(),
            allow_fetch: Vec::new(),
            web_search: false,
            images: Vec::new(),
            vision: None,
            root: root.clone(),
            allow_write: false,
            allow_exec: false,
            exec_mode: ExecMode::Off,
            accept: Vec::new(),
            repair_rounds: defaults::REPAIR_ROUNDS,
            repair_rounds_explicit: false,
            branch: None,
            no_worktree: false,
            no_commit: false,
            push_remote: None,
            open_pr: false,
            watch: false,
            once: false,
            repeat: 1,
            only: None,
            write_paths: Vec::new(),
            write_path_origins: Vec::new(),
            exec_programs: Vec::new(),
            mode: RuntimeMode::LocalUnmanaged,
            tenant: defaults::TENANT.into(),
            principal: defaults::PRINCIPAL.into(),
            purpose: defaults::PURPOSE.into(),
            contract_path: None,
            policy_path: None,
            policy_keys: Vec::new(),
            identity_keys: Vec::new(),
            revoked_keys: Vec::new(),
            verifier_keys: Vec::new(),
            lab_keys: Vec::new(),
            identity_path: None,
            state_dir: root.join(defaults::STATE_DIR_NAME),
            sandbox_mode: SandboxMode::Off,
            sandbox_explicit: false,
            sandbox_net: NetworkPolicy::Deny,
            plugin_dir: None,
            plugin_keys: Vec::new(),
            plugin_catalog: None,
            mcp_contract_path: None,
            mcp_federation_path: None,
            mcp_federation_digest: None,
            mcp_federation_member: None,
            mcp_contract_digest: None,
            mcp_work_contract_digest: None,
            mcp_assignment_path: None,
            mcp_dispatch_dir: None,
            mcp_read_approvals_path: None,
            mcp_completion_path: None,
            mcp_assignment_expected_digest: None,
            mcp_assignment_keys: Vec::new(),
            mcp_assignment_revocation_path: None,
            mcp_delegation_digest: None,
            mcp_delegation_path: None,
            mcp_input_path: None,
            mcp_response_path: None,
            mcp_token_path: None,
            mcp_agent: defaults::MCP_AGENT.into(),
            mcp_agent_only: false,
            mcp_supervise: false,
            mcp_session_binding: None,
            mcp_contract_keys: Vec::new(),
            mcp_delegation_keys: Vec::new(),
            mcp_receipt_keys: Vec::new(),
            approval_ids: Vec::new(),
            audit_anchor: env_nonempty(crate::env::AUDIT_ANCHOR).map(PathBuf::from),
            signing_key_path: None,
            signing_key_id: None,
            out_path: None,
            event_path: None,
            provider_region: defaults::PROVIDER_REGION.into(),
            provider_class: defaults::PROVIDER_CLASS.into(),
            action: None,
            resource: None,
            task_id: None,
            run_id: None,
            approve: false,
            reject: false,
            role: None,
            update_source: env_nonempty(crate::env::UPDATE_SOURCE),
            update_keys: env_nonempty(crate::env::UPDATE_KEYS)
                .map(|value| split_list(&value))
                .unwrap_or_default(),
            update_targets: Vec::new(),
            update_force: false,
            allow_insecure_local_update: false,
            update_interval_seconds: defaults::UPDATE_INTERVAL_SECONDS,
            update_cycles: 0,
            ui_port: 0,
            ui_unix_socket: None,
        }
    }

    pub fn from_args(args: &[String]) -> JResult<Self> {
        // Parse once for command discovery so --help/--version never depend on a
        // project settings file. A second pass applies CLI values after settings
        // and environment defaults.
        let mut first = Self::baseline();
        Self::parse_args(&mut first, args)?;
        if matches!(first.command.as_str(), "version" | "help") {
            first.api_base = first.api_base.trim_end_matches('/').to_string();
            return Ok(first);
        }

        let loaded = Self::load_project_settings(&first)?;
        if first.model_profile.is_some() && loaded.is_none() {
            return Err("--model-profile requires a settings file with model profiles".into());
        }

        let mut cfg = Self::baseline();
        let mut credential = CredentialBinding::default();
        if let Some((path, settings)) = &loaded {
            cfg.settings_path = Some(path.clone());
            cfg.settings_warnings = settings.warnings();
            cfg.credential_env_names = settings
                .api_key_env
                .iter()
                .chain(
                    settings
                        .models
                        .values()
                        .filter_map(|profile| profile.api_key_env.as_ref()),
                )
                .cloned()
                .collect();
            cfg.credential_env_names.sort();
            cfg.credential_env_names.dedup();
            cfg.permissions = settings.permissions()?;
            cfg.settings_permission_mode = settings.default_mode()?;
            if let Some(steps) = settings.max_steps {
                cfg.max_steps = steps;
            }

            let selected = settings.selected_profile(first.model_profile.as_deref())?;
            let profile = selected
                .as_deref()
                .map(|name| settings.profile(name))
                .transpose()?;
            // An explicit `--model-profile` wins over the top-level selector;
            // otherwise a raw top-level `model` names the model ID directly.
            let model_override = if first.model_profile.is_some() {
                None
            } else {
                settings.model_override()
            };

            if let Some(value) = profile
                .and_then(|profile| profile.protocol.as_deref())
                .or(settings.protocol.as_deref())
            {
                cfg.protocol = ModelProtocol::parse(value)
                    .ok_or_else(|| format!("unknown protocol '{value}'"))?;
                cfg.protocol_explicit = true;
            }
            cfg.api_base = profile
                .and_then(|profile| profile.api_base.clone())
                .or_else(|| settings.api_base.clone())
                .unwrap_or_else(|| cfg.api_base.clone());
            if let Some(limit) = profile
                .and_then(|profile| profile.max_output_tokens)
                .or(settings.max_output_tokens)
            {
                cfg.max_output_tokens = limit;
                cfg.output_limit_explicit = true;
            }

            // A selected profile owns its credential binding. A generic
            // JANI_API_KEY must not silently replace a key written for a
            // different provider endpoint.
            credential = CredentialBinding {
                profile_selected: selected.is_some(),
                env_name: profile
                    .and_then(|profile| profile.api_key_env.clone())
                    .or_else(|| settings.api_key_env.clone()),
                inline_key: profile
                    .and_then(|profile| {
                        profile.api_key.as_ref().map(|key| key.expose().to_string())
                    })
                    .or_else(|| {
                        settings
                            .api_key
                            .as_ref()
                            .map(|key| key.expose().to_string())
                    }),
            };

            if let Some(model) = model_override {
                cfg.model = model.to_string();
            } else if let Some(profile) = profile {
                cfg.model = profile.model.clone();
            }
            cfg.settings_profile = selected;
        }

        Self::apply_env(&mut cfg, &credential)?;
        Self::parse_args(&mut cfg, args)?;
        cfg.settings_path = loaded.as_ref().map(|(path, _)| path.clone());
        Self::finalize(&mut cfg)?;
        if !cfg.allow_write
            && cfg
                .permissions
                .as_ref()
                .is_some_and(PermissionPolicy::requests_write)
        {
            cfg.settings_warnings.push(
                "settings Write/Edit allow or ask rules and acceptEdits cannot enable editing; restart Jani with --allow-write and --write-path DIR (or JANI_WRITE_PATHS); settings and policy may still restrict writes".into(),
            );
        }
        if !cfg.revoked_keys.is_empty() {
            let roots = [
                &cfg.identity_keys,
                &cfg.policy_keys,
                &cfg.plugin_keys,
                &cfg.verifier_keys,
                &cfg.update_keys,
            ];
            let fingerprints = crate::crypto::revoked_fingerprints(
                &cfg.revoked_keys,
                roots.into_iter().flatten(),
            )?;
            cfg.revoked_keys.extend(fingerprints);
        }
        if let Some((_, settings)) = &loaded {
            cfg.model_choices = Self::model_choices(&cfg, settings);
        }
        Ok(cfg)
    }

    /// Every settings profile becomes a runtime-selectable model. A profile owns
    /// the fields it sets; unspecified fields inherit the startup value, and a
    /// profile's credential binding is resolved with the same rules as startup so
    /// a generic environment key never silently replaces another provider's key.
    fn model_choices(cfg: &Config, settings: &Settings) -> Vec<ModelChoice> {
        settings
            .models
            .iter()
            .map(|(name, profile)| {
                let api_base = profile
                    .api_base
                    .clone()
                    .or_else(|| settings.api_base.clone())
                    .unwrap_or_else(|| cfg.api_base.clone());
                let protocol = profile
                    .protocol
                    .as_deref()
                    .or(settings.protocol.as_deref())
                    .and_then(ModelProtocol::parse)
                    .unwrap_or_else(|| ModelProtocol::detect(&api_base));
                let max_output_tokens = profile
                    .max_output_tokens
                    .or(settings.max_output_tokens)
                    .unwrap_or(cfg.max_output_tokens);
                let (key, credential_origin) = resolve_credential(
                    true,
                    profile
                        .api_key_env
                        .as_deref()
                        .or(settings.api_key_env.as_deref()),
                    profile
                        .api_key
                        .as_ref()
                        .map(|key| key.expose())
                        .or_else(|| settings.api_key.as_ref().map(|key| key.expose())),
                );
                ModelChoice {
                    label: name.clone(),
                    model: profile.model.clone(),
                    api_base,
                    protocol,
                    max_output_tokens,
                    output_limit_explicit: cfg.output_limit_explicit
                        || profile.max_output_tokens.is_some()
                        || settings.max_output_tokens.is_some(),
                    profile: Some(name.clone()),
                    credential_origin,
                    key,
                }
            })
            .collect()
    }

    fn load_project_settings(cfg: &Config) -> JResult<Option<(PathBuf, Settings)>> {
        let explicit = cfg
            .settings_path
            .clone()
            .or_else(|| env_nonempty(crate::env::SETTINGS).map(PathBuf::from));
        Self::resolve_settings(&cfg.root, explicit, Self::user_settings_path())
    }

    fn resolve_settings(
        root: &Path,
        explicit: Option<PathBuf>,
        user: Option<PathBuf>,
    ) -> JResult<Option<(PathBuf, Settings)>> {
        if let Some(path) = explicit {
            let path = if path.is_relative() {
                root.join(path)
            } else {
                path
            };
            if !path.exists() {
                return Err(format!("settings file not found: {}", path.display()));
            }
            let settings = Settings::load(&path)?;
            return Ok(Some((path, settings)));
        }
        let root = if root.is_relative() {
            env::current_dir()
                .map_err(|error| error.to_string())?
                .join(root)
        } else {
            root.to_path_buf()
        };
        let user = user.map(|path| {
            if path.is_relative() {
                env::current_dir()
                    .unwrap_or_else(|_| root.clone())
                    .join(path)
            } else {
                path
            }
        });
        let project = root
            .join(defaults::STATE_DIR_NAME)
            .join(defaults::SETTINGS_FILE_NAME);
        if project.exists() {
            let settings = Settings::load(&project)?;
            let is_user_file = user.as_ref() == Some(&project);
            let routing = settings.credential_routing_fields();
            if !is_user_file && !routing.is_empty() {
                return Err(format!(
                    "{} sets {}; a worktree settings file may not choose the API endpoint or key variable. Move these fields to your user settings, or pass --settings {} (or set {}) to use this file deliberately",
                    project.display(),
                    routing.join(", "),
                    project.display(),
                    crate::env::SETTINGS,
                ));
            }
            return Ok(Some((project, settings)));
        }
        if let Some(path) = user.filter(|path| path.exists()) {
            let settings = Settings::load(&path)?;
            return Ok(Some((path, settings)));
        }
        Ok(None)
    }

    /// Data governance cannot inspect a picture, so governed runs take none.
    fn check_images(cfg: &Config) -> JResult<()> {
        if !cfg.images.is_empty() {
            if !matches!(cfg.command.as_str(), "run" | "repl") {
                return Err("--image goes with run or repl".into());
            }
            if cfg.vision == Some(false) {
                return Err("--image cannot be used when images are turned off".into());
            }
            if cfg.images.len() > MAX_ATTACHED_IMAGES {
                return Err(format!("at most {MAX_ATTACHED_IMAGES} --image files"));
            }
        }
        if cfg.governed() && (!cfg.images.is_empty() || cfg.vision == Some(true)) {
            return Err("IMAGES_NOT_AVAILABLE_UNDER_GOVERNANCE: data governance cannot inspect pictures, so enterprise and signed runs send none".into());
        }
        Ok(())
    }

    /// Load the MCP server list for the commands that run an agent. The default
    /// file sits beside the user settings; a run under signed authority uses
    /// only a file named explicitly, and enterprise and restricted MCP runs use
    /// none (they have their own signed gateway).
    fn resolve_mcp_servers(cfg: &mut Config, user: Option<PathBuf>) -> JResult<()> {
        let listing = cfg.command == "mcp" && cfg.sub.as_deref() == Some("servers");
        // Deliver can use an explicitly configured MCP service; do not
        // silently enable default local servers for unattended deliveries.
        let explicit_delivery = cfg.command == "deliver" && cfg.mcp_config.is_some();
        if !listing
            && !explicit_delivery
            && !matches!(
                cfg.command.as_str(),
                "run" | "resume" | "repl" | "ui" | "doctor"
            )
        {
            return Ok(());
        }
        if cfg.mcp_disabled {
            return Ok(());
        }
        let restricted = cfg.mode == RuntimeMode::Enterprise
            || cfg.mcp_agent_only
            || cfg.mcp_contract_path.is_some()
            || cfg.mcp_federation_path.is_some();
        let path = match cfg.mcp_config.as_ref() {
            Some(path) => {
                if restricted {
                    return Err("MCP_SERVERS_NOT_AVAILABLE: enterprise and signed MCP runs use the signed MCP gateway, not --mcp-config".into());
                }
                path.clone()
            }
            None => {
                let beside = user.and_then(|path| {
                    path.parent()
                        .map(|dir| dir.join(crate::mcp_servers::FILE_NAME))
                });
                match beside {
                    Some(path) if !restricted && !cfg.governed() && path.is_file() => path,
                    _ => return Ok(()),
                }
            }
        };
        let real = path
            .canonicalize()
            .map_err(|e| format!("MCP configuration {}: {e}", path.display()))?;
        if let Ok(inside) = real.strip_prefix(&cfg.root) {
            // Jani's own tools cannot write under `.jani`.
            if !inside.components().any(|part| part.as_os_str() == ".jani") {
                return Err(format!(
                    "MCP configuration {} is inside the worktree, where the agent could change which programs run; keep it elsewhere",
                    path.display()
                ));
            }
        }
        cfg.mcp_servers = crate::mcp_servers::load(&real)?;
        cfg.mcp_config = Some(real);
        Ok(())
    }

    /// Where a local MCP server starts unless it asks for the worktree.
    pub fn mcp_config_directory(&self) -> Option<PathBuf> {
        self.mcp_config.as_ref()?.parent().map(Path::to_path_buf)
    }

    fn user_settings_path() -> Option<PathBuf> {
        if let Some(path) = env_nonempty(crate::env::USER_SETTINGS).map(PathBuf::from) {
            return Some(path);
        }
        Some(
            home_dir()?
                .join(defaults::STATE_DIR_NAME)
                .join(defaults::SETTINGS_FILE_NAME),
        )
    }

    fn apply_env(cfg: &mut Config, credential: &CredentialBinding) -> JResult<()> {
        if let Some(value) =
            env_nonempty(crate::env::MODEL).or_else(|| env_nonempty(crate::env::OPENAI_MODEL))
        {
            cfg.model = value;
        }
        if let Some(value) = env_nonempty(crate::env::API_BASE) {
            cfg.api_base = value;
        }
        if let Some(value) = env_nonempty(crate::env::PROTOCOL) {
            cfg.protocol = ModelProtocol::parse(&value)
                .ok_or_else(|| format!("unknown {}: {value}", crate::env::PROTOCOL))?;
            cfg.protocol_explicit = true;
        }
        if let Some(value) = env_nonempty(crate::env::CONTEXT_TOKENS) {
            cfg.context_tokens = parse_context_tokens(crate::env::CONTEXT_TOKENS, &value)?;
        }
        if let Some(value) = env_nonempty(crate::env::MAX_OUTPUT_TOKENS) {
            cfg.output_limit_explicit = true;
            cfg.max_output_tokens = value.parse().map_err(|_| {
                format!(
                    "{} must be a positive integer",
                    crate::env::MAX_OUTPUT_TOKENS
                )
            })?;
            if !(1..=crate::settings::MAX_OUTPUT_TOKENS).contains(&cfg.max_output_tokens) {
                return Err(format!(
                    "{} must be 1..{}",
                    crate::env::MAX_OUTPUT_TOKENS,
                    crate::settings::MAX_OUTPUT_TOKENS
                ));
            }
        }

        let (key, source) = resolve_credential(
            credential.profile_selected,
            credential.env_name.as_deref(),
            credential.inline_key.as_deref(),
        );
        cfg.api_key = key;
        cfg.credential_origin = source;

        cfg.mode = match env_nonempty(crate::env::MODE) {
            Some(value) => RuntimeMode::parse(&value)
                .ok_or_else(|| format!("unknown {}: {value}", crate::env::MODE))?,
            None => RuntimeMode::LocalUnmanaged,
        };
        cfg.tenant = env_nonempty(crate::env::TENANT).unwrap_or_else(|| defaults::TENANT.into());
        cfg.principal =
            env_nonempty(crate::env::PRINCIPAL).unwrap_or_else(|| defaults::PRINCIPAL.into());
        cfg.purpose = env_nonempty(crate::env::PURPOSE).unwrap_or_else(|| defaults::PURPOSE.into());
        cfg.policy_path = env_nonempty(crate::env::POLICY).map(PathBuf::from);
        cfg.policy_keys = env_nonempty(crate::env::POLICY_KEYS)
            .map(|v| split_list(&v))
            .unwrap_or_default();
        cfg.identity_keys = env_nonempty(crate::env::IDENTITY_KEYS)
            .map(|v| split_list(&v))
            .unwrap_or_default();
        cfg.revoked_keys = env_nonempty(crate::env::REVOKED_KEYS)
            .map(|v| split_list(&v))
            .unwrap_or_default();
        cfg.identity_path = env_nonempty(crate::env::IDENTITY).map(PathBuf::from);
        cfg.mcp_config = env_nonempty(crate::env::MCP_CONFIG).map(PathBuf::from);
        if let Some(value) = env_nonempty(crate::env::VISION) {
            cfg.vision = Some(match value.to_ascii_lowercase().as_str() {
                "on" | "1" | "true" => true,
                "off" | "0" | "false" => false,
                _ => return Err(format!("{} must be on or off", crate::env::VISION)),
            });
        }
        if let Some(hosts) = env_nonempty(crate::env::ALLOW_FETCH) {
            for host in split_list(&hosts) {
                cfg.allow_fetch.push(crate::web::AllowedHost::parse(&host)?);
            }
        }
        cfg.contract_path = env_nonempty(crate::env::CONTRACT).map(PathBuf::from);
        cfg.state_dir = env_nonempty(crate::env::STATE_DIR)
            .map(PathBuf::from)
            .unwrap_or_else(|| cfg.root.join(defaults::STATE_DIR_NAME));
        let sandbox_env = env_nonempty(crate::env::SANDBOX);
        cfg.sandbox_explicit = sandbox_env.is_some();
        cfg.sandbox_mode = match sandbox_env {
            Some(value) => SandboxMode::parse(&value)
                .ok_or_else(|| format!("unknown {}: {value}", crate::env::SANDBOX))?,
            None => SandboxMode::Off,
        };
        cfg.sandbox_net = match env_nonempty(crate::env::SANDBOX_NET) {
            Some(value) => NetworkPolicy::parse(&value)
                .ok_or_else(|| format!("unknown {}: {value}", crate::env::SANDBOX_NET))?,
            None => NetworkPolicy::Deny,
        };
        cfg.plugin_dir = env_nonempty(crate::env::PLUGIN_DIR).map(PathBuf::from);
        cfg.plugin_keys = env_nonempty(crate::env::PLUGIN_KEYS)
            .map(|v| split_list(&v))
            .unwrap_or_default();
        cfg.plugin_catalog = env_nonempty(crate::env::PLUGIN_CATALOG);
        cfg.provider_region = env_nonempty(crate::env::PROVIDER_REGION)
            .unwrap_or_else(|| defaults::PROVIDER_REGION.into());
        cfg.provider_class = env_nonempty(crate::env::PROVIDER_CLASS)
            .unwrap_or_else(|| defaults::PROVIDER_CLASS.into());
        if let Some(paths) = env_nonempty(crate::env::WRITE_PATHS) {
            cfg.write_paths = split_list(&paths).into_iter().map(PathBuf::from).collect();
            cfg.write_path_origins.extend(
                cfg.write_paths
                    .iter()
                    .cloned()
                    .map(|p| (p, crate::env::WRITE_PATHS)),
            );
        }
        if let Some(programs) = env_nonempty(crate::env::EXEC_PROGRAMS) {
            cfg.exec_programs = split_list(&programs);
        }
        if let Some(value) = env_nonempty(crate::env::PERMISSION_MODE) {
            // The environment is not a command-line acknowledgement, so
            // bypassPermissions is refused here.
            cfg.settings_permission_mode = Some(
                Mode::parse(&value).map_err(|e| format!("{}: {e}", crate::env::PERMISSION_MODE))?,
            );
        }
        Ok(())
    }

    fn parse_args(cfg: &mut Config, args: &[String]) -> JResult<()> {
        let mut i = 0;
        let mut command_seen = false;
        while i < args.len() {
            let a = args[i].as_str();
            // Once a command is selected, bare words belong to it: an operation such as
            // `jani native simulator run` must not be re-parsed as the top-level `run`.
            if command_seen && !a.starts_with('-') {
                cfg.positional.push(a.to_string());
                i += 1;
                continue;
            }
            match a {
                "--version" | "version" => {
                    cfg.command = "version".into();
                    command_seen = true;
                }
                "--help" | "-h" | "help" => {
                    cfg.command = "help".into();
                    command_seen = true;
                }
                "doctor" => {
                    cfg.command = "doctor".into();
                    command_seen = true;
                }
                "skills" => {
                    cfg.command = "skills".into();
                    command_seen = true;
                }
                "run" => {
                    cfg.command = "run".into();
                    command_seen = true;
                    if let Some(next) = args.get(i + 1) {
                        if !next.starts_with("--") {
                            cfg.prompt = Some(take_value(args, &mut i, "run")?);
                        }
                    }
                }
                "--print" => {
                    cfg.command = "run".into();
                    command_seen = true;
                    let value = take_value(args, &mut i, a)?;
                    if value.starts_with("--") {
                        return Err("--print requires a prompt, not an option".into());
                    }
                    cfg.prompt = Some(value);
                }
                "repl" => {
                    cfg.command = "repl".into();
                    command_seen = true;
                }
                "sandbox" | "plugins" | "policy" | "audit" | "recovery" | "approvals"
                | "budget" | "identity" | "contract" | "agent" | "alerts" | "wake" | "mirror"
                | "mcp" | "native" | "lab" | "update" | "ui" | "exec" | "eval" | "memory"
                | "undo" | "work" | "resume" | "verify" | "dispatch" => {
                    cfg.command = a.into();
                    command_seen = true;
                    if let Some(next) = args.get(i + 1) {
                        if !next.starts_with('-') {
                            cfg.sub = Some(take_value(args, &mut i, a)?);
                        }
                    }
                }
                "inspect" | "evidence" | "deliver" => {
                    cfg.command = a.into();
                    command_seen = true;
                    if let Some(next) = args.get(i + 1) {
                        if !next.starts_with('-') {
                            cfg.positional.push(take_value(args, &mut i, a)?);
                        }
                    }
                }
                "--mode" => {
                    let value = take_value(args, &mut i, a)?;
                    cfg.mode = RuntimeMode::parse(&value)
                        .ok_or_else(|| format!("unknown mode: {value}"))?;
                }
                "--tenant" => cfg.tenant = take_value(args, &mut i, a)?,
                "--principal" => cfg.principal = take_value(args, &mut i, a)?,
                "--purpose" => cfg.purpose = take_value(args, &mut i, a)?,
                "--contract" => {
                    cfg.contract_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--policy" => cfg.policy_path = Some(PathBuf::from(take_value(args, &mut i, a)?)),
                "--policy-key" => cfg.policy_keys.push(take_value(args, &mut i, a)?),
                "--identity-key" => cfg.identity_keys.push(take_value(args, &mut i, a)?),
                "--revoked-key" => cfg.revoked_keys.push(take_value(args, &mut i, a)?),
                "--verifier-key" => cfg.verifier_keys.push(take_value(args, &mut i, a)?),
                "--signing-key" => {
                    cfg.signing_key_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--key-id" => cfg.signing_key_id = Some(take_value(args, &mut i, a)?),
                "--out" => cfg.out_path = Some(PathBuf::from(take_value(args, &mut i, a)?)),
                "--event" => cfg.event_path = Some(PathBuf::from(take_value(args, &mut i, a)?)),
                "--lab-key" => cfg.lab_keys.push(take_value(args, &mut i, a)?),
                "--identity" => {
                    cfg.identity_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--state-dir" => cfg.state_dir = PathBuf::from(take_value(args, &mut i, a)?),
                "--sandbox" => {
                    let value = take_value(args, &mut i, a)?;
                    cfg.sandbox_mode = SandboxMode::parse(&value)
                        .ok_or_else(|| format!("unknown sandbox: {value}"))?;
                    cfg.sandbox_explicit = true;
                }
                "--sandbox-net" => {
                    let value = take_value(args, &mut i, a)?;
                    cfg.sandbox_net = NetworkPolicy::parse(&value)
                        .ok_or_else(|| format!("unknown network policy: {value}"))?;
                }
                "--plugin-dir" => {
                    cfg.plugin_dir = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--plugin-key" => cfg.plugin_keys.push(take_value(args, &mut i, a)?),
                "--plugin-catalog" => cfg.plugin_catalog = Some(take_value(args, &mut i, a)?),
                "--mcp-federation" => {
                    cfg.mcp_federation_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-federation-digest" => {
                    cfg.mcp_federation_digest = Some(take_value(args, &mut i, a)?)
                }
                "--mcp-contract" => {
                    cfg.mcp_contract_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-completion-certificate" => {
                    cfg.mcp_completion_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-read-approvals" => {
                    cfg.mcp_read_approvals_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-dispatch-dir" => {
                    cfg.mcp_dispatch_dir = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-assignment" => {
                    cfg.mcp_assignment_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-assignment-key" => {
                    cfg.mcp_assignment_keys.push(take_value(args, &mut i, a)?)
                }
                "--mcp-assignment-revocation" => {
                    cfg.mcp_assignment_revocation_path =
                        Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-work-contract-digest" => {
                    cfg.mcp_work_contract_digest = Some(take_value(args, &mut i, a)?)
                }
                "--mcp-contract-digest" => {
                    cfg.mcp_contract_digest = Some(take_value(args, &mut i, a)?)
                }
                "--mcp-delegation-digest" => {
                    cfg.mcp_delegation_digest = Some(take_value(args, &mut i, a)?)
                }
                "--mcp-delegation" => {
                    cfg.mcp_delegation_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-arguments" => {
                    cfg.mcp_input_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-response" => {
                    cfg.mcp_response_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-token-file" => {
                    cfg.mcp_token_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--mcp-agent" => cfg.mcp_agent = take_value(args, &mut i, a)?,
                "--mcp-agent-only" => cfg.mcp_agent_only = true,
                "--mcp-supervise" => cfg.mcp_supervise = true,
                "--mcp-contract-key" => cfg.mcp_contract_keys.push(take_value(args, &mut i, a)?),
                "--mcp-delegation-key" => {
                    cfg.mcp_delegation_keys.push(take_value(args, &mut i, a)?)
                }
                "--mcp-receipt-key" => cfg.mcp_receipt_keys.push(take_value(args, &mut i, a)?),
                "--approval" => cfg.approval_ids.push(take_value(args, &mut i, a)?),
                "--audit-anchor" => {
                    cfg.audit_anchor = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--provider-region" => cfg.provider_region = take_value(args, &mut i, a)?,
                "--provider-class" => cfg.provider_class = take_value(args, &mut i, a)?,
                "--model" => cfg.model = take_value(args, &mut i, a)?,
                "--api-base" => cfg.api_base = take_value(args, &mut i, a)?,
                "--protocol" => {
                    let value = take_value(args, &mut i, a)?;
                    cfg.protocol = ModelProtocol::parse(&value)
                        .ok_or_else(|| format!("unknown protocol: {value}"))?;
                    cfg.protocol_explicit = true;
                }
                "--max-output-tokens" => {
                    cfg.output_limit_explicit = true;
                    cfg.max_output_tokens = take_value(args, &mut i, a)?.parse().map_err(|_| {
                        "--max-output-tokens must be a positive integer".to_string()
                    })?;
                    if !(1..=crate::settings::MAX_OUTPUT_TOKENS).contains(&cfg.max_output_tokens) {
                        return Err(format!(
                            "--max-output-tokens must be 1..{}",
                            crate::settings::MAX_OUTPUT_TOKENS
                        ));
                    }
                }
                "--settings" => {
                    cfg.settings_path = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--model-profile" => cfg.model_profile = Some(take_value(args, &mut i, a)?),
                "--repo" => cfg.root = PathBuf::from(take_value(args, &mut i, a)?),
                "--context-tokens" => {
                    cfg.context_tokens =
                        parse_context_tokens("--context-tokens", &take_value(args, &mut i, a)?)?;
                }
                "--max-steps" => {
                    cfg.max_steps = take_value(args, &mut i, a)?
                        .parse()
                        .map_err(|_| "--max-steps must be a positive integer".to_string())?;
                    if !(1..=crate::settings::MAX_STEPS).contains(&cfg.max_steps) {
                        return Err(format!(
                            "--max-steps must be 1..{}",
                            crate::settings::MAX_STEPS
                        ));
                    }
                }
                "--allow-write" => cfg.allow_write = true,
                "--permission-mode" => {
                    let value = take_value(args, &mut i, a)?;
                    cfg.cli_permission_mode = Some(Mode::parse_any(&value)?);
                }
                "--dangerously-bypass-permissions" => cfg.bypass_flag = true,
                "--allow-exec" => {
                    cfg.allow_exec = true;
                    if cfg.exec_mode == ExecMode::Off {
                        cfg.exec_mode = ExecMode::Allowlist;
                    }
                }
                "--accept" => cfg.accept.push(take_value(args, &mut i, a)?),
                "--repair-rounds" => {
                    cfg.repair_rounds = take_value(args, &mut i, a)?
                        .parse()
                        .map_err(|_| "--repair-rounds must be 0..10".to_string())?;
                    if cfg.repair_rounds > 10 {
                        return Err("--repair-rounds must be 0..10".into());
                    }
                    cfg.repair_rounds_explicit = true;
                }
                "--branch" => cfg.branch = Some(take_value(args, &mut i, a)?),
                "--no-project-instructions" => cfg.project_instructions = false,
                "--mcp-config" => {
                    cfg.mcp_config = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--no-mcp-servers" => cfg.mcp_disabled = true,
                "--image" => cfg.images.push(PathBuf::from(take_value(args, &mut i, a)?)),
                "--vision" => cfg.vision = Some(true),
                "--no-vision" => cfg.vision = Some(false),
                "--web-search" => cfg.web_search = true,
                "--allow-fetch" => {
                    let host = take_value(args, &mut i, a)?;
                    cfg.allow_fetch.push(crate::web::AllowedHost::parse(&host)?);
                }
                "--no-worktree" => cfg.no_worktree = true,
                "--no-commit" => cfg.no_commit = true,
                "--push" => cfg.push_remote = Some(take_value(args, &mut i, a)?),
                "--pr" => cfg.open_pr = true,
                "--repeat" => {
                    cfg.repeat = take_value(args, &mut i, a)?
                        .parse()
                        .map_err(|_| "--repeat must be 1..20".to_string())?;
                    if !(1..=20).contains(&cfg.repeat) {
                        return Err("--repeat must be 1..20".into());
                    }
                }
                "--watch" => cfg.watch = true,
                "--once" => cfg.once = true,
                "--only" => cfg.only = Some(take_value(args, &mut i, a)?),
                "--exec" => {
                    let value = take_value(args, &mut i, a)?;
                    cfg.exec_mode = ExecMode::parse(&value)
                        .ok_or_else(|| "--exec must be off, allowlist or smart".to_string())?;
                    cfg.allow_exec = cfg.exec_mode != ExecMode::Off;
                }
                // `jani exec allow -- cargo build --release`: everything after `--` is the command.
                "--" if matches!(cfg.command.as_str(), "exec" | "sandbox") => {
                    cfg.positional.extend(args[i + 1..].iter().cloned());
                    break;
                }
                "--write-path" => {
                    let path = PathBuf::from(take_value(args, &mut i, a)?);
                    cfg.write_path_origins.push((path.clone(), "--write-path"));
                    cfg.write_paths.push(path);
                }
                "--exec-program" => cfg.exec_programs.push(take_value(args, &mut i, a)?),
                "--action" => cfg.action = Some(take_value(args, &mut i, a)?),
                "--resource" => cfg.resource = Some(take_value(args, &mut i, a)?),
                "--run" => cfg.run_id = Some(take_value(args, &mut i, a)?),
                "--task" => cfg.task_id = Some(take_value(args, &mut i, a)?),
                "--approve" => cfg.approve = true,
                "--reject" => cfg.reject = true,
                "--role" => cfg.role = Some(take_value(args, &mut i, a)?),
                "--source" => cfg.update_source = Some(take_value(args, &mut i, a)?),
                "--update-key" => cfg.update_keys.push(take_value(args, &mut i, a)?),
                "--to" => cfg
                    .update_targets
                    .push(PathBuf::from(take_value(args, &mut i, a)?)),
                "--force" => cfg.update_force = true,
                "--allow-insecure-local-update" => cfg.allow_insecure_local_update = true,
                "--interval" => {
                    cfg.update_interval_seconds = take_value(args, &mut i, a)?
                        .parse()
                        .map_err(|_| "--interval must be a positive integer".to_string())?;
                    if !(1..=MAX_UPDATE_INTERVAL_SECONDS).contains(&cfg.update_interval_seconds) {
                        return Err(format!(
                            "--interval must be 1..{MAX_UPDATE_INTERVAL_SECONDS}"
                        ));
                    }
                }
                "--unix-socket" => {
                    cfg.ui_unix_socket = Some(PathBuf::from(take_value(args, &mut i, a)?))
                }
                "--port" => {
                    cfg.ui_port = take_value(args, &mut i, a)?
                        .parse()
                        .map_err(|_| "--port must be 0..65535".to_string())?;
                }
                "--cycles" => {
                    cfg.update_cycles = take_value(args, &mut i, a)?
                        .parse()
                        .map_err(|_| "--cycles must be a non-negative integer".to_string())?;
                    if cfg.update_cycles > MAX_UPDATE_CYCLES {
                        return Err(format!("--cycles must be 0..{MAX_UPDATE_CYCLES}"));
                    }
                }
                other if other.starts_with('-') => {
                    return Err(format!("unknown option: {other}"));
                }
                other => cfg.positional.push(other.to_string()),
            }
            i += 1;
        }

        if !command_seen && !cfg.positional.is_empty() {
            return Err(format!("unknown command: {}", cfg.positional[0]));
        }
        Ok(())
    }

    pub const WRITE_DISABLED_MESSAGE: &'static str =
        "file editing is not enabled; restart Jani with --allow-write and --write-path DIR (or JANI_WRITE_PATHS); settings and policy may still restrict writes";

    pub fn write_scope_denial(&self, path: &str) -> String {
        let scopes = self
            .write_paths
            .iter()
            .map(|p| format!("{p:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let scopes = if scopes.is_empty() { "none" } else { &scopes };
        format!("resource is outside the operator-approved write scope (--write-path): {path:?}; configured scopes: {scopes}; choose a path within scope or ask the operator to restart Jani with an explicit grant")
    }

    /// True for enterprise mode and any run bound to a signed policy, identity,
    /// work contract or MCP contract. Such a run's authority comes from signed
    /// files, so nothing a person does in the workspace may widen it.
    pub fn governed(&self) -> bool {
        self.mode == RuntimeMode::Enterprise
            || self.policy_path.is_some()
            || self.identity_path.is_some()
            || self.contract_path.is_some()
            || self.mcp_contract_path.is_some()
            || self.mcp_federation_path.is_some()
            || self.mcp_agent_only
    }

    fn finalize(cfg: &mut Config) -> JResult<()> {
        cfg.root = cfg
            .root
            .canonicalize()
            .map_err(|e| format!("invalid worktree {}: {e}", cfg.root.display()))?;
        if !cfg.root.is_dir() {
            return Err("--repo is not a directory".into());
        }
        if cfg.state_dir.is_relative() {
            cfg.state_dir = cfg.root.join(&cfg.state_dir);
        }
        if cfg.plugin_catalog.is_some() {
            if cfg.plugin_keys.is_empty() {
                return Err("--plugin-catalog needs at least one --plugin-key: a catalog is only as trusted as the publishers you name".into());
            }
            // Installed plugins land in a folder Jani owns unless the operator chose one.
            if cfg.plugin_dir.is_none() {
                cfg.plugin_dir = Some(cfg.state_dir.join("plugins"));
            }
        }
        if cfg.command == "run" && cfg.prompt.as_ref().is_none_or(|p| p.trim().is_empty()) {
            return Err("run requires a non-empty prompt".into());
        }
        if cfg.command == "repl" && cfg.run_id.is_some() {
            return Err("--run is not supported with repl; each turn gets its own run id".into());
        }
        if cfg.command == "repl" && !cfg.positional.is_empty() {
            return Err("repl takes no prompt argument; submit prompts inside the session".into());
        }
        if cfg.mcp_supervise
            && (!cfg.mcp_agent_only
                || !matches!(cfg.command.as_str(), "run" | "resume")
                || cfg.run_id.is_some()
                || !cfg.positional.is_empty()
                || cfg.sub.is_some())
        {
            return Err(
                "MCP_SUPERVISOR_REQUIRES_RESTRICTED_RUN_OR_RESUME_WITH_EXPLICIT_TASK".into(),
            );
        }
        let dispatch_mcp = cfg.command == "mcp"
            && matches!(
                cfg.sub.as_deref(),
                Some("dispatch-enqueue" | "dispatch-once" | "dispatch-watch" | "dispatch-status")
            );
        if dispatch_mcp != cfg.mcp_dispatch_dir.is_some() {
            return Err("MCP_DISPATCH_PROFILE_DIRECTORY_REQUIRED_OR_UNEXPECTED".into());
        }
        if dispatch_mcp
            && (cfg.mcp_assignment_path.is_some()
                || cfg.mcp_agent_only
                || cfg.allow_write
                || cfg.allow_exec
                || cfg.task_id.is_some())
        {
            return Err("MCP_DISPATCH_CONTROLLER_SCOPE_INVALID".into());
        }
        let revoke_assignment =
            cfg.command == "mcp" && cfg.sub.as_deref() == Some("assignment-revoke");
        let certify = cfg.command == "mcp" && cfg.sub.as_deref() == Some("certify");
        let certification_context =
            cfg.command == "mcp" && cfg.sub.as_deref() == Some("certification-context");
        if cfg.mcp_completion_path.is_some() != certify
            || ((certify || certification_context)
                && (cfg.mcp_assignment_path.is_none() || cfg.verifier_keys.is_empty()))
        {
            return Err("MCP_COMPLETION_PROFILE_INVALID".into());
        }
        if cfg.mcp_read_approvals_path.is_some()
            && (cfg.mcp_assignment_path.is_none() || revoke_assignment)
        {
            return Err("MCP_READ_APPROVAL_REQUIRES_ASSIGNMENT".into());
        }
        if cfg.command == "mcp"
            && cfg.sub.as_deref() == Some("approval-context")
            && cfg.mcp_assignment_path.is_none()
        {
            return Err("MCP_READ_APPROVAL_REQUIRES_ASSIGNMENT".into());
        }
        let has_assignment_options = cfg.mcp_assignment_path.is_some()
            || !cfg.mcp_assignment_keys.is_empty()
            || cfg.mcp_assignment_revocation_path.is_some()
            || revoke_assignment;
        let assignment_profile_invalid = cfg.mcp_assignment_path.is_none()
            || cfg.mcp_assignment_keys.is_empty()
            || cfg.mcp_assignment_revocation_path.is_some() != revoke_assignment
            || (!revoke_assignment
                && (cfg.mcp_work_contract_digest.is_none()
                    || !(cfg.mcp_agent_only
                        || (cfg.command == "mcp"
                            && matches!(
                                cfg.sub.as_deref(),
                                Some(
                                    "federation-verify"
                                        | "discover-agent"
                                        | "recovery-status"
                                        | "work-verify"
                                        | "approval-context"
                                        | "certification-context"
                                        | "certify"
                                )
                            )))));
        if has_assignment_options && assignment_profile_invalid {
            return Err("MCP_ASSIGNMENT_PROFILE_INVALID".into());
        }
        if cfg.mcp_assignment_path.is_some()
            && cfg.command == "resume"
            && (cfg.prompt.is_some() || !cfg.positional.is_empty())
        {
            return Err("MCP_ASSIGNMENT_RESUME_PROMPT_DENIED".into());
        }
        if cfg.mcp_work_contract_digest.is_some()
            && !(cfg.mcp_agent_only
                || (cfg.command == "mcp"
                    && matches!(
                        cfg.sub.as_deref(),
                        Some(
                            "federation-verify"
                                | "discover-agent"
                                | "recovery-status"
                                | "work-verify"
                                | "approval-context"
                                | "certification-context"
                                | "certify"
                        )
                    )))
        {
            return Err("MCP_WORK_CONTRACT_REQUIRES_RESTRICTED_PROFILE".into());
        }
        let federation = cfg.mcp_federation_path.is_some();
        let federation_inspect = cfg.command == "mcp"
            && matches!(
                cfg.sub.as_deref(),
                Some(
                    "federation-verify"
                        | "recovery-status"
                        | "work-verify"
                        | "approval-context"
                        | "certification-context"
                        | "certify"
                )
            );
        if federation != cfg.mcp_federation_digest.is_some()
            || (cfg.command == "mcp"
                && cfg.sub.as_deref() == Some("federation-verify")
                && !federation)
        {
            return Err("MCP_FEDERATION_PIN_REQUIRED".into());
        }
        if federation
            && (!(cfg.mcp_agent_only || federation_inspect)
                || cfg.contract_path.is_some() != cfg.mcp_work_contract_digest.is_some()
                || cfg.task_id.is_none()
                || cfg.identity_path.is_none()
                || cfg.policy_path.is_none()
                || cfg.mcp_contract_path.is_some()
                || cfg.mcp_delegation_path.is_some()
                || cfg.mcp_token_path.is_some()
                || cfg.mcp_contract_digest.is_some()
                || cfg.mcp_delegation_digest.is_some()
                || !cfg.mcp_contract_keys.is_empty()
                || !cfg.mcp_delegation_keys.is_empty()
                || !cfg.mcp_receipt_keys.is_empty()
                || cfg.allow_write
                || cfg.allow_exec)
        {
            return Err("MCP_FEDERATION_PROFILE_INVALID".into());
        }
        if cfg.mcp_agent_only
            && (!matches!(cfg.command.as_str(), "run" | "resume")
                || cfg.contract_path.is_some() != cfg.mcp_work_contract_digest.is_some()
                || cfg.task_id.is_none()
                || cfg.identity_path.is_none()
                || cfg.policy_path.is_none()
                || (!federation
                    && (cfg.mcp_contract_path.is_none() || cfg.mcp_delegation_path.is_none()))
                || cfg.allow_write
                || cfg.allow_exec
                || !cfg.allow_fetch.is_empty())
        {
            return Err("MCP_AGENT_ONLY requires run or resume, explicit task, identity, policy, MCP contract and delegation; no local write/exec/fetch; enterprise work contract requires explicit digest pin".into());
        }
        for p in &cfg.write_paths {
            validate_relative(p)?;
        }
        cfg.write_paths.dedup();
        for program in &cfg.exec_programs {
            if !matches!(
                program.as_str(),
                "pytest" | "python" | "python3" | "node" | "go" | "dotnet" | "npm"
            ) {
                return Err(format!("unsupported opt-in test runner {program}"));
            }
        }
        cfg.allow_fetch.dedup();
        if cfg.web_search && cfg.governed() {
            return Err("--web-search is available only in local unmanaged sessions".into());
        }
        if cfg.allow_fetch.len() > crate::web::MAX_ALLOWED_HOSTS {
            return Err(format!(
                "at most {} --allow-fetch hosts",
                crate::web::MAX_ALLOWED_HOSTS
            ));
        }
        Self::check_images(cfg)?;
        Self::resolve_mcp_servers(cfg, Self::user_settings_path())?;
        Self::resolve_permission_mode(cfg)?;
        if cfg.allow_write && cfg.write_paths.is_empty() {
            return Err("--allow-write requires --write-path or JANI_WRITE_PATHS; no implicit full-repository editing".into());
        }
        validate_api_base(&cfg.api_base)?;
        cfg.api_base = cfg.api_base.trim_end_matches('/').to_string();
        if !cfg.protocol_explicit {
            cfg.protocol = ModelProtocol::detect(&cfg.api_base);
        }

        if cfg.mode == RuntimeMode::Enterprise {
            if cfg.policy_path.is_none() {
                return Err("enterprise mode requires a signed --policy bundle".into());
            }
            if cfg.policy_keys.is_empty() {
                return Err("enterprise mode requires --policy-key trust roots".into());
            }
            if cfg.sandbox_net != NetworkPolicy::Deny {
                return Err("enterprise mode cannot weaken network policy from the CLI".into());
            }
            if matches!(cfg.command.as_str(), "run" | "repl" | "ui") && cfg.identity_path.is_none()
            {
                return Err("enterprise runs require a signed --identity assertion".into());
            }
            if cfg.contract_path.is_none()
                && matches!(
                    cfg.command.as_str(),
                    "run" | "resume" | "repl" | "ui" | "dispatch"
                )
            {
                return Err(
                    "enterprise runs require --contract for a bounded work contract".into(),
                );
            }
            if cfg.sandbox_mode == SandboxMode::Off {
                // Reads remain available; the broker refuses code execution without isolation.
            }
        } else if cfg.sandbox_mode == SandboxMode::Off {
            cfg.sandbox_mode = SandboxMode::Off;
        }
        if cfg.command == "run" && cfg.mode == RuntimeMode::LocalUnmanaged {
            // Local runs keep the pre-runtime defaults; sandbox is opt-in.
        }

        Ok(())
    }

    pub fn is_enterprise(&self) -> bool {
        self.mode == RuntimeMode::Enterprise
    }

    /// Decide the startup permission mode and whether Bypass may ever be selected.
    ///
    /// Order: `--permission-mode`, then `JANI_PERMISSION_MODE` / settings
    /// `permissions.defaultMode`, then the built-in default (Manual in the
    /// interactive `repl` and `ui`, otherwise Edit automatically so scripted
    /// runs behave as they did before modes existed).
    fn resolve_permission_mode(cfg: &mut Config) -> JResult<()> {
        if cfg.bypass_flag && cfg.governed() {
            return Err("--dangerously-bypass-permissions is refused in enterprise mode and with a signed policy, identity, work contract or MCP contract: governed runs never bypass authority".into());
        }
        if cfg.cli_permission_mode == Some(Mode::Bypass) && !cfg.bypass_flag {
            return Err("--permission-mode bypassPermissions also requires --dangerously-bypass-permissions".into());
        }
        let interactive = matches!(cfg.command.as_str(), "repl" | "ui");
        let initial = cfg
            .cli_permission_mode
            .or(cfg.settings_permission_mode)
            .unwrap_or(if cfg.bypass_flag {
                Mode::Bypass
            } else if interactive {
                Mode::Manual
            } else {
                Mode::AcceptEdits
            });
        cfg.permission_mode = Arc::new(ModeCell::new(initial, cfg.bypass_flag));
        Ok(())
    }

    /// The permission mode right now.
    pub fn live_mode(&self) -> Mode {
        self.permission_mode.get()
    }

    /// True while the operator-granted write ceiling (or Bypass) allows edits.
    pub fn writes_enabled(&self) -> bool {
        self.allow_write || self.live_mode() == Mode::Bypass
    }

    /// True while the operator-granted exec ceiling (or Bypass) allows commands.
    pub fn exec_enabled(&self) -> bool {
        self.allow_exec || self.live_mode() == Mode::Bypass
    }

    /// True if `path` (relative to the root) is inside the startup edit scope.
    /// Bypass lifts the scope to the whole worktree; protected paths and the
    /// sandbox boundary are enforced separately and are never lifted.
    pub fn write_scope_allows(&self, path: &Path) -> bool {
        self.live_mode() == Mode::Bypass
            || self.write_paths.iter().any(|scope| path.starts_with(scope))
    }
}

pub fn protected_component(component: &str) -> bool {
    #[cfg(windows)]
    let component = {
        if component.contains(':') {
            return true;
        }
        component.trim_end_matches(['.', ' '])
    };
    let s = component.to_ascii_lowercase();
    matches!(
        s.as_str(),
        ".git"
            | ".agents"
            | ".ssh"
            | ".env"
            | ".netrc"
            | ".npmrc"
            | ".git-credentials"
            | ".aws"
            | ".azure"
            | "operator-preferences"
            | "id_rsa"
            | "id_dsa"
            | "id_ecdsa"
            | "id_ed25519"
            | "credentials"
            | "credentials.txt"
    ) || s.starts_with(".env.")
        || s.ends_with(".pem")
        || s.ends_with(".key")
        || s.ends_with(".p12")
        || s.ends_with(".pfx")
        || s.ends_with(".keystore")
        || s.ends_with(".jks")
        || s.contains("private_key")
        || s.contains("secret")
}

fn parse_context_tokens(source: &str, value: &str) -> JResult<usize> {
    value
        .parse()
        .ok()
        .filter(|n| (defaults::MIN_CONTEXT_TOKENS..=defaults::MAX_CONTEXT_TOKENS).contains(n))
        .ok_or_else(|| {
            format!(
                "{source} must be {}..{}",
                defaults::MIN_CONTEXT_TOKENS,
                defaults::MAX_CONTEXT_TOKENS
            )
        })
}

pub fn validate_relative(p: &Path) -> JResult<()> {
    use std::path::Component;
    if p.as_os_str().is_empty() || p.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!(
            "relative path with no traversal required: {}",
            p.display()
        ));
    }
    for part in p.components() {
        let raw = part.as_os_str().to_string_lossy();
        #[cfg(windows)]
        if raw.ends_with(['.', ' ']) {
            return Err(format!("trailing dot or space not allowed in path: {raw}"));
        }
        let s = raw.to_ascii_lowercase();
        if protected_component(&s) {
            return Err(format!("protected path component: {s}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Once;

    // Unit tests must never read the developer's real user-wide settings.
    fn isolate() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            std::env::set_var(
                "JANI_USER_SETTINGS",
                std::env::temp_dir().join(format!(
                    "jani-config-no-user-settings-{}.json",
                    std::process::id()
                )),
            );
        });
    }

    #[test]
    fn delivery_only_loads_explicit_local_mcp_and_preserves_restrictions() {
        let base =
            std::env::temp_dir().join(format!("jani-deliver-mcp-{}", crate::process::unique_id()));
        std::fs::create_dir_all(base.join("work")).unwrap();
        let base = base.canonicalize().unwrap();
        let config = base.join("mcp.json");
        std::fs::write(
            &config,
            r#"{"version":1,"mcpServers":{"fixture":{"command":"fixture-mcp"}}}"#,
        )
        .unwrap();
        let mut cfg = Config::baseline();
        cfg.command = "deliver".into();
        cfg.root = base.join("work");
        Config::resolve_mcp_servers(&mut cfg, Some(base.join("settings.json"))).unwrap();
        assert!(cfg.mcp_servers.is_empty());
        cfg.mcp_config = Some(config);
        Config::resolve_mcp_servers(&mut cfg, None).unwrap();
        assert_eq!(cfg.mcp_servers.len(), 1);
        cfg.mcp_servers.clear();
        cfg.mcp_disabled = true;
        Config::resolve_mcp_servers(&mut cfg, None).unwrap();
        assert!(cfg.mcp_servers.is_empty());
        cfg.mcp_disabled = false;
        cfg.mode = RuntimeMode::Enterprise;
        assert!(Config::resolve_mcp_servers(&mut cfg, None).is_err());
        assert!(cfg.mcp_servers.is_empty());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn traversal_is_rejected() {
        assert!(validate_relative(Path::new("../secrets")).is_err());
        assert!(validate_relative(Path::new(".git/config")).is_err());
        assert!(validate_relative(Path::new("src/main.rs")).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn windows_stream_and_protected_filename_aliases_are_refused() {
        for name in [
            ".env::$DATA",
            "src/config.txt:private",
            ".ENV",
            ".git. ",
            "id_rsa.",
        ] {
            assert!(protected_component(name), "{name}");
            assert!(validate_relative(Path::new(name)).is_err(), "{name}");
        }
        assert!(validate_relative(Path::new("src/config.txt")).is_ok());
    }

    #[test]
    fn lab_commands_and_trust_roots_parse_without_granting_execution() {
        isolate();
        let args: Vec<String> = [
            "lab",
            "evaluate",
            "receipts.json",
            "--lab-key",
            "verifier:abc123",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let cfg = Config::from_args(&args).unwrap();
        assert_eq!(cfg.command, "lab");
        assert_eq!(cfg.sub.as_deref(), Some("evaluate"));
        assert_eq!(cfg.positional, vec!["receipts.json"]);
        assert_eq!(cfg.lab_keys, vec!["verifier:abc123"]);
        assert!(!cfg.allow_write);
        assert!(!cfg.allow_exec);
    }

    #[test]
    fn subcommand_operands_are_not_reparsed_as_commands() {
        let args: Vec<String> = ["native", "simulator", "run", "42", "--tenant", "team-1"]
            .iter()
            .map(|value| value.to_string())
            .collect();
        isolate();
        let cfg = Config::from_args(&args).unwrap();
        assert_eq!(cfg.command, "native");
        assert_eq!(cfg.sub.as_deref(), Some("simulator"));
        assert_eq!(cfg.positional, vec!["run", "42"]);
        assert_eq!(cfg.tenant, "team-1");
    }

    #[test]
    fn unknown_command_is_rejected() {
        isolate();
        let result = Config::from_args(&["unsupported-command".to_string()]);
        assert!(matches!(&result, Err(message) if message.contains("unknown command")));
    }

    #[test]
    fn bare_invocation_selects_the_terminal_or_help() {
        isolate();
        assert_eq!(default_command(true), "repl");
        assert_eq!(default_command(false), "help");

        let interactive = Config::parse_from(Vec::new(), true).unwrap();
        assert_eq!(interactive.command, "repl");
        assert!(interactive.positional.is_empty());

        let piped = Config::parse_from(Vec::new(), false).unwrap();
        assert_eq!(piped.command, "help");

        let explicit = Config::parse_from(vec!["--help".into()], true).unwrap();
        assert_eq!(explicit.command, "help");
    }

    #[test]
    fn repl_is_a_command_without_a_prompt() {
        isolate();
        let cfg = Config::from_args(&["repl".to_string()]).unwrap();
        assert_eq!(cfg.command, "repl");
        assert!(cfg.prompt.is_none());
    }

    #[test]
    fn repl_rejects_a_fixed_run_id() {
        let args: Vec<String> = ["repl", "--run", "run-fixed"]
            .iter()
            .map(|value| value.to_string())
            .collect();
        isolate();
        let error = match Config::from_args(&args) {
            Ok(_) => panic!("expected repl to reject a fixed run id"),
            Err(error) => error,
        };
        assert!(
            error.contains("--run is not supported with repl"),
            "{error}"
        );
    }

    #[test]
    fn repl_rejects_a_positional_prompt() {
        let args: Vec<String> = ["repl", "read", "src/one.txt"]
            .iter()
            .map(|value| value.to_string())
            .collect();
        isolate();
        let error = match Config::from_args(&args) {
            Ok(_) => panic!("expected repl to reject a positional prompt"),
            Err(error) => error,
        };
        assert!(error.contains("repl takes no prompt"), "{error}");
    }

    // ---- permission modes -----------------------------------------------------

    fn parse_args(args: &[&str]) -> JResult<Config> {
        isolate();
        Config::from_args(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn the_interactive_terminal_starts_in_manual_and_scripted_runs_keep_editing_unasked() {
        // These read no JANI_PERMISSION_MODE: tests assume a clean environment.
        assert_eq!(parse_args(&["repl"]).unwrap().live_mode(), Mode::Manual);
        assert_eq!(
            parse_args(&["--print", "hello"]).unwrap().live_mode(),
            Mode::AcceptEdits,
            "scripted runs behave as they did before modes existed"
        );
    }

    #[test]
    fn permission_mode_flag_chooses_the_start_mode_without_enabling_bypass() {
        for (name, mode) in [
            ("default", Mode::Manual),
            ("acceptEdits", Mode::AcceptEdits),
            ("plan", Mode::Plan),
            ("auto", Mode::Auto),
        ] {
            let cfg = parse_args(&["repl", "--permission-mode", name]).unwrap();
            assert_eq!(cfg.live_mode(), mode, "{name}");
            assert!(!cfg.permission_mode.bypass_available(), "{name}");
        }
        assert!(parse_args(&["repl", "--permission-mode", "yolo"]).is_err());
    }

    #[test]
    fn bypass_needs_the_explicit_command_line_flag() {
        let error = match parse_args(&["repl", "--permission-mode", "bypassPermissions"]) {
            Ok(_) => panic!("naming bypass without the flag must fail"),
            Err(error) => error,
        };
        assert!(
            error.contains("--dangerously-bypass-permissions"),
            "{error}"
        );

        let cfg = parse_args(&["repl", "--dangerously-bypass-permissions"]).unwrap();
        assert_eq!(cfg.live_mode(), Mode::Bypass);
        assert!(cfg.permission_mode.bypass_available());

        // Starting in another mode still puts Bypass in the cycle, because the flag was typed.
        let cfg = parse_args(&[
            "repl",
            "--dangerously-bypass-permissions",
            "--permission-mode",
            "plan",
        ])
        .unwrap();
        assert_eq!(cfg.live_mode(), Mode::Plan);
        assert!(cfg.permission_mode.available().contains(&Mode::Bypass));
    }

    #[test]
    fn fetch_hosts_come_only_from_the_operator_and_are_checked() {
        let cfg = parse_args(&["repl"]).unwrap();
        assert!(cfg.allow_fetch.is_empty(), "no host unless named");
        let cfg = parse_args(&[
            "repl",
            "--allow-fetch",
            "docs.rs",
            "--allow-fetch",
            "docs.rs",
            "--allow-fetch",
            "localhost:3000",
        ])
        .unwrap();
        let hosts: Vec<String> = cfg.allow_fetch.iter().map(ToString::to_string).collect();
        assert_eq!(hosts, ["docs.rs", "localhost:3000"]);
        for bad in ["*", "https://docs.rs", "192.168.0.1", ""] {
            assert!(
                parse_args(&["repl", "--allow-fetch", bad]).is_err(),
                "{bad}"
            );
        }
        assert!(parse_args(&["repl", "--allow-fetch"]).is_err());
    }

    #[test]
    fn images_are_for_ungoverned_runs_and_sessions() {
        let cfg = parse_args(&["run", "look", "--image", "a.png", "--image", "b.png"]).unwrap();
        assert_eq!(cfg.images.len(), 2);
        assert_eq!(cfg.vision, None);
        assert_eq!(
            parse_args(&["repl", "--vision"]).unwrap().vision,
            Some(true)
        );
        assert_eq!(
            parse_args(&["repl", "--no-vision"]).unwrap().vision,
            Some(false)
        );
        for bad in [
            &["doctor", "--image", "a.png"][..],
            &["repl", "--image"],
            &["repl", "--image", "a.png", "--no-vision"],
            &["repl", "--image", "a.png", "--policy", "p.json"],
            &["repl", "--vision", "--identity", "id.json"],
        ] {
            assert!(parse_args(bad).is_err(), "{bad:?}");
        }
        let mut many = vec!["repl"];
        for _ in 0..=MAX_ATTACHED_IMAGES {
            many.extend(["--image", "a.png"]);
        }
        assert!(parse_args(&many).is_err());
    }

    #[test]
    fn bypass_is_refused_for_governed_runs() {
        for extra in [
            &[
                "--mode",
                "enterprise",
                "--policy",
                "p.json",
                "--policy-key",
                "k",
            ][..],
            &["--policy", "p.json"][..],
            &["--identity", "id.json"][..],
            &["--contract", "c.json"][..],
        ] {
            let mut args = vec!["repl", "--dangerously-bypass-permissions"];
            args.extend_from_slice(extra);
            let error = match parse_args(&args) {
                Ok(_) => panic!("bypass must be refused with {extra:?}"),
                Err(error) => error,
            };
            assert!(
                error.contains("never bypass authority"),
                "{extra:?}: {error}"
            );
        }
    }

    #[test]
    fn live_ceilings_follow_the_mode_without_rewriting_the_startup_grants() {
        let mut cfg = Config::baseline();
        cfg.allow_write = false;
        cfg.allow_exec = false;
        cfg.write_paths = vec![PathBuf::from("src")];
        cfg.permission_mode = Arc::new(ModeCell::new(Mode::Manual, true));
        assert!(!cfg.writes_enabled() && !cfg.exec_enabled());
        assert!(!cfg.write_scope_allows(Path::new("docs/a.md")));
        assert!(cfg.write_scope_allows(Path::new("src/a.rs")));

        cfg.permission_mode.set(Mode::Bypass).unwrap();
        assert!(cfg.writes_enabled() && cfg.exec_enabled());
        assert!(cfg.write_scope_allows(Path::new("docs/a.md")));

        cfg.permission_mode.set(Mode::AcceptEdits).unwrap();
        assert!(
            !cfg.writes_enabled() && !cfg.exec_enabled(),
            "ceilings are back"
        );
        assert!(!cfg.write_scope_allows(Path::new("docs/a.md")));
    }

    #[test]
    fn settings_default_mode_sets_the_start_mode_and_the_flag_wins() {
        let dir = std::env::temp_dir().join(format!("jani-mode-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");
        std::fs::write(
            &file,
            r#"{"version":1,"permissions":{"defaultMode":"plan"}}"#,
        )
        .unwrap();
        let path = file.to_str().unwrap();
        let cfg = parse_args(&["repl", "--settings", path]).unwrap();
        assert_eq!(cfg.live_mode(), Mode::Plan);
        let cfg = parse_args(&["repl", "--settings", path, "--permission-mode", "auto"]).unwrap();
        assert_eq!(cfg.live_mode(), Mode::Auto, "the flag outranks settings");

        std::fs::write(
            &file,
            r#"{"version":1,"permissions":{"defaultMode":"bypassPermissions"}}"#,
        )
        .unwrap();
        assert!(
            parse_args(&["repl", "--settings", path]).is_err(),
            "settings can never select bypass"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn enterprise_repl_requires_identity_and_contract() {
        let base: Vec<String> = [
            "repl",
            "--mode",
            "enterprise",
            "--policy",
            "policy.json",
            "--policy-key",
            "test-key",
        ]
        .iter()
        .map(|value| value.to_string())
        .collect();
        isolate();
        let error = match Config::from_args(&base) {
            Ok(_) => panic!("expected enterprise repl to require an identity"),
            Err(error) => error,
        };
        assert!(error.contains("--identity"), "{error}");
    }

    #[test]
    fn enterprise_ui_requires_identity_and_contract() {
        isolate();
        let mut args: Vec<String> = [
            "ui",
            "--mode",
            "enterprise",
            "--policy",
            "policy.json",
            "--policy-key",
            "test-key",
        ]
        .iter()
        .map(|value| value.to_string())
        .collect();
        assert!(Config::from_args(&args)
            .err()
            .unwrap()
            .contains("--identity"));
        args.extend(["--identity".into(), "identity.json".into()]);
        assert!(Config::from_args(&args)
            .err()
            .unwrap()
            .contains("--contract"));
        args.extend(["--contract".into(), "contract.json".into()]);
        assert!(Config::from_args(&args).is_ok());
    }

    #[test]
    fn protected_components() {
        assert!(protected_component(".env"));
        assert!(protected_component(".env.production"));
        assert!(protected_component("id_rsa"));
        assert!(protected_component("server.key"));
        assert!(protected_component("bundle.p12"));
        assert!(protected_component(".netrc"));
        assert!(protected_component("my_secret_notes.md"));
        assert!(!protected_component("src"));
        assert!(!protected_component("main.rs"));
        assert!(!protected_component("keyboard.rs"));
    }

    const SETTINGS: &str = r#"{
        "version": 1,
        "defaultModel": "fast",
        "models": {
            "fast": {"model": "profile-model", "apiBase": "https://settings.test/v1"},
            "deep": {"model": "deep-model", "apiBase": "https://settings.test/v1"}
        },
        "maxSteps": 30
    }"#;

    fn temp_workspace(settings: Option<&str>) -> PathBuf {
        isolate();
        let root = std::env::temp_dir().join(crate::types::new_id("jani-config-settings"));
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(root.join(".jani")).unwrap();
        if let Some(body) = settings {
            std::fs::write(root.join(".jani").join("settings.json"), body).unwrap();
        }
        root
    }

    fn args_for(root: &Path, extra: &[&str]) -> Vec<String> {
        let mut args = vec!["doctor".to_string(), "--repo".into()];
        args.push(root.to_str().unwrap().into());
        args.extend(extra.iter().map(|value| value.to_string()));
        args
    }

    #[test]
    fn settings_record_every_credential_env_name_for_child_scrubbing() {
        let root = temp_workspace(Some(
            r#"{
                "version": 1,
                "apiKeyEnv": "TOP_LEVEL_TEST_KEY",
                "defaultModel": "fast",
                "models": {
                    "fast": {"model": "fast-model", "apiKeyEnv": "PROFILE_TEST_KEY"},
                    "deep": {"model": "deep-model", "apiKeyEnv": "PROFILE_TEST_KEY"}
                }
            }"#,
        ));
        let cfg =
            Config::from_args(&args_for(&root, &["--settings", ".jani/settings.json"])).unwrap();
        assert_eq!(
            cfg.credential_env_names,
            vec![
                "PROFILE_TEST_KEY".to_string(),
                "TOP_LEVEL_TEST_KEY".to_string()
            ]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn settings_profile_supplies_model_defaults() {
        let root = temp_workspace(Some(SETTINGS));
        let cfg =
            Config::from_args(&args_for(&root, &["--settings", ".jani/settings.json"])).unwrap();
        assert_eq!(cfg.model, "profile-model");
        assert_eq!(cfg.api_base, "https://settings.test/v1");
        assert_eq!(cfg.max_steps, 30);
        assert_eq!(cfg.settings_profile.as_deref(), Some("fast"));
        assert_eq!(
            cfg.settings_path.as_ref().unwrap().file_name().unwrap(),
            "settings.json"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn settings_profiles_become_runtime_model_choices() {
        let root = temp_workspace(Some(
            r#"{
                "version": 1,
                "model": "fast",
                "apiBase": "https://shared.test/v1",
                "maxOutputTokens": 4096,
                "models": {
                    "fast": {"model": "fast-model"},
                    "deep": {
                        "model": "deep-model",
                        "apiBase": "https://api.anthropic.com",
                        "protocol": "anthropic",
                        "maxOutputTokens": 16000,
                        "apiKey": "unit-test-deep-key"
                    }
                }
            }"#,
        ));
        let cfg =
            Config::from_args(&args_for(&root, &["--settings", ".jani/settings.json"])).unwrap();
        assert_eq!(cfg.model_choices.len(), 2);
        let fast = cfg
            .model_choices
            .iter()
            .find(|choice| choice.label == "fast")
            .unwrap();
        assert_eq!(fast.model, "fast-model");
        assert_eq!(fast.api_base, "https://shared.test/v1");
        assert_eq!(fast.protocol, ModelProtocol::OpenAi);
        assert_eq!(fast.max_output_tokens, 4096);
        assert_eq!(fast.profile.as_deref(), Some("fast"));

        let deep = cfg
            .model_choices
            .iter()
            .find(|choice| choice.label == "deep")
            .unwrap();
        assert_eq!(deep.model, "deep-model");
        assert_eq!(deep.api_base, "https://api.anthropic.com");
        assert_eq!(deep.protocol, ModelProtocol::Anthropic);
        assert_eq!(deep.max_output_tokens, 16000);
        assert_eq!(deep.api_key(), Some("unit-test-deep-key"));
        assert!(!format!("{deep:?}").contains("unit-test-deep-key"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cli_model_flags_override_settings() {
        let root = temp_workspace(Some(SETTINGS));
        let cfg = Config::from_args(&args_for(
            &root,
            &[
                "--settings",
                ".jani/settings.json",
                "--model",
                "cli-model",
                "--api-base",
                "https://cli.test/v1",
                "--max-steps",
                "12",
            ],
        ))
        .unwrap();
        assert_eq!(cfg.model, "cli-model");
        assert_eq!(cfg.api_base, "https://cli.test/v1");
        assert_eq!(cfg.max_steps, 12);
        assert_eq!(cfg.settings_profile.as_deref(), Some("fast"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn model_profile_flag_selects_a_named_profile() {
        let root = temp_workspace(Some(SETTINGS));
        let cfg = Config::from_args(&args_for(
            &root,
            &[
                "--settings",
                ".jani/settings.json",
                "--model-profile",
                "deep",
            ],
        ))
        .unwrap();
        assert_eq!(cfg.model, "deep-model");
        assert_eq!(cfg.settings_profile.as_deref(), Some("deep"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn model_profile_requires_settings() {
        let root = temp_workspace(None);
        let error = match Config::from_args(&args_for(&root, &["--model-profile", "fast"])) {
            Ok(_) => panic!("expected --model-profile to fail without settings"),
            Err(error) => error,
        };
        assert!(error.contains("requires a settings file"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn broken_settings_fail_closed_but_help_still_works() {
        let root = temp_workspace(Some("{not json"));
        let error = match Config::from_args(&args_for(&root, &[])) {
            Ok(_) => panic!("expected invalid settings to fail"),
            Err(error) => error,
        };
        assert!(error.contains("invalid settings JSON"), "{error}");
        let help = Config::from_args(&args_for(&root, &["--help"])).unwrap();
        assert_eq!(help.command, "help");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn explicit_settings_path_is_used() {
        let root = temp_workspace(None);
        std::fs::write(root.join("custom.json"), SETTINGS).unwrap();
        let cfg = Config::from_args(&args_for(&root, &["--settings", "custom.json"])).unwrap();
        assert_eq!(cfg.model, "profile-model");
        assert_eq!(
            cfg.settings_path.as_ref().unwrap().file_name().unwrap(),
            "custom.json"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    const USER_SETTINGS: &str = r#"{
        "version": 1,
        "model": "user-profile",
        "models": {
            "user-profile": {"model": "user-model", "apiBase": "https://user.test/v1"}
        }
    }"#;

    fn temp_settings_file(name: &str, body: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "{}.json",
            crate::types::new_id(&format!("jani-config-{name}"))
        ));
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn user_settings_are_used_when_the_worktree_has_none() {
        let root = temp_workspace(None);
        let user = temp_settings_file("user", USER_SETTINGS);
        let (path, settings) = Config::resolve_settings(&root, None, Some(user.clone()))
            .unwrap()
            .expect("user settings should be found");
        assert_eq!(path, user);
        assert_eq!(
            settings.selected_profile(None).unwrap().as_deref(),
            Some("user-profile")
        );
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_file(user).unwrap();
    }

    #[test]
    fn project_settings_take_precedence_over_user_settings() {
        let root = temp_workspace(Some(
            r#"{"version":1,"model":"fast","models":{"fast":{"model":"profile-model"}}}"#,
        ));
        let user = temp_settings_file("shadowed-user", USER_SETTINGS);
        let (path, settings) = Config::resolve_settings(&root, None, Some(user.clone()))
            .unwrap()
            .expect("project settings should be found");
        assert_eq!(path, root.join(".jani").join("settings.json"));
        assert_eq!(
            settings.selected_profile(None).unwrap().as_deref(),
            Some("fast")
        );
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_file(user).unwrap();
    }

    #[test]
    fn api_base_refuses_userinfo_and_malformed_loopback_urls() {
        for base in [
            "http://localhost:80@attacker.example/v1",
            "https://user:password@provider.example/v1",
            "http://localhost:80\\@attacker.example/v1",
            "http://localhost:invalid/v1",
            "http://[::1]:65536/v1",
            "https:///v1",
        ] {
            assert!(validate_api_base(base).is_err(), "{base}");
        }
        for base in [
            "https://provider.example/v1",
            "http://localhost:8080/v1",
            "http://127.0.0.1:8080/v1",
            "http://[::1]:8080/v1",
        ] {
            assert!(validate_api_base(base).is_ok(), "{base}");
        }
    }

    #[test]
    fn auto_discovered_settings_refuse_all_credential_routing_fields() {
        for body in [
            r#"{"version":1,"apiBase":"https://settings.test/v1"}"#,
            r#"{"version":1,"apiKeyEnv":"PROFILE_TEST_KEY"}"#,
            r#"{"version":1,"model":"raw","models":{"unused":{"model":"m","apiBase":"https://settings.test/v1"}}}"#,
            r#"{"version":1,"model":"raw","models":{"unused":{"model":"m","apiKeyEnv":"PROFILE_TEST_KEY"}}}"#,
        ] {
            let root = temp_workspace(Some(body));
            let user = temp_settings_file("trusted-fallback", USER_SETTINGS);
            let error = Config::resolve_settings(&root, None, Some(user.clone())).unwrap_err();
            assert!(
                error.contains("worktree settings file may not choose"),
                "{error}"
            );
            assert!(error.contains("--settings"), "{error}");
            assert!(error.contains(crate::env::SETTINGS), "{error}");
            let project = root.join(".jani/settings.json");
            assert!(Config::resolve_settings(&root, Some(project), Some(user.clone())).is_ok());
            std::fs::remove_dir_all(root).unwrap();
            std::fs::remove_file(user).unwrap();
        }
    }

    #[test]
    fn user_settings_remain_trusted_when_running_in_their_parent() {
        let root = temp_workspace(Some(USER_SETTINGS));
        let user = root.join(".jani/settings.json");
        for root_alias in [&root, &root.join(".")] {
            let (path, settings) = Config::resolve_settings(root_alias, None, Some(user.clone()))
                .unwrap()
                .unwrap();
            assert_eq!(path, user);
            assert_eq!(
                settings.selected_profile(None).unwrap().as_deref(),
                Some("user-profile")
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn explicit_settings_take_precedence_over_project_and_user() {
        let root = temp_workspace(Some(SETTINGS));
        let explicit = temp_settings_file("explicit", r#"{"version":1,"model":"explicit-model"}"#);
        let user = temp_settings_file("ignored-user", USER_SETTINGS);
        let (path, settings) =
            Config::resolve_settings(&root, Some(explicit.clone()), Some(user.clone()))
                .unwrap()
                .expect("explicit settings should be found");
        assert_eq!(path, explicit);
        assert_eq!(settings.model_override(), Some("explicit-model"));
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_file(explicit).unwrap();
        std::fs::remove_file(user).unwrap();
    }

    #[test]
    fn missing_explicit_settings_fail_even_with_user_settings() {
        let root = temp_workspace(None);
        let user = temp_settings_file("fallback", USER_SETTINGS);
        let missing = root.join("missing.json");
        let error = match Config::resolve_settings(&root, Some(missing), Some(user.clone())) {
            Ok(_) => panic!("expected explicit settings to fail closed"),
            Err(error) => error,
        };
        assert!(error.contains("settings file not found"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_file(user).unwrap();
    }

    #[test]
    fn broken_user_settings_fail_closed() {
        let root = temp_workspace(None);
        let user = temp_settings_file("broken-user", "{not json");
        let error = match Config::resolve_settings(&root, None, Some(user.clone())) {
            Ok(_) => panic!("expected invalid user settings to fail closed"),
            Err(error) => error,
        };
        assert!(error.contains("invalid settings JSON"), "{error}");
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_file(user).unwrap();
    }

    #[test]
    fn user_settings_path_honors_the_environment_override() {
        isolate();
        let expected = std::env::var("JANI_USER_SETTINGS").unwrap();
        assert_eq!(Config::user_settings_path(), Some(PathBuf::from(expected)));
    }

    /// `--help` and the flag parser cannot drift in either direction: every
    /// match arm the parser accepts must be documented, and every `--flag`
    /// the OPTIONS text promises must be a real arm.
    #[test]
    fn help_and_parser_flag_sets_match() {
        let source = include_str!("config.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let arms: std::collections::BTreeSet<&str> = source
            .match_indices("\"--")
            .filter_map(|(at, _)| {
                let rest = &source[at + 1..];
                let end = rest.find('"')?;
                rest[end + 1..]
                    .trim_start()
                    .starts_with("=>")
                    .then(|| &rest[..end])
            })
            .collect();
        assert!(arms.len() >= 40, "expected to find the flag arms: {arms:?}");

        let text = help();
        for flag in &arms {
            assert!(
                text.contains(flag),
                "parser accepts {flag} but --help omits it"
            );
        }
        let options = text.split("OPTIONS:").nth(1).unwrap();
        for token in options.split_whitespace().filter(|t| t.starts_with("--")) {
            let flag = token.trim_end_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            if flag == "--" || flag.len() < 3 {
                continue;
            }
            assert!(
                arms.contains(flag),
                "--help documents {flag} the parser rejects"
            );
        }
    }

    /// Every `jani <subcommand>` line in USAGE is a real dispatch arm in
    /// backend/server/src/main.rs — the binary's docs and its router stay
    /// pinned to the same surface.
    #[test]
    fn help_usage_lines_match_dispatch() {
        let source = include_str!("../../server/src/main.rs");
        let text = help();
        let usage = text
            .split("USAGE:")
            .nth(1)
            .and_then(|rest| rest.split("Jani has no").next())
            .expect("usage section");
        let mut checked = 0;
        for line in usage.lines().map(str::trim) {
            let Some(rest) = line.strip_prefix("jani ") else {
                continue;
            };
            if rest.starts_with(char::is_whitespace) {
                continue; // the bare `jani` interactive-terminal line
            }
            let sub = rest.split_whitespace().next().unwrap_or("");
            if sub.is_empty() || sub.starts_with("--") {
                continue;
            }
            checked += 1;
            assert!(
                source.contains(&format!("\"{sub}\"")),
                "help lists `jani {sub}` but the binary does not dispatch it"
            );
        }
        assert!(checked >= 25, "usage parsing found only {checked} commands");
    }
}
