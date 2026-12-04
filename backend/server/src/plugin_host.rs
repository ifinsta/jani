//! Run one plugin capability for a person, through the broker.
//!
//! The terminal's `plugins invoke`, a command typed in a session and a panel the
//! page loads all come here. The call is built exactly as a model's would be:
//! the same policy, identity, work contract, budget and journal apply, and a call
//! that needs a second person's approval stops and says so. Nothing in this
//! module widens what the broker would allow.

use crate::approvals::ApprovalStore;
use crate::broker::Broker;
use crate::budget::BudgetLedger;
use crate::config::{Config, JResult};
use crate::data::Governance;
use crate::identity;
use crate::journal::Journal;
use crate::plugins::PluginRegistry;
use crate::policy::{self, PolicyEngine};
use crate::skills::Catalog;
use crate::types::{new_id, now_unix, ToolResult, WorkContract};
use serde_json::{json, Value};
use std::sync::atomic::AtomicBool;

/// Person-initiated calls share a task per hour, so a page that refreshes does not
/// leave a budget ledger behind for every call.
fn task_for(cfg: &Config) -> String {
    cfg.task_id
        .clone()
        .unwrap_or_else(|| format!("plugins-{}", now_unix() / 3600))
}

pub fn call(
    cfg: &Config,
    registry: &PluginRegistry,
    plugin_id: &str,
    capability: &str,
    arguments: &Value,
    cancelled: Option<&AtomicBool>,
) -> JResult<ToolResult> {
    call_tool(
        cfg,
        Some(registry),
        "plugin",
        &json!({
            "plugin_id": plugin_id,
            "capability": capability,
            "arguments": arguments,
        }),
        cancelled,
    )
}

/// New engineering adapter reads initiated from the CLI or web operator API
/// use exactly the same broker as model invocations. The legacy native
/// operator commands retain their historical policy bridge.
pub(crate) fn native_read(
    cfg: &Config,
    tool: &str,
    operation: &str,
    args: &[String],
) -> JResult<ToolResult> {
    if cfg.mcp_agent_only {
        return Err("native reads are not part of an MCP-only session".into());
    }
    call_tool(
        cfg,
        None,
        "native_tool",
        &json!({
            "tool": tool, "operation": operation, "args": args,
        }),
        None,
    )
}

fn call_tool(
    cfg: &Config,
    registry: Option<&PluginRegistry>,
    name: &str,
    arguments: &Value,
    cancelled: Option<&AtomicBool>,
) -> JResult<ToolResult> {
    let policy = PolicyEngine::load(cfg)?;
    let identity = identity::load(cfg)?;
    let contract = match cfg.contract_path.as_ref() {
        Some(path) => Some(WorkContract::load(path)?),
        None => None,
    };
    if name == "native_tool" {
        policy
            .authority_window(Some(&identity))
            .require_current()
            .map_err(|e| e.to_string())?;
        if jani_core::kill::is_killed(&cfg.state_dir, &identity.tenant)?.is_some() {
            return Err("KILL_SWITCH_ACTIVE: engineering adapter invocation refused".into());
        }
    }
    let limits = policy::effective_limits(&policy, contract.as_ref())?;
    let sandbox_profile = limits
        .sandbox_profile
        .unwrap_or_else(|| policy.default_sandbox_profile());
    let network = policy.default_network();
    let governance = Governance::new(
        policy.data_policy(),
        identity.tenant.clone(),
        identity.principal.clone(),
        cfg.purpose.clone(),
    );
    let task_id = if name == "native_tool" {
        if let Some(contract) = contract.as_ref() {
            policy::contract_matches_identity(contract, &identity)?;
            if contract.spec.purpose != cfg.purpose
                || cfg
                    .task_id
                    .as_ref()
                    .is_some_and(|id| id != &contract.metadata.task_id)
            {
                return Err("native operation does not match work contract task or purpose".into());
            }
            contract.metadata.task_id.clone()
        } else {
            cfg.task_id
                .clone()
                .unwrap_or_else(|| format!("native-{}", now_unix() / 3600))
        }
    } else {
        task_for(cfg)
    };
    let mut journal = Journal::open_with_anchor(&cfg.state_dir, cfg.audit_anchor.as_deref())?;
    let mut approvals = ApprovalStore::open(&cfg.state_dir)?;
    let mut budget =
        BudgetLedger::new_for_tenant(&cfg.state_dir, &identity.tenant, &task_id, &limits)?;
    let mut tasks = jani_store::tasks::TaskStore::open(&cfg.state_dir)?;
    // The broker fences every call against a task session. A person's own call has
    // no agent turn behind it, so it gets one session per hour; the same id that
    // scopes its budget. Created once, never rewound if it already exists.
    let task_epoch = match tasks.load(&identity.tenant, &task_id)? {
        Some(session) => session.epoch,
        None => {
            tasks.checkpoint(
                &identity.tenant,
                &task_id,
                1,
                "completed",
                None,
                None,
                &identity.principal,
                if name == "native_tool" {
                    "Engineering adapter reads initiated by the operator"
                } else {
                    "Plugin commands and panels used from the workspace"
                },
                &cfg.root.display().to_string(),
                &[],
            )?;
            1
        }
    };
    let catalog = Catalog::load(cfg)?;
    let mut session_exec = Vec::new();
    let mut asked = None;
    let mut broker = Broker {
        cfg,
        policy: &policy,
        identity: &identity,
        governance: &governance,
        contract: contract.as_ref(),
        catalog: &catalog,
        plugins: registry,
        journal: &mut journal,
        approvals: &mut approvals,
        budget: &mut budget,
        tasks: Some(&mut tasks),
        task_epoch,
        run_id: new_id("run"),
        task_id,
        default_profile: sandbox_profile,
        default_network: network,
        approval_ids: &cfg.approval_ids,
        consent: None,
        session_exec: &mut session_exec,
        mcp: None,
        seen: None,
        asked: &mut asked,
        cancelled,
    };
    Ok(broker.invoke(&new_id("inv"), name, arguments))
}

/// A call's outcome in the words the page and the terminal use.
pub struct Outcome {
    pub status: &'static str,
    pub data: Option<Value>,
    pub message: Option<String>,
    pub approval_id: Option<String>,
}

pub fn outcome(result: ToolResult) -> Outcome {
    match result.status.as_str() {
        crate::types::tool_status::OK => Outcome {
            status: "ok",
            data: result.data,
            message: None,
            approval_id: None,
        },
        crate::types::tool_status::APPROVAL_REQUIRED => Outcome {
            status: "approval_required",
            data: None,
            message: Some(
                result
                    .error
                    .unwrap_or_else(|| "This needs a second person's approval first.".into()),
            ),
            approval_id: result.approval_id,
        },
        crate::types::tool_status::DENIED => Outcome {
            status: "denied",
            data: None,
            message: result.error,
            approval_id: None,
        },
        _ => Outcome {
            status: "error",
            data: None,
            message: result.error.map(explain),
            approval_id: None,
        },
    }
}

/// Say what to do about the one failure a person meets on a fresh install: a
/// plugin runs in a sandbox, and the local default has none.
fn explain(error: String) -> String {
    if error.contains("requires an OS backend") {
        format!("{error}. Plugins run inside a sandbox, so start Jani with --sandbox auto (on Linux this needs bubblewrap).")
    } else {
        error
    }
}

/// A command's or panel's result, ready to draw.
pub struct Shown {
    pub status: &'static str,
    pub rendered: Option<Value>,
    pub message: Option<String>,
    pub approval_id: Option<String>,
}

fn shown(done: Outcome, view: Option<&crate::types::PanelView>) -> Shown {
    Shown {
        status: done.status,
        rendered: done
            .data
            .as_ref()
            .map(|data| crate::plugin_ui::render(view, data)),
        message: done.message,
        approval_id: done.approval_id,
    }
}

/// Run a plugin's command with what the person typed. The call goes through the
/// broker like any other, so policy, approval and the journal all apply.
pub fn run_command(
    cfg: &Config,
    registry: &PluginRegistry,
    plugin_id: &str,
    name: &str,
    typed: &std::collections::BTreeMap<String, String>,
    cancelled: Option<&AtomicBool>,
) -> JResult<Shown> {
    let (plugin, command) = registry.command(plugin_id, name)?;
    let schema = plugin
        .manifest
        .spec
        .capabilities
        .iter()
        .find(|c| c.name == command.capability)
        .and_then(|c| c.input_schema.as_ref());
    let input = crate::plugin_ui::command_input(command, typed, schema)?;
    let result = call(
        cfg,
        registry,
        plugin_id,
        &command.capability,
        &input,
        cancelled,
    )?;
    Ok(shown(outcome(result), command.view.as_ref()))
}

/// Load a panel. A panel only ever reads, and never waits on a person.
pub fn load_panel(
    cfg: &Config,
    registry: &PluginRegistry,
    plugin_id: &str,
    panel_id: &str,
    cancelled: Option<&AtomicBool>,
) -> JResult<Shown> {
    let (_, panel) = registry.panel(plugin_id, panel_id)?;
    let input = panel.arguments.clone().unwrap_or_else(|| json!({}));
    let result = call(
        cfg,
        registry,
        plugin_id,
        &panel.capability,
        &input,
        cancelled,
    )?;
    Ok(shown(outcome(result), Some(&panel.view)))
}

fn say(shown: Shown) -> Result<String, String> {
    match (shown.status, shown.rendered) {
        ("ok", Some(rendered)) => Ok(crate::plugin_ui::plain(&rendered)),
        ("ok", None) => Ok("Done.".into()),
        ("approval_required", _) => Err(format!(
            "{} (approval {})",
            shown
                .message
                .unwrap_or_else(|| "This needs a second person's approval first.".into()),
            shown.approval_id.unwrap_or_default()
        )),
        (_, _) => Err(shown
            .message
            .unwrap_or_else(|| format!("the plugin call finished with {}", shown.status))),
    }
}

/// `/plugin` inside a terminal session: list what is installed, run a plugin's
/// command, show a panel, or switch a plugin on or off for everyone.
pub fn session_command(
    cfg: &Config,
    identity: &crate::identity::VerifiedIdentity,
    argument: &str,
) -> Result<String, String> {
    let registry = PluginRegistry::load(cfg)?;
    let (word, rest) = argument
        .trim()
        .split_once(char::is_whitespace)
        .map(|(w, r)| (w, r.trim()))
        .unwrap_or((argument.trim(), ""));
    match word {
        "" | "list" => Ok(listing(cfg, identity, &registry)),
        "on" | "off" => {
            if std::env::var("JANI_UI_PROXIED").as_deref() == Ok("1") {
                return Err(
                    "Plugins are managed by your administrator in the organisation gateway.".into(),
                );
            }
            if rest.is_empty() || !registry.plugins.contains_key(rest) {
                return Err(format!(
                    "usage: /plugin {word} PLUGIN_ID (see /plugin for ids)"
                ));
            }
            let change = if word == "on" {
                crate::plugin_access::Change::Enable
            } else {
                crate::plugin_access::Change::Disable
            };
            let admin = crate::plugin_install::PluginAdmin::new(cfg, identity);
            let rule = admin.set_access(rest, &change)?;
            Ok(format!("{rest}: {}", rule.summary()))
        }
        "panel" => {
            let (plugin, panel) = rest
                .split_once(':')
                .ok_or("usage: /plugin panel PLUGIN_ID:PANEL_ID")?;
            registry.access_check(cfg, identity, plugin)?;
            say(load_panel(cfg, &registry, plugin, panel, None)?)
        }
        name => {
            let (plugin, command) = registry.find_command(cfg, identity, name)?;
            let (_, spec) = registry.command(&plugin, &command)?;
            let typed = crate::plugin_ui::split_line(spec, rest);
            say(run_command(
                cfg, &registry, &plugin, &command, &typed, None,
            )?)
        }
    }
}

fn listing(
    cfg: &Config,
    identity: &crate::identity::VerifiedIdentity,
    registry: &PluginRegistry,
) -> String {
    if registry.plugins.is_empty() {
        return "No plugins are installed.".into();
    }
    let rules = crate::plugin_access::load(&cfg.state_dir);
    let mut out = String::from("Plugins");
    for plugin in registry.plugins.values() {
        let id = &plugin.manifest.metadata.id;
        let state = match &rules {
            Ok(rules) => {
                let rule = rules.rule(id);
                match rule.check(&identity.principal, &identity.groups) {
                    Ok(()) => rule.summary(),
                    Err(why) => format!("not for you ({why})"),
                }
            }
            Err(_) => "off (access rules unreadable)".into(),
        };
        out.push_str(&format!(
            "\n  {id}  v{}  {state}",
            plugin.manifest.metadata.version
        ));
        if let Some(ui) = plugin.manifest.spec.ui.as_ref() {
            for command in &ui.commands {
                let args = command
                    .arguments
                    .iter()
                    .map(|a| {
                        if a.required {
                            format!("<{}>", a.name)
                        } else {
                            format!("[{}]", a.name)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                out.push_str(&format!(
                    "\n    /plugin {} {args}  {}",
                    command.name, command.title
                ));
            }
            for panel in &ui.panels {
                out.push_str(&format!(
                    "\n    /plugin panel {id}:{}  {}",
                    panel.id, panel.title
                ));
            }
        }
    }
    out.push_str(
        "\nusage: /plugin NAME [ARGUMENTS] | /plugin panel PLUGIN:PANEL | /plugin on|off PLUGIN",
    );
    out
}
