pub use jani_core::{
    approvals, budget, config, crypto, data, env, evidence, identity, journal, mcp_servers, net,
    permissions, plugin_access, plugin_catalog, policy, process, recovery, schema, tools, types,
    web,
};
mod agent;
mod async_store;
mod attention;
mod broker;
mod checklist;
mod compact;
mod consent;
mod deliver;
mod dispatch;
mod eval;
mod exec;
mod execpolicy;
mod feedback;
mod fetch;
mod gateway;
mod goal;
mod http;
mod images;
mod insight;
mod instructions;
mod interrupted;
mod lab;
mod mcp;
mod mcp_certification;
mod mcp_client;
mod mcp_dispatch;
mod mcp_federation;
mod mcp_manager;
mod mcp_read_approval;
mod mcp_supervisor;
mod mcp_work;
mod memory;
mod mirror;
mod mode;
mod model;
mod native;
mod plugin_host;
mod plugin_install;
mod plugin_ui;
mod plugins;
mod preferences;
mod preview;
mod provider;
mod repl;
mod sandbox;
mod seen;
mod skills;
mod tui;
mod ui;
mod undo;
mod update;
mod work;
mod workspace;

use config::{Config, JResult};
use policy::{action_profile, PolicyEngine};
use serde_json::json;
use skills::Catalog;
use std::path::Path;
use types::{new_id, ActionRequest};

fn main() {
    // The Windows sandbox launcher: it parses its own arguments and runs before
    // any configuration is read.
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.first().map(String::as_str) == Some(sandbox::appcontainer::LAUNCH) {
            std::process::exit(sandbox::appcontainer::launch(&args[1..]));
        }
    }
    if let Err(err) = run() {
        eprintln!("jani: {err}");
        std::process::exit(1);
    }
}

fn print_json(value: &serde_json::Value) -> JResult<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn run() -> JResult<()> {
    let cfg = Config::parse()?;
    if cfg.command == "version" {
        println!("jani {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if cfg.command == "help" {
        println!("{}", config::help());
        return Ok(());
    }
    if cfg.command != "doctor" {
        for warning in &cfg.settings_warnings {
            eprintln!("Settings warning: {warning}");
        }
    }
    if recovery::restore_held(&cfg.state_dir)? {
        return inspect_restored(&cfg);
    }
    // Mirror works on recorded evidence without model credentials or skill discovery.
    if cfg.command == "mirror" {
        return print_json(&mirror::command(&cfg)?);
    }
    if cfg.command == "lab" {
        return print_json(&lab::command(&cfg)?);
    }
    if cfg.command == "mcp" && cfg.mcp_dispatch_dir.is_some() {
        return mcp_dispatch::run(&cfg);
    }
    if cfg.command == "mcp" && cfg.sub.as_deref() == Some("servers") {
        return print_json(&mcp_client::describe_configured(&cfg));
    }
    if cfg.command == "mcp" {
        let result = mcp::command(&cfg)?;
        print_json(&result)?;
        if cfg.sub.as_deref() == Some("work-verify") && result["passed"] != true {
            return Err("MCP_WORK_ACCEPTANCE_INCOMPLETE".into());
        }
        return Ok(());
    }
    if cfg.command == "native" {
        return print_json(&native::command(&cfg)?);
    }
    // Crash triage must not depend on available skills, model credentials or providers.
    if cfg.command == "recovery" {
        return recovery_command(&cfg);
    }
    if cfg.command == "evidence" {
        return evidence_command(&cfg);
    }
    if cfg.command == "verify" {
        let contract_path = cfg
            .contract_path
            .as_ref()
            .ok_or("verify requires --contract FILE")?;
        let receipt = jani_verifier::verify_contract(&jani_verifier::VerifyOptions {
            root: &cfg.root,
            state_dir: &cfg.state_dir,
            contract_path,
            signing_key_path: cfg.signing_key_path.as_deref(),
            key_id: cfg.signing_key_id.as_deref(),
            verifier_id: &cfg.principal,
            credential_env_names: &cfg.credential_env_names,
            out_path: cfg.out_path.as_deref(),
        })?;
        print_json(&serde_json::to_value(&receipt).map_err(|e| e.to_string())?)?;
        if !receipt.passed {
            return Err("contract verification failed".into());
        }
        return Ok(());
    }
    // Delivery operates on local binaries and a release origin, not on a worktree
    // agent session, so it must not require model credentials or skill discovery.
    if cfg.command == "update" {
        return update::command(&cfg);
    }
    if cfg.command == "dispatch" {
        return dispatch::run(&cfg);
    }
    if cfg.mcp_supervise {
        return mcp_supervisor::run(&cfg);
    }
    let _restricted_lock = if cfg.mcp_agent_only {
        mcp_supervisor::worker_lock(&cfg)?
    } else {
        None
    };
    let catalog = Catalog::load(&cfg)?;
    match cfg.command.as_str() {
        "skills" => {
            println!("{}", catalog.listing());
            Ok(())
        }
        "doctor" => doctor(&cfg, &catalog),
        "run" => {
            let prompt = cfg.prompt.as_ref().ok_or("no prompt supplied")?;
            mention_interrupted(&cfg);
            let mut agent = agent::Agent::new(&cfg, &catalog)?;
            // With a person at the terminal, an unclassified command is put to them
            // (on stderr) instead of being refused; with none, it is refused.
            if consent::TerminalConsent::available() {
                agent.set_consent(std::sync::Arc::new(consent::TerminalConsent));
            }
            let result = agent.run(prompt);
            report_turn(&agent, result)
        }
        "resume" => {
            let task_id = cfg
                .task_id
                .clone()
                .or_else(|| cfg.positional.first().cloned())
                .ok_or_else(|| {
                    let mut text = "resume requires a task id (--task or positional)".to_string();
                    let found = interrupted_tasks(&cfg);
                    if !found.is_empty() {
                        text.push_str(&format!(
                            "; interrupted in this worktree: {}",
                            found.join(", ")
                        ));
                    }
                    text
                })?;
            let mut agent = agent::Agent::resume(&cfg, &catalog, &task_id)?;
            if consent::TerminalConsent::available() {
                agent.set_consent(std::sync::Arc::new(consent::TerminalConsent));
            }
            let prompt = cfg
                .prompt
                .as_deref()
                .or_else(|| {
                    if cfg.task_id.is_some() {
                        cfg.positional.first().map(String::as_str)
                    } else {
                        cfg.positional.get(1).map(String::as_str)
                    }
                })
                .unwrap_or("Continue the resumed task from the saved checkpoint and complete remaining work.");
            let result = agent.run(prompt);
            report_turn(&agent, result)
        }
        "repl" => {
            mention_interrupted(&cfg);
            repl::run(&cfg, &catalog)
        }
        "ui" => ui::command(&cfg, &catalog),
        "sandbox" => match cfg.sub.as_deref() {
            Some("doctor") | None => print_json(&sandbox::doctor()),
            Some("check") => print_json(&sandbox::check(&cfg)),
            Some("run") => print_json(&sandbox::run(&cfg)?),
            Some(other) => Err(format!("unknown sandbox subcommand '{other}'")),
        },
        "plugins" => plugins_command(&cfg),
        "policy" => policy_command(&cfg),
        "exec" => exec_command(&cfg),
        "deliver" => deliver::command(&cfg, &catalog),
        "eval" => eval::command(&cfg, &catalog),
        "memory" => memory_command(&cfg),
        "undo" => undo_command(&cfg),
        "work" => work::command(&cfg, &catalog),
        "audit" => audit_command(&cfg),
        "inspect" => inspect_command(&cfg),
        "approvals" => approvals_command(&cfg),
        "budget" => budget_command(&cfg),
        "identity" => identity_command(&cfg),
        "contract" => contract_command(&cfg),
        "agent" | "alerts" | "wake" => print_json(&attention::command(&cfg)?),
        _ => Err("unrecognized command".into()),
    }
}

fn inspect_restored(cfg: &Config) -> JResult<()> {
    match (cfg.command.as_str(), cfg.sub.as_deref()) {
        ("audit", None | Some("verify")) => audit_command(cfg),
        ("recovery", None | Some("status")) => recovery_command(cfg),
        ("evidence", None) => evidence_command(cfg),
        ("inspect", None) => inspect_command(cfg),
        ("agent", Some("kill-switch")) if cfg.positional == ["status"] => {
            let record = jani_core::kill::is_killed(&cfg.state_dir, &cfg.tenant)?;
            print_json(&json!({"active": record.is_some(), "record": record}))
        }
        _ => Err("RESTORE_HOLD_ACTIVE: restored state is restricted to read-only inspection pending reconciliation".into()),
    }
}

fn recovery_command(cfg: &Config) -> JResult<()> {
    match cfg.sub.as_deref() {
        None | Some("status") => print_json(&recovery::status(&cfg.state_dir)?),
        Some(other) => Err(format!("unknown recovery subcommand '{other}'")),
    }
}

fn evidence_command(cfg: &Config) -> JResult<()> {
    let run_id = cfg
        .run_id
        .as_ref()
        .or_else(|| cfg.positional.first())
        .ok_or("evidence requires a run ID")?;
    print_json(&evidence::receipt_with_verifier_keys(
        &cfg.state_dir,
        run_id,
        &cfg.verifier_keys,
        &cfg.revoked_keys,
    )?)
}

fn doctor(cfg: &Config, catalog: &Catalog) -> JResult<()> {
    let identity = identity::load(cfg);
    let policy = PolicyEngine::load(cfg);
    let plugins = plugins::PluginRegistry::load(cfg);
    println!("Jani v{}", env!("CARGO_PKG_VERSION"));
    println!("Worktree: {}", cfg.root.display());
    println!(
        "Mode: {} (tenant {}, principal {})",
        cfg.mode.as_str(),
        cfg.tenant,
        cfg.principal
    );
    println!(
        "Identity: {}",
        match &identity {
            Ok(identity) => format!(
                "{} verified={} issuer={}",
                identity.principal, identity.verified, identity.issuer
            ),
            Err(error) => format!("ERROR: {error}"),
        }
    );
    println!(
        "Policy: {}",
        match &policy {
            Ok(policy) => policy.describe(),
            Err(error) => format!("ERROR: {error}"),
        }
    );
    println!("Discovered {} skills", catalog.skills.len());
    println!(
        "Plugins: {}",
        match &plugins {
            Ok(registry) => {
                if registry.plugins.is_empty() {
                    "none configured".to_string()
                } else {
                    format!(
                        "{} verified ({})",
                        registry.plugins.len(),
                        registry.capability_summary(
                            cfg,
                            &identity
                                .clone()
                                .unwrap_or_else(|_| identity::VerifiedIdentity::local(cfg))
                        )
                    )
                }
            }
            Err(error) => format!("ERROR: {error}"),
        }
    );
    println!(
        "Sandbox mode: {}; network: {}",
        cfg.sandbox_mode.as_str(),
        cfg.sandbox_net.as_str()
    );
    let backends = sandbox::doctor();
    if let Some(items) = backends
        .get("backends")
        .and_then(serde_json::Value::as_array)
    {
        let available = items
            .iter()
            .filter(|item| item.get("available").and_then(serde_json::Value::as_bool) == Some(true))
            .filter_map(|item| item.get("name").and_then(serde_json::Value::as_str))
            .collect::<Vec<_>>()
            .join(", ");
        println!("Sandbox backends: {available}");
    }
    println!(
        "Settings: {}",
        match (&cfg.settings_path, &cfg.settings_profile) {
            (Some(path), Some(profile)) => format!("{} (profile {profile})", path.display()),
            (Some(path), None) => path.display().to_string(),
            (None, _) => "none".to_string(),
        }
    );
    for warning in &cfg.settings_warnings {
        println!("Settings warning: {warning}");
    }
    println!("Model: {}", cfg.model);
    println!(
        "Model API: {} {} (output ceiling {} tokens)",
        cfg.protocol.as_str(),
        cfg.api_base,
        cfg.max_output_tokens
    );
    println!(
        "Model key: {} ({})",
        if cfg.api_key.is_some() {
            "SET"
        } else {
            "MISSING"
        },
        cfg.credential_origin
    );
    println!(
        "Permissions: {}",
        cfg.permissions
            .as_ref()
            .map(permissions::Policy::describe)
            .unwrap_or_else(|| "none (CLI grants and policy only)".into())
    );
    println!("Writes: {}; commands: {}", cfg.allow_write, cfg.allow_exec);
    println!(
        "Project instructions: {}",
        match instructions::load(&cfg.root, &|_| true) {
            _ if !cfg.project_instructions => "off (--no-project-instructions)".to_string(),
            instructions::Found::Nothing => "none".to_string(),
            instructions::Found::Loaded(found) => format!(
                "{} ({} bytes{})",
                found.file,
                found.text.len(),
                if found.truncated { ", cut off" } else { "" }
            ),
            instructions::Found::Refused { file, why } => format!("{file} not loaded: {why}"),
        }
    );
    println!(
        "Write scope: {}",
        if cfg.write_paths.is_empty() {
            "none".to_string()
        } else {
            cfg.write_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    for path in &cfg.write_paths {
        let mut origins = cfg
            .write_path_origins
            .iter()
            .filter(|(p, _)| p == path)
            .map(|(_, origin)| *origin)
            .collect::<Vec<_>>();
        origins.sort_unstable();
        origins.dedup();
        println!("Write scope source: {path:?}: {}", origins.join(", "));
    }
    println!("Execution mode: {}", cfg.exec_mode.as_str());
    println!(
        "Web fetch: {}",
        if cfg.allow_fetch.is_empty() {
            "off (name hosts with --allow-fetch)".to_string()
        } else {
            cfg.allow_fetch
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!(
        "Web search: {}",
        if fetch::search_key(cfg).is_some() {
            "Brave Search"
        } else if cfg.web_search {
            "unavailable (check BRAVE_SEARCH_API_KEY and workspace mode)"
        } else {
            "off (enable with --web-search)"
        }
    );
    let journal_path = cfg.state_dir.join(journal::JOURNAL_FILE);
    if journal_path.is_file() {
        let verification = journal::verify(&cfg.state_dir)?;
        println!(
            "Audit journal: {} events, chain_ok={}",
            verification
                .get("events")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            verification
                .get("ok")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        );
    } else {
        println!("Audit journal: not created yet");
    }
    Ok(())
}

fn plugins_command(cfg: &Config) -> JResult<()> {
    let registry = plugins::PluginRegistry::load(cfg)?;
    match cfg.sub.as_deref() {
        Some("list") | None => print_json(&registry.list()),
        Some("inspect") => {
            let id = cfg
                .positional
                .first()
                .ok_or("plugins inspect requires a plugin id")?;
            print_json(&registry.inspect(id)?)
        }
        Some("verify") => print_json(&registry.verify(cfg.positional.first().map(String::as_str))?),
        Some("invoke") => {
            let plugin_id = cfg
                .positional
                .first()
                .ok_or("plugins invoke requires PLUGIN_ID CAPABILITY [JSON_ARGS]")?;
            let capability = cfg
                .positional
                .get(1)
                .ok_or("plugins invoke requires CAPABILITY")?;
            let arguments: serde_json::Value = if let Some(path) = cfg.mcp_input_path.as_ref() {
                let raw = std::fs::read_to_string(path)
                    .map_err(|e| format!("cannot read arguments {}: {e}", path.display()))?;
                serde_json::from_str(&raw)
                    .map_err(|e| format!("invalid JSON arguments in {}: {e}", path.display()))?
            } else if let Some(inline) = cfg.positional.get(2) {
                serde_json::from_str(inline)
                    .map_err(|e| format!("invalid inline JSON arguments: {e}"))?
            } else {
                json!({})
            };
            let result =
                plugin_host::call(cfg, &registry, plugin_id, capability, &arguments, None)?;
            print_json(&serde_json::to_value(&result).map_err(|e| e.to_string())?)?;
            if result.status != types::tool_status::OK {
                return Err(result.error.unwrap_or_else(|| {
                    format!("plugin invocation finished with {}", result.status)
                }));
            }
            Ok(())
        }
        Some("catalog") => {
            let listing = plugin_install::list(cfg)?;
            print_json(&plugin_install::listing_json(cfg, &listing))
        }
        Some("install") => plugin_install_command(cfg),
        Some("uninstall") => {
            let id = cfg
                .positional
                .first()
                .ok_or("plugins uninstall requires a plugin id")?;
            let identity = identity::load(cfg)?;
            print_json(&plugin_install::uninstall(
                cfg,
                &plugin_install::PluginAdmin::new(cfg, &identity),
                id,
            )?)
        }
        Some(action @ ("enable" | "disable")) => {
            let id = cfg
                .positional
                .first()
                .ok_or_else(|| format!("plugins {action} requires a plugin id"))?;
            plugin_access_change(cfg, &registry, id, action, None)
        }
        Some("access") => {
            let id = cfg
                .positional
                .first()
                .ok_or("plugins access requires a plugin id")?;
            match cfg.positional.get(1) {
                None => {
                    let rule = plugin_access::load(&cfg.state_dir)?.rule(id);
                    print_json(&json!({"id": id, "summary": rule.summary(), "rule": rule}))
                }
                Some(action) => {
                    let who = cfg
                        .positional
                        .get(2)
                        .map(|w| plugin_access::Who::parse(w))
                        .transpose()?;
                    plugin_access_change(cfg, &registry, id, action, who)
                }
            }
        }
        Some("commands") => {
            let identity = identity::load(cfg)?;
            print_json(&registry.contributions(cfg, &identity))
        }
        Some("run") => {
            let identity = identity::load(cfg)?;
            let ident = cfg
                .positional
                .first()
                .ok_or("plugins run requires COMMAND [ARGUMENTS]")?;
            let (plugin, name) = registry.find_command(cfg, &identity, ident)?;
            let (_, command) = registry.command(&plugin, &name)?;
            let line = cfg.positional[1..].join(" ");
            let typed = plugin_ui::split_line(command, &line);
            print_shown(plugin_host::run_command(
                cfg, &registry, &plugin, &name, &typed, None,
            )?)
        }
        Some("panel") => {
            let ident = cfg
                .positional
                .first()
                .ok_or("plugins panel requires PLUGIN:PANEL")?;
            let (plugin, panel) = ident
                .split_once(':')
                .ok_or("name a panel as PLUGIN:PANEL")?;
            let identity = identity::load(cfg)?;
            registry.access_check(cfg, &identity, plugin)?;
            print_shown(plugin_host::load_panel(
                cfg, &registry, plugin, panel, None,
            )?)
        }
        Some(other) => Err(format!("unknown plugins subcommand '{other}'")),
    }
}

fn print_shown(shown: plugin_host::Shown) -> JResult<()> {
    match (shown.status, shown.rendered) {
        ("ok", Some(rendered)) => {
            println!("{}", plugin_ui::plain(&rendered));
            Ok(())
        }
        ("ok", None) => Ok(()),
        (_, _) => Err(shown
            .message
            .unwrap_or_else(|| format!("the plugin call finished with {}", shown.status))),
    }
}

fn plugin_access_change(
    cfg: &Config,
    registry: &plugins::PluginRegistry,
    id: &str,
    action: &str,
    who: Option<plugin_access::Who>,
) -> JResult<()> {
    if !registry.plugins.contains_key(id) {
        return Err(format!("'{id}' is not installed"));
    }
    let change = plugin_access::Change::parse(action, who)?;
    let identity = identity::load(cfg)?;
    let admin = plugin_install::PluginAdmin::new(cfg, &identity);
    let rule = admin.set_access(id, &change)?;
    print_json(&json!({"id": id, "summary": rule.summary(), "rule": rule}))
}

/// `jani plugins install ID [DIGEST]`. Without the digest it only shows what the
/// plugin is and asks for it; the digest is how you confirm you installed what you read.
fn plugin_install_command(cfg: &Config) -> JResult<()> {
    let id = cfg
        .positional
        .first()
        .ok_or("plugins install requires a plugin id")?;
    match cfg.positional.get(1) {
        Some(digest) => {
            let identity = identity::load(cfg)?;
            print_json(&plugin_install::install(
                cfg,
                &plugin_install::PluginAdmin::new(cfg, &identity),
                id,
                digest,
            )?)
        }
        None => {
            let listing = plugin_install::list(cfg)?;
            let view = plugin_install::listing_json(cfg, &listing);
            let entry = view["entries"]
                .as_array()
                .and_then(|entries| entries.iter().find(|e| e["id"] == json!(id)))
                .ok_or_else(|| format!("the catalog has no plugin '{id}'"))?;
            print_json(entry)?;
            Err(format!(
                "Review what it asks for above, then confirm with: jani plugins install {id} {}",
                entry["digest"].as_str().unwrap_or("DIGEST")
            ))
        }
    }
}

pub(crate) fn policy_explain(cfg: &Config) -> JResult<serde_json::Value> {
    let engine = PolicyEngine::load(cfg)?;
    let bundle = engine.effective.bundle.as_ref();
    Ok(json!({
        "summary": engine.describe(),
        "revision": engine.effective.revision,
        "tenant": engine.effective.tenant,
        "defaultSandboxProfile": engine.default_sandbox_profile().as_str(),
        "defaultNetwork": engine.default_network().as_str(),
        "data": engine.data_policy(),
        "budgets": engine.budget_limits(),
        "rules": bundle.map(|bundle| bundle.spec.rules.clone()).unwrap_or_default(),
        "deniedActions": bundle.map(|bundle| bundle.spec.denied_actions.clone()).unwrap_or_default(),
    }))
}

pub(crate) fn policy_check(
    cfg: &Config,
    action: &str,
    resource: &str,
) -> JResult<serde_json::Value> {
    let engine = PolicyEngine::load(cfg)?;
    let identity = identity::load(cfg)?;
    let (effect, risk) = action_profile(action);
    let request = ActionRequest {
        task_id: cfg.task_id.clone().unwrap_or_else(|| new_id("task")),
        invocation_id: new_id("inv"),
        tenant_id: identity.tenant.clone(),
        principal_id: identity.principal.clone(),
        action: action.to_string(),
        resource: resource.to_string(),
        effect,
        risk,
        arguments_digest: "policy-check".into(),
        idempotency_key: None,
    };
    serde_json::to_value(engine.evaluate(cfg, &request)).map_err(|e| e.to_string())
}

fn policy_command(cfg: &Config) -> JResult<()> {
    match cfg.sub.as_deref() {
        Some("explain") | None => print_json(&policy_explain(cfg)?),
        Some("check") => {
            let action = cfg
                .action
                .as_ref()
                .ok_or("policy check requires --action")?;
            let resource = cfg
                .resource
                .as_ref()
                .ok_or("policy check requires --resource")?;
            print_json(&policy_check(cfg, action, resource)?)
        }
        Some(other) => Err(format!("unknown policy subcommand '{other}'")),
    }
}

/// `jani exec rules | allow -- CMD | deny -- CMD | forget N | check -- CMD`
fn exec_command(cfg: &Config) -> JResult<()> {
    let argv = || -> JResult<Vec<String>> {
        if cfg.positional.is_empty() {
            return Err(
                "give the command after `--`, e.g. `jani exec allow -- cargo build`".into(),
            );
        }
        Ok(cfg.positional.clone())
    };
    let show = |rule: &execpolicy::Rule| {
        serde_json::json!({
            "effect": if rule.allow { "allow" } else { "deny" },
            "command": rule.argv.join(" "),
            "argv": rule.argv,
            "addedBy": rule.by,
            "added": rule.added,
        })
    };
    match cfg.sub.as_deref() {
        Some("rules") | None => {
            let rules = execpolicy::load_rules(&cfg.state_dir)?;
            print_json(&serde_json::json!({
                "mode": cfg.exec_mode.as_str(),
                "file": cfg.state_dir.join("exec-rules.json"),
                "rules": rules.iter().enumerate().map(|(i, r)| {
                    let mut v = show(r);
                    v["number"] = (i + 1).into();
                    v
                }).collect::<Vec<_>>(),
            }))
        }
        Some(which @ ("allow" | "deny")) => {
            let rule =
                execpolicy::add_rule(&cfg.state_dir, which == "allow", argv()?, &cfg.principal)?;
            print_json(&show(&rule))
        }
        Some("forget") => {
            let number: usize = cfg
                .positional
                .first()
                .and_then(|n| n.parse().ok())
                .ok_or("forget needs a rule number from `jani exec rules`")?;
            print_json(&show(&execpolicy::remove_rule(&cfg.state_dir, number)?))
        }
        Some("check") => {
            let argv = argv()?;
            let rules = execpolicy::load_rules(&cfg.state_dir)?;
            let profile = execpolicy::default_profile(cfg);
            let (confined, network_cut) = execpolicy::confinement(cfg, profile, cfg.sandbox_net);
            let verdict = execpolicy::classify(
                &argv,
                &execpolicy::Context {
                    cfg,
                    confined,
                    network_cut,
                    rules: &rules,
                    session: &[],
                },
            );
            let (outcome, why, suggest) = match verdict {
                execpolicy::Verdict::Allow(basis) => ("runs", basis.code().to_string(), Vec::new()),
                execpolicy::Verdict::Ask { reason, suggest } => {
                    ("asks the operator", reason, suggest)
                }
                execpolicy::Verdict::Deny { reason } => ("refused", reason, Vec::new()),
            };
            print_json(&serde_json::json!({
                "command": argv.join(" "),
                "outcome": outcome,
                "why": why,
                "wouldRemember": suggest.join(" "),
                "mode": cfg.exec_mode.as_str(),
                "sandbox": {"profile": profile.as_str(), "confined": confined, "networkCut": network_cut},
            }))
        }
        Some(other) => Err(format!("unknown exec subcommand '{other}'")),
    }
}

fn interrupted_tasks(cfg: &Config) -> Vec<String> {
    identity::load(cfg)
        .map(|identity| interrupted::list(cfg, &identity.tenant))
        .unwrap_or_default()
}

/// Print a finished turn, or say how to pick up one that was not.
fn report_turn(agent: &agent::Agent<'_>, result: JResult<String>) -> JResult<()> {
    if let Some(interrupted::Interruption::Kept(_)) = agent.interruption() {
        eprintln!(
            "jani: the completed steps are saved; `jani resume --task {}` continues them",
            agent.task_id()
        );
    }
    println!("{}", result?);
    Ok(())
}

/// Say that a task was cut short, so it is not silently left behind.
fn mention_interrupted(cfg: &Config) {
    if let Some(task) = interrupted_tasks(cfg).first() {
        eprintln!("jani: task {task} in this worktree was interrupted; `jani resume --task {task}` continues it");
    }
}

/// `jani undo [list] [--task ID] [--run ID]`
fn undo_command(cfg: &Config) -> JResult<()> {
    let identity = identity::load(cfg)?;
    let task = cfg
        .task_id
        .clone()
        .or_else(|| undo::latest_task(cfg, &identity.tenant))
        .ok_or("nothing to undo in this worktree")?;
    match cfg.sub.as_deref() {
        Some("list") => print_json(&serde_json::json!({
            "taskId": task,
            "turns": undo::turns(cfg, &identity.tenant, &task),
        })),
        None => {
            let mut journal =
                journal::Journal::open_with_anchor(&cfg.state_dir, cfg.audit_anchor.as_deref())?;
            let report = undo::undo(cfg, &identity.tenant, &task, cfg.run_id.as_deref())?;
            let body = report.to_json();
            journal.record(journal::EventInput {
                tenant_id: &identity.tenant,
                task_id: &task,
                run_id: &report.run,
                invocation_id: "runtime",
                actor_id: &identity.principal,
                worker_id: &identity.principal,
                action: tools::action::AGENT_UNDO,
                resource_digest: &types::sha256_hex(body.to_string().as_bytes()),
                decision: journal::decision::ALLOWED,
                reason_code: journal::reason::OPERATOR_UNDO,
                policy_revision: journal::RUNTIME_REVISION,
                approval_id: None,
                sandbox_receipt_id: None,
                data_classification: types::Classification::Internal,
            })?;
            print_json(&body)
        }
        Some(other) => Err(format!("unknown undo subcommand '{other}'")),
    }
}

/// `jani memory list | add TOPIC NOTE | forget ID`
fn memory_command(cfg: &Config) -> JResult<()> {
    let note_json = |n: &memory::Note| serde_json::json!({"id": n.id, "topic": n.topic, "note": n.note, "by": n.by, "ts": n.ts});
    match cfg.sub.as_deref() {
        Some("list") | None => print_json(&serde_json::json!({
            "file": cfg.state_dir.join("memory.jsonl"),
            "notes": memory::load(&cfg.state_dir).iter().map(note_json).collect::<Vec<_>>(),
        })),
        Some("add") => {
            let topic = cfg
                .positional
                .first()
                .ok_or("usage: jani memory add TOPIC NOTE")?;
            let note = cfg
                .positional
                .get(1)
                .ok_or("usage: jani memory add TOPIC NOTE")?;
            print_json(&note_json(&memory::add(
                &cfg.state_dir,
                topic,
                note,
                "operator",
            )?))
        }
        Some("forget") => {
            let id = cfg
                .positional
                .first()
                .and_then(|n| n.parse().ok())
                .ok_or("usage: jani memory forget ID")?;
            print_json(&note_json(&memory::forget(&cfg.state_dir, id)?))
        }
        Some(other) => Err(format!("unknown memory subcommand '{other}'")),
    }
}

fn audit_command(cfg: &Config) -> JResult<()> {
    match cfg.sub.as_deref() {
        Some("verify") | None => {
            let result = journal::verify(&cfg.state_dir)?;
            print_json(&result)?;
            if result.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                return Err("audit journal verification failed".into());
            }
            Ok(())
        }
        Some(other) => Err(format!("unknown audit subcommand '{other}'")),
    }
}

fn inspect_command(cfg: &Config) -> JResult<()> {
    let run_id = cfg
        .run_id
        .clone()
        .or_else(|| cfg.positional.first().cloned())
        .ok_or("inspect requires a run id (--run or positional)")?;
    let path = cfg.state_dir.join(journal::JOURNAL_FILE);
    let events = journal::read_verified_run(&path, &run_id)?;
    if events.is_empty() {
        return Err(format!("no journal events for run '{run_id}'"));
    }
    print_json(&json!(events))
}

fn approvals_command(cfg: &Config) -> JResult<()> {
    let mut store = approvals::ApprovalStore::open(&cfg.state_dir)?;
    match cfg.sub.as_deref() {
        Some("list") | None => print_json(&store.to_json()),
        Some("decide") => {
            let id = cfg
                .positional
                .first()
                .ok_or("approvals decide requires an approval id")?;
            if cfg.approve == cfg.reject {
                return Err("exactly one of --approve or --reject is required".into());
            }
            let identity = identity::load(cfg)?;
            if !identity.verified {
                return Err("approval decisions require a verified identity assertion".into());
            }
            let role = cfg
                .role
                .as_ref()
                .ok_or("--role is required to record an approval decision")?;
            let decided = store.decide_with_scopes(
                id,
                &identity.tenant,
                &identity.principal,
                &identity.subject_type,
                role,
                &identity.approval_scopes,
                cfg.approve,
            )?;
            print_json(&serde_json::to_value(decided).map_err(|e| e.to_string())?)
        }
        Some(other) => Err(format!("unknown approvals subcommand '{other}'")),
    }
}

fn budget_command(cfg: &Config) -> JResult<()> {
    match cfg.sub.as_deref() {
        Some("show") | None => {
            let task = cfg.task_id.as_ref().ok_or("budget show requires --task")?;
            let tenant = identity::load(cfg)
                .map(|id| id.tenant)
                .unwrap_or_else(|_| cfg.tenant.clone());
            print_json(&budget::show_for_tenant(&cfg.state_dir, &tenant, task)?)
        }
        Some(other) => Err(format!("unknown budget subcommand '{other}'")),
    }
}

fn identity_command(cfg: &Config) -> JResult<()> {
    match cfg.sub.as_deref() {
        Some("whoami") | None => {
            let identity = identity::load(cfg)?;
            print_json(&json!({
                "principal": identity.principal,
                "tenant": identity.tenant,
                "subjectType": identity.subject_type,
                "issuer": identity.issuer,
                "roles": identity.roles,
                "groups": identity.groups,
                "approvalScopes": identity.approval_scopes,
                "verified": identity.verified,
                "expiresAt": identity.expires_at,
            }))
        }
        Some(other) => Err(format!("unknown identity subcommand '{other}'")),
    }
}

fn contract_command(cfg: &Config) -> JResult<()> {
    match cfg.sub.as_deref() {
        Some("validate") | None => {
            let path = cfg
                .positional
                .first()
                .ok_or("contract validate requires a JSON file path")?;
            let contract = types::WorkContract::load(Path::new(path))?;
            for write_path in &contract.spec.write_paths {
                config::validate_relative(Path::new(write_path))?;
            }
            print_json(&json!({
                "ok": true,
                "contract": contract,
            }))
        }
        Some(other) => Err(format!("unknown contract subcommand '{other}'")),
    }
}
