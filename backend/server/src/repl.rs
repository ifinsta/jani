use crate::agent::Agent;
use crate::config::{Config, JResult};
use crate::skills::Catalog;
use serde_json::Value;
use std::io::{self, BufRead, IsTerminal, Write};

const BANNER_HEAD: &str = "Jani interactive terminal. Conversation is retained for this task.";
const BANNER_TAIL: &str = "Authority is fixed at startup; /mode changes how often Jani asks and /model switches model profiles. Restart to change write, command or policy scopes.";

fn banner() -> String {
    let names = COMMANDS
        .iter()
        .map(|command| format!("/{}", command.name))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{BANNER_HEAD}\nCommands: {names}\n{BANNER_TAIL}")
}

#[derive(Clone, Copy)]
pub(crate) struct Command {
    pub name: &'static str,
    pub usage: &'static str,
    pub summary: &'static str,
    pub requires_argument: bool,
    pub aliases: &'static [&'static str],
}

pub(crate) static COMMANDS: [Command; 15] = [
    Command {
        name: "help",
        usage: "",
        summary: "Show this help",
        requires_argument: false,
        aliases: &["?"],
    },
    Command {
        name: "status",
        usage: "",
        summary: "Show frozen authority, task, model and history size",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "model",
        usage: "[NAME]",
        summary: "Switch model or settings profile for later turns",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "mode",
        usage: "[MODE]",
        summary: "Show or switch the permission mode (manual, edit, plan, auto, bypass)",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "plugin",
        usage: "[NAME ARGS]",
        summary: "List plugins, run a plugin command or panel, or switch a plugin on or off",
        requires_argument: false,
        aliases: &["plugins"],
    },
    Command {
        name: "skills",
        usage: "",
        summary: "List discovered skills",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "inspect",
        usage: "[RUN_ID]",
        summary: "Show journal events (default: latest turn)",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "budget",
        usage: "",
        summary: "Show the persisted task budget",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "approvals",
        usage: "",
        summary: "List approval requests",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "approval",
        usage: "ID",
        summary: "Attach an approval a verified approver already decided",
        requires_argument: true,
        aliases: &[],
    },
    Command {
        name: "image",
        usage: "[FILE|clear]",
        summary: "Send a picture with your next prompt, or list what is waiting",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "undo",
        usage: "[RUN_ID]",
        summary: "Put back the files the latest turn changed",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "new",
        usage: "",
        summary: "Clear conversation history; task and budget continue",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "exit",
        usage: "",
        summary: "End the session",
        requires_argument: false,
        aliases: &[],
    },
    Command {
        name: "quit",
        usage: "",
        summary: "End the session (alias of /exit)",
        requires_argument: false,
        aliases: &[],
    },
];

pub(crate) fn help_text() -> String {
    let mut text = String::new();
    for command in &COMMANDS {
        let usage = if command.usage.is_empty() {
            String::new()
        } else {
            format!(" {}", command.usage)
        };
        let entry = format!("/{}{}", command.name, usage);
        text.push_str(&format!("{entry:<19}{}\n", command.summary));
    }
    text.push_str("\nAny other input is sent to the model as a task.");
    text
}

/// Command names for completion, derived from the single registry above.
pub(crate) fn command_names() -> [&'static str; COMMANDS.len()] {
    COMMANDS.map(|command| command.name)
}

pub(crate) enum Flow {
    Continue,
    Exit,
}

pub fn run(cfg: &Config, catalog: &Catalog) -> JResult<()> {
    let stdin = io::stdin();
    let mut agent = Agent::new(cfg, catalog)?;
    if stdin.is_terminal() && io::stdout().is_terminal() {
        return crate::tui::run(&mut agent, cfg, catalog);
    }
    if !stdin.is_terminal() {
        eprintln!(
            "jani: stdin is not a terminal; reading commands until EOF (use --print for a single task)"
        );
    } else {
        eprintln!("jani: stdout is not a terminal; using line mode");
    }
    if crate::consent::TerminalConsent::available() {
        agent.set_consent(std::sync::Arc::new(crate::consent::TerminalConsent));
    }
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    // Not `stdin.lock()`: a lock held across a turn would deadlock the terminal prompt,
    // which may read from stdin on terminals that are not consoles (see consent.rs).
    run_loop(
        &mut agent,
        catalog,
        io::BufReader::new(io::stdin()),
        &mut out,
        &mut err,
    )
}

fn run_loop<R: BufRead, O: Write, E: Write>(
    agent: &mut Agent<'_>,
    catalog: &Catalog,
    mut input: R,
    out: &mut O,
    err: &mut E,
) -> JResult<()> {
    writeln!(err, "{}", banner()).map_err(io_error)?;
    loop {
        write!(err, "jani> ").map_err(io_error)?;
        err.flush().map_err(io_error)?;
        let mut line = String::new();
        let read = input
            .read_line(&mut line)
            .map_err(|error| format!("cannot read input: {error}"))?;
        if read == 0 {
            writeln!(err).map_err(io_error)?;
            break;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('/') {
            match execute_command(agent, catalog, line) {
                Ok((Flow::Exit, _)) => break,
                Ok((Flow::Continue, text)) => {
                    if !text.is_empty() {
                        writeln!(out, "{text}").map_err(io_error)?;
                        out.flush().map_err(io_error)?;
                    }
                }
                Err(error) => writeln!(err, "jani: {error}").map_err(io_error)?,
            }
            continue;
        }
        match agent.run_turn(line) {
            Ok(answer) => {
                writeln!(out, "{}", answer.trim_end()).map_err(io_error)?;
                out.flush().map_err(io_error)?;
            }
            Err(error) => {
                writeln!(err, "jani: {error}").map_err(io_error)?;
                writeln!(
                    err,
                    "note: model context was restored to the last successful turn; earlier file or external tool effects may remain. Inspect audit/worktree before retrying."
                )
                .map_err(io_error)?;
            }
        }
        report_pending_approvals(agent, err)?;
    }
    Ok(())
}

pub(crate) fn execute_command(
    agent: &mut Agent<'_>,
    catalog: &Catalog,
    line: &str,
) -> Result<(Flow, String), String> {
    let body = line.trim_start_matches('/');
    let mut parts = body.splitn(2, char::is_whitespace);
    let name = parts.next().unwrap_or("").to_ascii_lowercase();
    let argument = parts.next().unwrap_or("").trim();
    let name = COMMANDS
        .iter()
        .find(|command| command.aliases.contains(&name.as_str()))
        .map(|command| command.name)
        .unwrap_or(name.as_str());
    let text = match name {
        "help" => help_text(),
        "exit" | "quit" => return Ok((Flow::Exit, String::new())),
        "new" => {
            agent.reset_conversation();
            format!(
                "Conversation cleared. Task {} and its budget continue.",
                agent.task_id()
            )
        }
        "status" => agent.status(),
        "model" => {
            if argument.is_empty() {
                let mut text = format!("Model: {}", agent.model());
                if let Some(profile) = agent.model_profile() {
                    text.push_str(&format!(" (profile {profile})"));
                }
                if agent.model_choices().is_empty() {
                    text.push_str(
                        "\nNo model profiles in settings; /model MODEL_ID uses the current API and key.",
                    );
                } else {
                    text.push_str("\nAvailable profiles:");
                    for choice in agent.model_choices() {
                        text.push_str(&format!("\n  {:<20} {}", choice.label, choice.model));
                    }
                    text.push_str("\nusage: /model PROFILE|MODEL");
                }
                text
            } else {
                agent.select_model(argument)?
            }
        }
        "mode" => {
            if argument.is_empty() {
                mode_listing(agent)
            } else if matches!(argument.to_ascii_lowercase().as_str(), "next" | "cycle") {
                let mode = agent.cycle_mode(true)?;
                crate::agent::mode_notice(mode)
            } else {
                agent.set_mode(argument)?
            }
        }
        "plugin" => agent.plugin_command(argument)?,
        "skills" => catalog.listing(),
        "image" => agent.images(argument)?,
        "undo" => agent
            .undo((!argument.is_empty()).then_some(argument))?
            .summary(),
        "budget" => write_json(&agent.budget()?)?,
        "inspect" => {
            let run_id = if argument.is_empty() {
                None
            } else {
                Some(argument)
            };
            write_json(&agent.inspect(run_id)?)?
        }
        "approvals" => write_json(&agent.approvals())?,
        "approval" => {
            if argument.is_empty() {
                return Err("usage: /approval APPROVAL_ID".into());
            }
            agent.attach_approval(argument)?
        }
        other => {
            return Err(format!("unknown command '/{other}'; /help lists commands"));
        }
    };
    Ok((Flow::Continue, text))
}

/// `/mode` with no argument: every mode this session may use, the live one marked.
pub(crate) fn mode_listing(agent: &Agent<'_>) -> String {
    let live = agent.mode();
    let mut text = format!("Permission mode: {}", live.label());
    for mode in agent.available_modes() {
        let mark = if mode == live { "*" } else { " " };
        text.push_str(&format!(
            "\n {mark} {:<20} {}",
            mode.label(),
            mode.summary()
        ));
    }
    text.push_str("\nusage: /mode manual|edit|plan|auto");
    if agent
        .available_modes()
        .contains(&crate::permissions::Mode::Bypass)
    {
        text.push_str("|bypass");
    }
    text
}

fn write_json(value: &Value) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|error| error.to_string())
}

fn report_pending_approvals(agent: &Agent<'_>, err: &mut impl Write) -> Result<(), String> {
    let pending = agent.pending_approvals();
    if pending.is_empty() {
        return Ok(());
    }
    for request in &pending {
        let id = request["approvalId"].as_str().unwrap_or("unknown");
        let capability = request["capability"].as_str().unwrap_or("unknown");
        let resource = request["resource"].as_str().unwrap_or("unknown");
        writeln!(err, "approval required: {id} ({capability} {resource})").map_err(io_error)?;
    }
    writeln!(
        err,
        "A verified approver must decide each request outside this session, then attach it with /approval <id>."
    )
    .map_err(io_error)
}

fn io_error(error: io::Error) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::io::Cursor;

    fn test_agent<'a>(cfg: &'a Config, catalog: &'a Catalog) -> Agent<'a> {
        Agent::new(cfg, catalog).unwrap()
    }

    fn workspace() -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "jani-repl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn the_command_index_matches_the_names_list() {
        assert!(COMMANDS
            .iter()
            .any(|command| command.requires_argument && command.name == "approval"));
    }

    #[test]
    fn every_listed_command_and_alias_dispatches() {
        let root = workspace();
        let mut cfg = Config::baseline();
        cfg.root = root.clone();
        cfg.state_dir = root.join("state");
        let catalog = Catalog::default();
        let mut agent = test_agent(&cfg, &catalog);
        for name in command_names()
            .iter()
            .chain(COMMANDS.iter().flat_map(|c| c.aliases.iter()))
        {
            if let Err(error) = execute_command(&mut agent, &catalog, &format!("/{name}")) {
                assert!(!error.starts_with("unknown command"), "/{name}: {error}");
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn banner_lists_every_command() {
        let banner = banner();
        for name in command_names() {
            assert!(banner.contains(&format!("/{name}")), "{banner}");
        }
    }

    #[test]
    fn help_lists_every_command_and_the_task_fallback() {
        let help = help_text();
        for name in command_names() {
            assert!(help.contains(&format!("/{name}")), "{help}");
        }
        assert!(help.contains("/inspect [RUN_ID]"), "{help}");
        assert!(help.contains("/approval ID"), "{help}");
        assert!(
            help.contains("Any other input is sent to the model"),
            "{help}"
        );
    }

    #[test]
    fn slash_commands_do_not_call_the_model() {
        let root = workspace();
        let mut cfg = Config::baseline();
        cfg.root = root.clone();
        cfg.state_dir = root.join("state");
        cfg.tenant = "t1".into();
        cfg.principal = "p1".into();
        cfg.task_id = Some("task-1".into());
        let catalog = Catalog::default();
        let mut agent = test_agent(&cfg, &catalog);

        let mut input = Cursor::new(b"/status\n/new\n/approval missing\n/budget\n/exit\n".to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_loop(&mut agent, &catalog, &mut input, &mut out, &mut err).unwrap();

        let out = String::from_utf8(out).unwrap();
        let err = String::from_utf8(err).unwrap();
        assert!(out.contains("Task: task-1"), "{out}");
        assert!(out.contains("Conversation cleared"), "{out}");
        assert!(out.contains("\"taskId\": \"task-1\""), "{out}");
        assert!(err.contains("unknown approval 'missing'"), "{err}");
        assert!(err.contains("jani> "), "{err}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_lines_are_ignored_and_eof_exits_cleanly() {
        let root = workspace();
        let mut cfg = Config::baseline();
        cfg.root = root.clone();
        cfg.state_dir = root.join("state");
        cfg.tenant = "t1".into();
        cfg.principal = "p1".into();
        let catalog = Catalog::default();
        let mut agent = test_agent(&cfg, &catalog);

        let mut input = Cursor::new(b"\n\n".to_vec());
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_loop(&mut agent, &catalog, &mut input, &mut out, &mut err).unwrap();
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("jani> "));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mode_command_lists_switches_cycles_and_refuses_bypass_without_the_flag() {
        use crate::permissions::{Mode, ModeCell};
        let root = workspace();
        let mut cfg = Config::baseline();
        cfg.root = root.clone();
        cfg.state_dir = root.join("state");
        cfg.permission_mode = std::sync::Arc::new(ModeCell::new(Mode::Manual, false));
        let catalog = Catalog::default();
        let mut agent = test_agent(&cfg, &catalog);

        let (_, listing) = execute_command(&mut agent, &catalog, "/mode").unwrap();
        assert!(listing.contains("* Manual"), "{listing}");
        assert!(listing.contains("Plan"), "{listing}");
        assert!(!listing.contains("Bypass"), "not offered: {listing}");

        let (_, text) = execute_command(&mut agent, &catalog, "/mode plan").unwrap();
        assert!(text.starts_with("Mode: Plan"), "{text}");
        assert_eq!(cfg.live_mode(), Mode::Plan);
        execute_command(&mut agent, &catalog, "/mode Edit automatically").unwrap();
        assert_eq!(cfg.live_mode(), Mode::AcceptEdits);
        execute_command(&mut agent, &catalog, "/mode next").unwrap();
        assert_eq!(cfg.live_mode(), Mode::Plan);

        let error = match execute_command(&mut agent, &catalog, "/mode bypass") {
            Ok(_) => panic!("bypass must be refused without the flag"),
            Err(error) => error,
        };
        assert!(
            error.contains("--dangerously-bypass-permissions"),
            "{error}"
        );
        assert_eq!(cfg.live_mode(), Mode::Plan, "a refusal changes nothing");
        assert!(execute_command(&mut agent, &catalog, "/mode nonsense").is_err());

        // Every accepted switch is in the audit chain; the refused one is not.
        let journal =
            std::fs::read_to_string(root.join("state").join(crate::journal::JOURNAL_FILE)).unwrap();
        assert_eq!(
            journal.matches("permission_mode_switched").count(),
            3,
            "{journal}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_model_is_told_the_live_mode_at_the_start_of_each_turn() {
        use crate::permissions::{Mode, ModeCell};
        let root = workspace();
        let mut cfg = Config::baseline();
        cfg.root = root.clone();
        cfg.state_dir = root.join("state");
        cfg.permission_mode = std::sync::Arc::new(ModeCell::new(Mode::Manual, false));
        let catalog = Catalog::default();
        let mut agent = test_agent(&cfg, &catalog);
        assert!(
            agent.status().contains("Permission mode: Manual"),
            "{}",
            agent.status()
        );
        assert!(agent.system_text().contains("- Permission mode: Manual:"));
        cfg.permission_mode.set(Mode::Plan).unwrap();
        assert!(agent.status().contains("Permission mode: Plan"));
        // The prompt is rewritten at the next turn, not left saying Manual.
        agent.refresh_mode_line();
        let text = agent.system_text();
        assert!(
            text.contains("- Permission mode: Plan: read-only"),
            "{text}"
        );
        assert!(!text.contains("Permission mode: Manual"), "{text}");
        assert_eq!(text.matches("Permission mode:").count(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }
}
