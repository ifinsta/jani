//! Claude-style project permission rules compiled from `.jani/settings.json`.
//!
//! Rules are a local narrowing layer, never an authority source. A settings
//! `allow` rule cannot enable a write or command that the operator did not
//! already enable on the CLI, and it cannot override a signed policy denial.
//! `deny` and `ask` only add refusal or approval requirements.

use crate::schema::{glob_match, glob_match_command};
use crate::types::Effect;

/// How much the operator is asked, never how much is allowed.
///
/// A mode decides whether Jani stops to ask before an edit or a command. It
/// cannot widen the ceilings fixed at startup (`--allow-write`, `--write-path`,
/// `--exec`), a signed policy or a work contract. The one deliberate exception
/// is [`Mode::Bypass`], which exists only when the operator typed
/// `--dangerously-bypass-permissions` on the command line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Ask before edits and before most commands ("Manual").
    #[default]
    Manual,
    /// Edit and delete files inside the write scope without asking ("Edit automatically").
    AcceptEdits,
    /// Read-only: explore and present a plan, change nothing.
    Plan,
    /// Run what deterministic rules classify as lower-risk, block the rest, rarely ask.
    Auto,
    /// No prompts and no startup ceilings; explicit denials and audit remain.
    Bypass,
}

impl Mode {
    /// Every mode, in the order Shift+Tab and the pickers cycle through them.
    pub const ALL: [Mode; 5] = [
        Mode::Manual,
        Mode::AcceptEdits,
        Mode::Plan,
        Mode::Auto,
        Mode::Bypass,
    ];

    /// Parse a settings or environment value. `bypassPermissions` is refused here:
    /// it can only be enabled by `--dangerously-bypass-permissions`.
    pub fn parse(value: &str) -> Result<Self, String> {
        match Self::parse_any(value)? {
            Self::Bypass => Err(
                "permission mode 'bypassPermissions' cannot come from settings or the environment; it is enabled only by --dangerously-bypass-permissions on the command line"
                    .into(),
            ),
            mode => Ok(mode),
        }
    }

    /// Parse a mode name including `bypassPermissions` (the caller must still
    /// require the explicit command-line acknowledgement).
    pub fn parse_any(value: &str) -> Result<Self, String> {
        match value {
            "default" | "manual" => Ok(Self::Manual),
            "acceptEdits" => Ok(Self::AcceptEdits),
            "plan" => Ok(Self::Plan),
            "auto" => Ok(Self::Auto),
            "bypassPermissions" => Ok(Self::Bypass),
            other => Err(format!(
                "unknown permission mode '{other}'; use manual, acceptEdits, plan or auto"
            )),
        }
    }

    /// Parse what a person types for `/mode` or picks in a menu: the stable
    /// identifiers plus the names shown in the interface, any case.
    pub fn from_input(value: &str) -> Result<Self, String> {
        let key: String = value
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        match key.as_str() {
            "manual" | "default" | "ask" => Ok(Self::Manual),
            "acceptedits" | "edit" | "edits" | "editautomatically" => Ok(Self::AcceptEdits),
            "plan" => Ok(Self::Plan),
            "auto" => Ok(Self::Auto),
            "bypass" | "bypasspermissions" | "bypassallpermissions" => Ok(Self::Bypass),
            _ => Err(format!(
                "unknown mode '{}'; use manual, edit, plan, auto or bypass",
                value.trim()
            )),
        }
    }

    /// The stable identifier used by flags, settings and the web API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "default",
            Self::AcceptEdits => "acceptEdits",
            Self::Plan => "plan",
            Self::Auto => "auto",
            Self::Bypass => "bypassPermissions",
        }
    }

    /// The name people see.
    pub fn label(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::AcceptEdits => "Edit automatically",
            Self::Plan => "Plan",
            Self::Auto => "Auto",
            Self::Bypass => "Bypass permissions",
        }
    }

    /// One line saying what the mode does, for pickers and `/mode`.
    pub fn summary(self) -> &'static str {
        match self {
            Self::Manual => "Jani will ask before edits and most commands",
            Self::AcceptEdits => "Jani will edit and delete project files without asking",
            Self::Plan => "Jani will explore the code and present a plan before editing",
            Self::Auto => {
                "Jani will run actions it judges lower-risk, block the rest, and rarely ask"
            }
            Self::Bypass => {
                "Jani will not ask, and the startup limits on edits and commands are lifted"
            }
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Manual => 0,
            Self::AcceptEdits => 1,
            Self::Plan => 2,
            Self::Auto => 3,
            Self::Bypass => 4,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::AcceptEdits,
            2 => Self::Plan,
            3 => Self::Auto,
            4 => Self::Bypass,
            _ => Self::Manual,
        }
    }
}

/// The live permission mode, shared by the broker and every interface.
///
/// Only the person at the keyboard or the token-protected workspace may call
/// [`ModeCell::set`]; the model has no tool that reaches it. Bypass is selectable
/// only when the process was started with the explicit bypass flag, so a running
/// session can never move itself into it.
#[derive(Debug)]
pub struct ModeCell {
    current: std::sync::atomic::AtomicU8,
    bypass_available: bool,
}

impl ModeCell {
    pub fn new(initial: Mode, bypass_available: bool) -> Self {
        let initial = if initial == Mode::Bypass && !bypass_available {
            Mode::Manual
        } else {
            initial
        };
        Self {
            current: std::sync::atomic::AtomicU8::new(initial.code()),
            bypass_available,
        }
    }

    pub fn get(&self) -> Mode {
        Mode::from_code(self.current.load(std::sync::atomic::Ordering::SeqCst))
    }

    pub fn bypass_available(&self) -> bool {
        self.bypass_available
    }

    /// The modes this process may switch between.
    pub fn available(&self) -> Vec<Mode> {
        Mode::ALL
            .into_iter()
            .filter(|mode| *mode != Mode::Bypass || self.bypass_available)
            .collect()
    }

    pub fn set(&self, mode: Mode) -> Result<(), String> {
        if mode == Mode::Bypass && !self.bypass_available {
            return Err(
                "Bypass permissions is not enabled for this session; restart Jani with --dangerously-bypass-permissions to allow it"
                    .into(),
            );
        }
        self.current
            .store(mode.code(), std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// The mode Shift+Tab would move to, without moving.
    pub fn peek_next(&self, forward: bool) -> Mode {
        let modes = self.available();
        let at = modes
            .iter()
            .position(|mode| *mode == self.get())
            .unwrap_or(0);
        if forward {
            modes[(at + 1) % modes.len()]
        } else {
            modes[(at + modes.len() - 1) % modes.len()]
        }
    }

    /// Move to the next (or previous) available mode and return it.
    pub fn cycle(&self, forward: bool) -> Mode {
        let next = self.peek_next(forward);
        self.current
            .store(next.code(), std::sync::atomic::Ordering::SeqCst);
        next
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Read,
    Write,
    Bash,
    Mcp,
}

impl Category {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Bash => "command",
            Self::Mcp => "MCP tool",
        }
    }
}

#[derive(Clone, Debug)]
struct Rule {
    category: Category,
    pattern: String,
    raw: String,
}

/// A tool call normalized for permission matching. Paths are worktree-relative.
#[derive(Clone, Debug)]
pub enum Request<'a> {
    Read {
        path: &'a str,
        directory: bool,
    },
    Write {
        path: &'a str,
    },
    Command {
        argv: Vec<String>,
    },
    /// A tool of a configured MCP server.
    Mcp {
        server: &'a str,
        tool: &'a str,
    },
}

impl Request<'_> {
    fn category(&self) -> Category {
        match self {
            Self::Read { .. } => Category::Read,
            Self::Write { .. } => Category::Write,
            Self::Command { .. } => Category::Bash,
            Self::Mcp { .. } => Category::Mcp,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No settings rule applies; operator flags and policy decide.
    Unrestricted,
    /// A settings allow rule matched. Outer layers still decide.
    Allow,
    /// A settings ask rule matched; an external approval is required.
    Ask { rule: String },
    /// A settings deny rule or the read-only plan mode refused the call.
    Deny { rule: String, reason: String },
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    mode: Mode,
    allow: Vec<Rule>,
    ask: Vec<Rule>,
    deny: Vec<Rule>,
}

impl Policy {
    pub fn compile(
        mode: Mode,
        allow: &[String],
        ask: &[String],
        deny: &[String],
    ) -> Result<Self, String> {
        Ok(Self {
            mode,
            allow: compile_rules("allow", allow)?,
            ask: compile_rules("ask", ask)?,
            deny: compile_rules("deny", deny)?,
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Settings that express intent to permit or approve edits, not deny-only rules.
    pub fn requests_write(&self) -> bool {
        self.mode == Mode::AcceptEdits
            || self
                .allow
                .iter()
                .chain(&self.ask)
                .any(|r| r.category == Category::Write)
    }

    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.ask.is_empty() && self.deny.is_empty()
    }

    pub fn describe(&self) -> String {
        format!(
            "mode={} allow={} ask={} deny={}",
            self.mode.as_str(),
            self.allow.len(),
            self.ask.len(),
            self.deny.len()
        )
    }

    pub fn check(&self, request: Option<&Request<'_>>, effect: Effect) -> Verdict {
        self.check_in_mode(request, effect, self.mode)
    }

    /// Decide one call under the live `mode`. `deny` rules apply in every mode,
    /// Bypass included: they are the operator's own explicit refusals.
    pub fn check_in_mode(
        &self,
        request: Option<&Request<'_>>,
        effect: Effect,
        mode: Mode,
    ) -> Verdict {
        if let Some(request) = request {
            if let Some(rule) = self
                .deny
                .iter()
                .find(|rule| rule.matches_with_ancestors(request, true))
            {
                return Verdict::Deny {
                    rule: rule.raw.clone(),
                    reason: format!("denied by settings permission rule '{}'", rule.raw),
                };
            }
        }

        if mode == Mode::Plan && !matches!(effect, Effect::Read | Effect::ModelInvoke) {
            return Verdict::Deny {
                rule: "defaultMode:plan".into(),
                reason: "plan mode is read-only; mutating actions are disabled".into(),
            };
        }

        let Some(request) = request else {
            return Verdict::Unrestricted;
        };

        // Bypass skips the narrowing `ask` and `allow` rules; `deny` already ran.
        if mode == Mode::Bypass {
            return Verdict::Unrestricted;
        }

        if let Some(rule) = self
            .ask
            .iter()
            .find(|rule| rule.matches_restrictive(request))
        {
            return Verdict::Ask {
                rule: rule.raw.clone(),
            };
        }

        let category = request.category();
        if self.allow.iter().any(|rule| rule.category == category) {
            return match self.allow.iter().find(|rule| rule.matches(request)) {
                Some(_) => Verdict::Allow,
                None => Verdict::Deny {
                    rule: format!("{} allowlist", category.as_str()),
                    reason: format!(
                        "settings allowlist does not include this {} action",
                        category.as_str()
                    ),
                },
            };
        }

        Verdict::Unrestricted
    }
}

fn compile_rules(section: &str, rules: &[String]) -> Result<Vec<Rule>, String> {
    rules.iter().map(|raw| compile_rule(section, raw)).collect()
}

fn compile_rule(section: &str, raw: &str) -> Result<Rule, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err(format!("permissions.{section} contains an empty rule"));
    }
    if text.chars().any(char::is_control) {
        return Err(format!(
            "permissions.{section} rule '{text}' contains control characters"
        ));
    }
    let open = text.find('(').ok_or_else(|| {
        format!("permissions.{section} rule '{text}' must look like Tool(pattern)")
    })?;
    if !text.ends_with(')') || open + 1 >= text.len() {
        return Err(format!(
            "permissions.{section} rule '{text}' must look like Tool(pattern)"
        ));
    }
    let tool = text[..open].trim().to_ascii_lowercase();
    let pattern = text[open + 1..text.len() - 1].trim();
    if pattern.is_empty() {
        return Err(format!(
            "permissions.{section} rule '{text}' has an empty pattern"
        ));
    }
    let category = match tool.as_str() {
        "read" | "list" => Category::Read,
        "write" | "edit" => Category::Write,
        "bash" | "command" => Category::Bash,
        "mcp" => Category::Mcp,
        other => {
            return Err(format!(
                "permissions.{section} rule '{text}' uses unsupported tool '{other}'; use Read, Write, Edit, Bash or Mcp"
            ))
        }
    };
    let pattern = match category {
        Category::Read | Category::Write => normalize_rule_path(section, text, pattern)?,
        Category::Bash => normalize_command_rule(section, text, pattern)?,
        Category::Mcp => {
            if pattern.chars().any(char::is_whitespace) {
                return Err(format!(
                    "permissions.{section} rule '{text}' must be Mcp(server) or Mcp(server__tool)"
                ));
            }
            pattern.to_string()
        }
    };
    Ok(Rule {
        category,
        pattern,
        raw: text.to_string(),
    })
}

fn normalize_rule_path(section: &str, raw: &str, pattern: &str) -> Result<String, String> {
    let mut normalized = pattern.replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    let normalized = normalized.trim_end_matches('/').to_string();
    if normalized.is_empty() {
        return Err(format!(
            "permissions.{section} rule '{raw}' has an empty path"
        ));
    }
    if normalized.starts_with('/')
        || normalized.starts_with("//")
        || normalized
            .split('/')
            .next()
            .is_some_and(|first| first.len() >= 2 && first.as_bytes()[1] == b':')
    {
        return Err(format!(
            "permissions.{section} rule '{raw}' must be relative to the worktree"
        ));
    }
    if normalized
        .split('/')
        .any(|part| part == ".." || part.is_empty())
    {
        return Err(format!(
            "permissions.{section} rule '{raw}' must not contain '..' or empty path segments"
        ));
    }
    Ok(normalize_path(&normalized))
}

fn normalize_command_rule(section: &str, raw: &str, pattern: &str) -> Result<String, String> {
    let pattern = pattern.split_whitespace().collect::<Vec<_>>().join(" ");
    if pattern.is_empty() || pattern.contains('\0') {
        return Err(format!(
            "permissions.{section} rule '{raw}' has an invalid command pattern"
        ));
    }
    Ok(pattern)
}

impl Rule {
    fn matches(&self, request: &Request<'_>) -> bool {
        self.matches_with_ancestors(request, false)
    }

    fn matches_restrictive(&self, request: &Request<'_>) -> bool {
        if let (Category::Bash, Request::Command { argv }) = (self.category, request) {
            return command_matches_argv(&self.pattern, argv, true);
        }
        self.matches(request)
    }

    fn matches_with_ancestors(&self, request: &Request<'_>, ancestor_rules: bool) -> bool {
        match (self.category, request) {
            (Category::Read, Request::Read { path, directory }) => {
                path_matches(&self.pattern, path, *directory, ancestor_rules)
            }
            (Category::Write, Request::Write { path }) => {
                path_matches(&self.pattern, path, false, false)
            }
            (Category::Bash, Request::Command { argv }) => {
                command_matches_argv(&self.pattern, argv, ancestor_rules)
            }
            // `server` names every tool of it; `server__pattern` names some.
            (Category::Mcp, Request::Mcp { server, tool }) => match self.pattern.split_once("__") {
                Some((name, tools)) => name == *server && glob_match(tools, tool),
                None => self.pattern == *server,
            },
            _ => false,
        }
    }
}

fn normalize_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    // Keep '..' intact: the external path boundary rejects traversal.
    let mut normalized = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/");
    if path.starts_with('/') {
        // Never turn an absolute path into a worktree-relative one.
        normalized.insert(0, '/');
    } else if normalized.is_empty() {
        normalized.push('.');
    }
    case_fold_path(normalized)
}

fn case_fold_path(path: String) -> String {
    #[cfg(windows)]
    {
        path.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        path
    }
}

fn has_glob(pattern: &str) -> bool {
    pattern.contains('*')
}

/// `ancestor_rules` is used for deny rules: denying `secrets` also denies a
/// directory listing of `secrets` and reads below `secrets/...`.
fn path_matches(pattern: &str, path: &str, directory: bool, ancestor_rules: bool) -> bool {
    let path = normalize_path(path);
    if glob_match(pattern, &path) {
        return true;
    }
    if !has_glob(pattern) && (path == pattern || path.starts_with(&format!("{pattern}/"))) {
        return true;
    }
    if directory {
        if glob_match(pattern, &format!("{path}/x")) {
            return true;
        }
        if ancestor_rules && !has_glob(pattern) && pattern.starts_with(&format!("{path}/")) {
            return true;
        }
    }
    false
}

/// Patterns are matched against individual argv elements, never a reconstructed
/// command line. A standalone run of stars spans zero or more arguments.
/// Restrictive rules also match long options with attached values and trailing
/// arguments after a final option, without widening grants.
fn command_matches_argv(pattern: &str, argv: &[String], restrictive: bool) -> bool {
    if argv.is_empty() {
        return false;
    }
    if pattern == "*" {
        return true;
    }
    let colon_prefix = pattern
        .strip_suffix(":*")
        .or_else(|| pattern.strip_suffix(" *"))
        .is_some_and(|prefix| !prefix.contains('*'));
    let (pattern, colon_suffix) = pattern
        .strip_suffix(":*")
        .map_or((pattern, false), |prefix| (prefix, true));
    let mut tokens: Vec<&str> = pattern.split_whitespace().collect();
    if colon_suffix {
        tokens.push("*");
    }
    if restrictive && tokens.last().is_some_and(|token| token.starts_with("--")) {
        tokens.push("*");
    }
    let mut states = vec![false; argv.len() + 1];
    states[0] = true;
    for (index, token) in tokens.iter().enumerate() {
        let mut next = vec![false; argv.len() + 1];
        if token.bytes().all(|byte| byte == b'*') {
            let mut reachable = false;
            for (j, state) in states.iter().enumerate() {
                reachable |= *state;
                next[j] = reachable;
            }
        } else {
            for (j, arg) in argv.iter().enumerate() {
                if !states[j] {
                    continue;
                }
                let attached_option = restrictive
                    && token.starts_with("--")
                    && arg
                        .strip_prefix(*token)
                        .is_some_and(|suffix| suffix.starts_with('='));
                let colon_match = colon_prefix
                    && index + 2 == tokens.len()
                    && arg
                        .strip_prefix(*token)
                        .is_some_and(|suffix| suffix.starts_with(':'));
                if glob_match_command(token, arg) || attached_option || colon_match {
                    next[j + 1] = true;
                }
            }
        }
        states = next;
    }
    states[argv.len()]
}

#[cfg(test)]
fn command_matches(pattern: &str, line: &str) -> bool {
    let argv = line
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    command_matches_argv(pattern, &argv, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(mode: Mode, allow: &[&str], ask: &[&str], deny: &[&str]) -> Policy {
        let owned = |items: &[&str]| {
            items
                .iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>()
        };
        Policy::compile(mode, &owned(allow), &owned(ask), &owned(deny)).unwrap()
    }

    fn read(path: &str) -> Request<'_> {
        Request::Read {
            path,
            directory: false,
        }
    }

    fn write(path: &str) -> Request<'_> {
        Request::Write { path }
    }

    fn command(line: &str) -> Request<'static> {
        Request::Command {
            argv: line.split_whitespace().map(str::to_owned).collect(),
        }
    }

    #[test]
    fn deny_wins_over_ask_and_allow() {
        let policy = policy(
            Mode::Manual,
            &["Read(./src/**)"],
            &["Read(./src/private/**)"],
            &["Read(./src/private/key.txt)"],
        );
        assert!(matches!(
            policy.check(Some(&read("src/private/key.txt")), Effect::Read),
            Verdict::Deny { .. }
        ));
        assert!(matches!(
            policy.check(Some(&read("src/private/notes.txt")), Effect::Read),
            Verdict::Ask { .. }
        ));
        assert_eq!(
            policy.check(Some(&read("src/main.rs")), Effect::Read),
            Verdict::Allow
        );
    }

    #[test]
    fn allow_is_a_per_category_allowlist() {
        let policy = policy(Mode::Manual, &["Bash(cargo test *)"], &[], &[]);
        assert_eq!(
            policy.check(Some(&command("cargo test --workspace")), Effect::Control),
            Verdict::Allow
        );
        assert_eq!(
            policy.check(Some(&command("cargo test")), Effect::Control),
            Verdict::Allow
        );
        assert!(matches!(
            policy.check(Some(&command("cargo fmt --check")), Effect::Control),
            Verdict::Deny { .. }
        ));
        // A Bash allowlist does not restrict reads.
        assert_eq!(
            policy.check(Some(&read("README.md")), Effect::Read),
            Verdict::Unrestricted
        );
    }

    #[test]
    fn plan_mode_blocks_mutations_but_not_reads() {
        let plan = policy(Mode::Plan, &[], &[], &[]);
        assert!(matches!(
            plan.check(Some(&write("src/main.rs")), Effect::LocalWrite),
            Verdict::Deny { .. }
        ));
        assert!(matches!(
            plan.check(Some(&command("cargo test")), Effect::Control),
            Verdict::Deny { .. }
        ));
        assert_eq!(
            plan.check(Some(&read("src/main.rs")), Effect::Read),
            Verdict::Unrestricted
        );
        assert!(matches!(
            plan.check(None, Effect::Control),
            Verdict::Deny { .. }
        ));
        assert!(matches!(
            plan.check(None, Effect::ExternalWrite),
            Verdict::Deny { .. }
        ));
        assert!(matches!(
            plan.check(None, Effect::Irreversible),
            Verdict::Deny { .. }
        ));
        assert_eq!(plan.check(None, Effect::ModelInvoke), Verdict::Unrestricted);
    }

    #[test]
    fn deny_reads_cover_directories_and_subtrees() {
        let policy = policy(Mode::Manual, &[], &[], &["Read(./secrets)"]);
        assert!(matches!(
            policy.check(Some(&read("secrets")), Effect::Read),
            Verdict::Deny { .. }
        ));
        assert!(matches!(
            policy.check(Some(&read("secrets/token.txt")), Effect::Read),
            Verdict::Deny { .. }
        ));
        let listing = Request::Read {
            path: "secrets",
            directory: true,
        };
        assert!(matches!(
            policy.check(Some(&listing), Effect::Read),
            Verdict::Deny { .. }
        ));
        assert_eq!(
            policy.check(Some(&read("src/main.rs")), Effect::Read),
            Verdict::Unrestricted
        );
    }

    #[test]
    fn repeated_separators_and_dot_components_cannot_bypass_path_rules() {
        let policy = policy(
            Mode::Manual,
            &[],
            &[],
            &["Read(./secrets/./**)", "Write(./secrets/./**)"],
        );
        for path in [
            "secrets/token.txt",
            "./secrets//token.txt",
            "secrets/./token.txt",
            ".//./secrets///./token.txt",
            r".\secrets\\.\token.txt",
        ] {
            assert!(
                matches!(
                    policy.check(Some(&read(path)), Effect::Read),
                    Verdict::Deny { .. }
                ),
                "read {path:?}"
            );
            assert!(
                matches!(
                    policy.check(Some(&write(path)), Effect::LocalWrite),
                    Verdict::Deny { .. }
                ),
                "write {path:?}"
            );
        }
        let listing = Request::Read {
            path: ".//secrets//./",
            directory: true,
        };
        assert!(matches!(
            policy.check(Some(&listing), Effect::Read),
            Verdict::Deny { .. }
        ));
    }

    #[test]
    fn normalization_preserves_traversal_and_absolute_paths() {
        assert_eq!(
            normalize_path("src//./../secrets/key.txt"),
            "src/../secrets/key.txt"
        );
        assert_eq!(normalize_path("./../src/../key.txt"), "../src/../key.txt");
        assert_eq!(normalize_path("/src//./main.rs"), "/src/main.rs");
    }

    #[test]
    fn empty_and_dot_root_listings_match_a_worktree_wide_deny() {
        let policy = policy(Mode::Manual, &[], &[], &["Read(./**)"]);
        for path in ["", ".", "./", ".//./", r".\"] {
            assert_eq!(normalize_path(path), ".");
            let listing = Request::Read {
                path,
                directory: true,
            };
            assert!(
                matches!(
                    policy.check(Some(&listing), Effect::Read),
                    Verdict::Deny { .. }
                ),
                "root {path:?}"
            );
        }
    }

    #[test]
    fn leaf_and_subtree_denies_do_not_blanket_deny_root_listings() {
        for deny in [
            "Read(./secrets/key.txt)",
            "Read(./secrets/**)",
            "Read(./secrets)",
        ] {
            let policy = policy(Mode::Manual, &["Read(./**)"], &[], &[deny]);
            for path in ["", ".", "./"] {
                let listing = Request::Read {
                    path,
                    directory: true,
                };
                assert_eq!(policy.check(Some(&listing), Effect::Read), Verdict::Allow);
            }
            assert!(matches!(
                policy.check(Some(&read("secrets/key.txt")), Effect::Read),
                Verdict::Deny { .. }
            ));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_rule_and_request_paths_are_case_folded() {
        assert_eq!(
            normalize_rule_path("deny", "Read(./SÉCRETS/**)", "./SÉCRETS/**").unwrap(),
            "sécrets/**"
        );
        assert_eq!(normalize_path(r".\SÉCRETS\\.\KÉY.TXT"), "sécrets/kéy.txt");
        let policy = policy(
            Mode::Manual,
            &["Read(./SRC/**)", "Write(./SRC/**)"],
            &["Read(./SRC/PRIVATE/**)"],
            &[
                "Read(./SRC/PRIVATE/KÉY.TXT)",
                "Write(./SRC/PRIVATE/KÉY.TXT)",
            ],
        );
        for path in [
            "src/private/kéy.txt",
            r"Src\Private\Kéy.Txt",
            "SRC/PRIVATE/KÉY.TXT",
        ] {
            assert!(matches!(
                policy.check(Some(&read(path)), Effect::Read),
                Verdict::Deny { rule, .. } if rule == "Read(./SRC/PRIVATE/KÉY.TXT)"
            ));
            assert!(matches!(
                policy.check(Some(&write(path)), Effect::LocalWrite),
                Verdict::Deny { rule, .. } if rule == "Write(./SRC/PRIVATE/KÉY.TXT)"
            ));
        }
        assert!(matches!(
            policy.check(Some(&read("sRc/pRiVaTe/notes.txt")), Effect::Read),
            Verdict::Ask { .. }
        ));
        assert_eq!(
            policy.check(Some(&read("sRc/main.rs")), Effect::Read),
            Verdict::Allow
        );
        assert_eq!(
            policy.check(Some(&write("sRc/main.rs")), Effect::LocalWrite),
            Verdict::Allow
        );
    }

    #[test]
    fn bash_generic_wildcards_cross_slashes_and_preserve_precedence() {
        for pattern in ["git * --force", "git ** --force", "git *** --force"] {
            assert!(command_matches(pattern, "git push origin/main --force"));
            assert!(!command_matches(
                pattern,
                "git push origin/main --force-with-lease"
            ));
        }
        assert!(command_matches("echo *?", "echo origin/main?"));
        assert!(!command_matches("echo *?", "echo origin/mainx"));
        let policy = policy(
            Mode::Manual,
            &["Bash(git *)"],
            &["Bash(git * --force-with-lease)"],
            &["Bash(git * --force)"],
        );
        assert!(matches!(
            policy.check(
                Some(&command("git push origin/main --force")),
                Effect::Control
            ),
            Verdict::Deny { .. }
        ));
        assert!(matches!(
            policy.check(
                Some(&command("git push origin/main --force-with-lease")),
                Effect::Control
            ),
            Verdict::Ask { .. }
        ));
        assert_eq!(
            policy.check(Some(&command("git push origin/main")), Effect::Control),
            Verdict::Allow
        );
    }

    #[test]
    fn adversarial_argv_option_matrix() {
        let policy = policy(
            Mode::Manual,
            &["Bash(git *)"],
            &["Bash(git * --force-with-lease)"],
            &["Bash(git * --force)"],
        );
        let mut cases = 0;
        for before in 0..16 {
            for after in 0..16 {
                for option in ["--force", "--force=true"] {
                    let mut argv = vec!["git".to_owned(), "push".to_owned()];
                    argv.extend((0..before).map(|i| format!("before-{i}")));
                    argv.push(option.to_owned());
                    argv.extend((0..after).map(|i| format!("after-{i}")));
                    let req = Request::Command { argv };
                    assert!(
                        matches!(
                            policy.check(Some(&req), Effect::Control),
                            Verdict::Deny { .. }
                        ),
                        "{before}/{after}/{option}"
                    );
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 512);
        println!("adversarial argv matrix: {cases} cases");
    }

    #[test]
    fn argv_boundaries_and_restrictive_option_matching() {
        let policy = policy(
            Mode::Manual,
            &["Bash(git *)", "Bash(echo hello world)"],
            &["Bash(git * --force-with-lease)"],
            &["Bash(git * --force)"],
        );
        for argv in [
            vec!["git", "push", "--force", "origin"],
            vec!["git", "--force", "push", "origin"],
            vec!["git", "push", "--force=true"],
        ] {
            let req = Request::Command {
                argv: argv.into_iter().map(str::to_owned).collect(),
            };
            assert!(matches!(
                policy.check(Some(&req), Effect::Control),
                Verdict::Deny { .. }
            ));
        }
        let req = Request::Command {
            argv: vec!["echo".into(), "hello world".into()],
        };
        assert!(matches!(
            policy.check(Some(&req), Effect::Control),
            Verdict::Deny { .. }
        ));
        let req = Request::Command {
            argv: vec!["git".into(), "push".into(), "--force-with-lease=ref".into()],
        };
        assert!(matches!(
            policy.check(Some(&req), Effect::Control),
            Verdict::Ask { .. }
        ));
    }

    #[test]
    fn claude_style_command_prefixes_match() {
        for pattern in ["cargo test:*", "cargo test *"] {
            for line in ["cargo test", "cargo test target/debug", "cargo test:unit"] {
                assert!(command_matches(pattern, line));
            }
            assert!(!command_matches(pattern, "cargo tests target/debug"));
            assert!(!command_matches(pattern, "cargo test-other"));
        }
        let policy = policy(
            Mode::Manual,
            &["Bash(cargo test:*)", "Bash(git status *)"],
            &[],
            &[],
        );
        assert_eq!(
            policy.check(Some(&command("cargo test --all")), Effect::Control),
            Verdict::Allow
        );
        assert_eq!(
            policy.check(Some(&command("git status --short")), Effect::Control),
            Verdict::Allow
        );
        assert!(matches!(
            policy.check(Some(&command("git status")), Effect::Control),
            Verdict::Allow
        ));
        assert!(matches!(
            policy.check(Some(&command("git push origin main")), Effect::Control),
            Verdict::Deny { .. }
        ));
    }

    #[test]
    fn malformed_and_bypass_rules_fail_closed() {
        assert!(Mode::parse("bypassPermissions")
            .unwrap_err()
            .contains("--dangerously-bypass-permissions"));
        assert!(Policy::compile(Mode::Manual, &["Read(./.env".into()], &[], &[]).is_err());
        assert!(Policy::compile(Mode::Manual, &["Fetch(https://x)".into()], &[], &[]).is_err());
        assert!(Policy::compile(Mode::Manual, &["Read(/etc/passwd)".into()], &[], &[]).is_err());
        assert!(Policy::compile(Mode::Manual, &["Read(./../outside)".into()], &[], &[]).is_err());
        assert!(Policy::compile(Mode::Manual, &["Bash()".into()], &[], &[]).is_err());
    }

    #[test]
    fn write_intent_distinguishes_settings_from_denials() {
        assert!(policy(Mode::AcceptEdits, &[], &[], &[]).requests_write());
        assert!(policy(Mode::Manual, &["Write(./src/**)"], &[], &[]).requests_write());
        assert!(policy(Mode::Manual, &[], &["Edit(./src/**)"], &[]).requests_write());
        assert!(!policy(Mode::Manual, &[], &[], &["Write(./src/**)"]).requests_write());
        assert!(!policy(Mode::Manual, &["Read(./src/**)"], &[], &[]).requests_write());
        assert!(!policy(Mode::Plan, &[], &[], &[]).requests_write());
    }

    #[test]
    fn accepting_edits_does_not_grant_writes_by_itself() {
        let policy = policy(Mode::AcceptEdits, &[], &[], &[]);
        assert_eq!(
            policy.check(Some(&write("src/main.rs")), Effect::LocalWrite),
            Verdict::Unrestricted
        );
    }

    #[test]
    fn directory_listing_does_not_inherit_allow_from_child_and_wildcard_prefix_respects_glob() {
        let policy = policy(Mode::Manual, &["Read(./src/main.rs)"], &[], &[]);
        let listing = Request::Read {
            path: "src",
            directory: true,
        };
        assert!(matches!(
            policy.check(Some(&listing), Effect::Read),
            Verdict::Deny { .. }
        ));
        assert!(!command_matches("git * status *", "git"));
        assert!(command_matches(
            "git * status *",
            "git -c foo status --short"
        ));
    }

    // ---- the live mode cell -------------------------------------------------

    #[test]
    fn a_session_without_the_bypass_flag_can_never_enter_bypass() {
        let cell = ModeCell::new(Mode::Manual, false);
        let error = cell.set(Mode::Bypass).unwrap_err();
        assert!(
            error.contains("--dangerously-bypass-permissions"),
            "{error}"
        );
        assert_eq!(cell.get(), Mode::Manual);
        assert!(!cell.available().contains(&Mode::Bypass));
        // A full lap of Shift+Tab never lands on Bypass either.
        let mut seen = Vec::new();
        for _ in 0..8 {
            seen.push(cell.cycle(true));
        }
        assert!(!seen.contains(&Mode::Bypass), "{seen:?}");
        // Even constructing it in Bypass falls back, so a bug upstream cannot start there.
        assert_eq!(ModeCell::new(Mode::Bypass, false).get(), Mode::Manual);
    }

    #[test]
    fn with_the_bypass_flag_the_cycle_visits_every_mode_and_wraps() {
        let cell = ModeCell::new(Mode::Manual, true);
        let order: Vec<Mode> = (0..5).map(|_| cell.cycle(true)).collect();
        assert_eq!(
            order,
            vec![
                Mode::AcceptEdits,
                Mode::Plan,
                Mode::Auto,
                Mode::Bypass,
                Mode::Manual
            ]
        );
        assert_eq!(cell.cycle(false), Mode::Bypass, "backwards wraps");
        assert_eq!(cell.peek_next(true), Mode::Manual, "peeking does not move");
        assert_eq!(cell.get(), Mode::Bypass);
    }

    #[test]
    fn settings_and_environment_names_cannot_select_bypass_but_the_flag_parser_can_name_it() {
        for name in ["default", "manual", "acceptEdits", "plan", "auto"] {
            assert!(Mode::parse(name).is_ok(), "{name}");
        }
        assert!(Mode::parse("bypassPermissions").is_err());
        assert_eq!(Mode::parse_any("bypassPermissions"), Ok(Mode::Bypass));
        assert!(Mode::parse("yolo").is_err());
        // What people type for /mode.
        assert_eq!(
            Mode::from_input("Edit automatically"),
            Ok(Mode::AcceptEdits)
        );
        assert_eq!(Mode::from_input("  PLAN "), Ok(Mode::Plan));
        assert_eq!(Mode::from_input("bypass"), Ok(Mode::Bypass));
        assert!(Mode::from_input("everything").is_err());
        for mode in Mode::ALL {
            assert_eq!(Mode::parse_any(mode.as_str()), Ok(mode), "round trip");
        }
    }

    #[test]
    fn bypass_skips_ask_and_allow_narrowing_but_never_deny() {
        let policy = policy(
            Mode::Manual,
            &["Read(./src/**)"],
            &["Write(./src/**)"],
            &["Write(./src/locked/**)"],
        );
        let ask = policy.check_in_mode(Some(&write("src/a.rs")), Effect::LocalWrite, Mode::Manual);
        assert!(matches!(ask, Verdict::Ask { .. }), "{ask:?}");
        let bypass =
            policy.check_in_mode(Some(&write("src/a.rs")), Effect::LocalWrite, Mode::Bypass);
        assert_eq!(bypass, Verdict::Unrestricted);
        let locked = policy.check_in_mode(
            Some(&write("src/locked/a.rs")),
            Effect::LocalWrite,
            Mode::Bypass,
        );
        assert!(matches!(locked, Verdict::Deny { .. }), "{locked:?}");
    }

    #[test]
    fn mcp_rules_name_a_server_or_its_tools() {
        let policy = Policy::compile(
            Mode::Manual,
            &[],
            &["Mcp(tracker__create_*)".into()],
            &["Mcp(files)".into()],
        )
        .unwrap();
        let call = |server, tool| Request::Mcp { server, tool };
        assert!(matches!(
            policy.check(Some(&call("files", "read")), Effect::Control),
            Verdict::Deny { .. }
        ));
        assert!(matches!(
            policy.check(Some(&call("tracker", "create_issue")), Effect::Control),
            Verdict::Ask { .. }
        ));
        assert_eq!(
            policy.check(Some(&call("tracker", "list")), Effect::Control),
            Verdict::Unrestricted
        );
    }
}
