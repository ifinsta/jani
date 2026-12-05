//! Tool-invocation and policy-action vocabulary shared across the workspace.
//!
//! The model catalog, broker, agent display and the policy/mirror matchers all
//! consume the same two vocabularies: the tool *names* sent over the wire and
//! the governed *action* identifiers recorded in decisions and the journal.
//! Keeping them here means adding a tool is a compile-time checklist instead
//! of a scavenger hunt through string literals in five files.

/// Governed action identifiers. `repo.write` is also matched by prefix for
/// scoped paths, so the prefix form lives beside the exact names.
pub mod action {
    pub const SKILL_READ: &str = "skill.read";
    pub const REPO_LIST: &str = "repo.list";
    pub const REPO_READ: &str = "repo.read";
    pub const REPO_SEARCH: &str = "repo.search";
    pub const REPO_WRITE: &str = "repo.write";
    pub const PLUGIN_WRITE: &str = "plugin.write";
    pub const NATIVE_READ: &str = "native.read";
    pub const NATIVE_CONTROL: &str = "native.control";
    pub const COMMAND_EXEC: &str = "command.exec";
    /// The agent saving a durable note about the project (see `memory.rs`).
    pub const MEMORY_WRITE: &str = "memory.write";
    /// The agent asking the operator a question instead of guessing.
    pub const AGENT_ASK: &str = "agent.ask";
    /// The agent showing the operator the steps it intends to take.
    pub const AGENT_CHECKLIST: &str = "agent.checklist";
    /// Prefix families and the internal model-call action.
    pub const EXTERNAL_PREFIX: &str = "external.";
    pub const CONNECTOR_PREFIX: &str = "connector.";
    /// `mcp.SERVER.TOOL`: a call to a configured MCP server.
    pub const MCP_PREFIX: &str = "mcp.";
    /// One page fetched from a host the operator allowed.
    pub const WEB_FETCH: &str = "web.fetch";
    pub const WEB_SEARCH: &str = "web.search";
    pub const MODEL_INVOKE: &str = "model.invoke";

    /// Whole-turn lifecycle actions recorded in the journal: produced by the
    /// agent loop and matched by evidence, recovery and the mirror report.
    pub const AGENT_RUN: &str = "agent.run";
    /// One model invocation inside a turn.
    pub const AGENT_MODEL: &str = "agent.model";
    /// The operator changed the permission mode, or started in Bypass.
    pub const AGENT_MODE: &str = "agent.mode";
    /// The project's instruction file entering the system prompt.
    pub const AGENT_INSTRUCTIONS: &str = "agent.instructions";
    /// A configured MCP server being started for the session.
    pub const AGENT_MCP: &str = "agent.mcp";
    /// The operator putting files back.
    pub const AGENT_UNDO: &str = "agent.undo";
    /// The operator installed or removed a plugin, or changed who may use one.
    pub const PLUGIN_ADMIN: &str = "plugin.admin";
    /// Mirror's second-run comparison grant.
    pub const MIRROR_COMPARE: &str = "mirror.compare";
    /// Recorded when a tool request fails argument validation.
    pub const TOOL_INVALID_ARGUMENTS: &str = "tool.invalid_arguments";
    /// An acceptance check the *operator side* ran after a delivery attempt. Never
    /// a model-invoked tool: the model cannot claim or forge one.
    pub const ACCEPTANCE_RUN: &str = "acceptance.run";
    /// The end of one delivery: its outcome, verified or not.
    pub const DELIVERY_RUN: &str = "delivery.run";
}

/// Tools the model may invoke. Matching on the enum is exhaustive, so a new
/// variant forces every dispatch site to take a position on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    SkillRead,
    List,
    Read,
    Search,
    Write,
    Edit,
    Command,
    NativeTool,
    Remember,
    Ask,
    Checklist,
    Plugin,
    /// Offered only when the run may send images.
    ViewImage,
    /// Offered only when the operator named hosts with `--allow-fetch`.
    Fetch,
    WebSearch,
    /// A tool of a configured MCP server. Its wire names are the server's
    /// (`mcp__SERVER__TOOL`), so it is not part of the fixed list.
    Mcp,
}

impl Tool {
    pub const ALL: &'static [Self] = &[
        Self::SkillRead,
        Self::List,
        Self::Read,
        Self::Search,
        Self::Write,
        Self::Edit,
        Self::Command,
        Self::NativeTool,
        Self::Remember,
        Self::Ask,
        Self::Checklist,
        Self::Plugin,
        Self::ViewImage,
        Self::Fetch,
        Self::WebSearch,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::SkillRead => "skill_read",
            Self::List => "list",
            Self::Read => "read",
            Self::Search => "search",
            Self::Write => "write",
            Self::Edit => "edit",
            Self::Command => "command",
            Self::NativeTool => "native_tool",
            Self::Remember => "remember",
            Self::Ask => "ask",
            Self::Checklist => "checklist",
            Self::Plugin => "plugin",
            Self::Fetch => "fetch",
            Self::WebSearch => "web_search",
            Self::ViewImage => "view_image",
            Self::Mcp => "mcp",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|tool| tool.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for tool in Tool::ALL {
            assert_eq!(Tool::from_name(tool.name()), Some(*tool));
        }
        assert_eq!(Tool::from_name("exec"), None);
    }
}
