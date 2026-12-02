---
id: JANI-SEC-002
title: "Authorization matrix"
status: implemented-partial
owner: backend/core
version: 1.0.0
last-reviewed: 2026-10-25
source:
  - backend/core/src/policy.rs
  - backend/core/src/config.rs
  - backend/server/src/workspace.rs
  - backend/server/src/broker.rs
  - backend/server/src/plugin_install.rs
  - backend/core/src/plugin_access.rs
tests:
  - backend/server/src/workspace.rs
  - backend/server/src/broker.rs
  - backend/server/tests/cli.rs
  - backend/server/tests/plugin_catalog.rs
---

# Authorization matrix

**Status: implemented-partial.** This contract describes existing boundaries alongside explicitly identified limitations.

Authorization is the intersection of operator ceilings, signed identity, signed policy, optional restricting work contract, task scope, capability and tool-specific restrictions.
## Operation matrix
| Action | Required authority | Responsible executor |
| --- | --- | --- |
| Worktree read | policy-approved scope and disclosure classification | Rust broker |
| Workspace write | operator opt-in, relative path scope, policy, required approval | Rust broker |
| Command execution | operator exec opt-in, command allowlist, risk profile and sandbox | Rust broker |
| Native metadata mutation | native operation policy, task/tenant identity | native bridge via broker or CLI |
| Permission mode switch (Manual, Edit automatically, Plan, Auto) | the person at the terminal or browser, within the startup mode set; journaled first | session UI only, never the model |
| Bypass permissions | `--dangerously-bypass-permissions` on the command line of a local, ungoverned run | operator only |
| Install or remove a plugin from a catalog | the operator at the terminal or a local browser; catalog and manifest signed by a `--plugin-key` publisher; artifact sha256 pinned; refused for governed runs and hosted workspaces; journaled first (`plugin.admin`) | operator only, never the model |
| Turn a plugin on or off, or limit it to people and teams | the operator; narrowing is always allowed, journaled first | operator only |
| Use a plugin (model, command or panel) | the verified identity must pass the plugin's access rule, then the usual broker checks for the capability | Rust broker (`plugin_not_available`) |
| Planner verification | signed human identity and explicit approval | human CLI only |
| MCP read/prepare | initiating user, signed delegation and server contract, signed result | governed MCP CLI |
| MCP user_commit | independently authenticated initiating human | source application only |
## Invariants
- Unknown actions or entitlements are denied; a wake event or text-labelled approval creates no authority.
- Signed grants cannot bypass a user-only commit restriction. Source servers must independently recheck current user rights.
- A plugin catalog adds no trust: its signature and every manifest in it must verify against roots the operator configured. Installing widens what can run, so it is refused wherever authority comes from a signed policy, identity or contract. Access rules only narrow, are read on every check, and fail closed when the rules file cannot be read. People and teams are only as strong as the identity they come from.
- A permission mode only changes how often Jani asks, except Bypass. Plan subtracts authority; no mode adds it without the startup flag.
- Bypass is refused for enterprise mode, signed policy, identity, work contracts and MCP contracts, never comes from settings or the environment, and keeps the hard-deny list, operator deny rules and the journal.
## Known limitations
- CLI approval roles are caller asserted; there is no centralized IdP, immutable key registry or real-time revocation broker.
## Acceptance
- Reject self-approval, stale grants, revoked source permissions, wrong tenant, untrusted receipt and user_commit from agent.
- Refuse Bypass from settings, the environment, a governed run or the model; refuse a mode switch that cannot be journaled.
- Refuse writes without the operator startup grant or outside its literal relative path scopes (unless the run was started with `--dangerously-bypass-permissions`). Explain how to restart with a valid grant without changing the decision or reason code; settings and contracts may still narrow access.

## Change control
Source modifications require documentation review and negative tests. Neither passing compilation nor an AI claim alone proves runtime enforcement.
