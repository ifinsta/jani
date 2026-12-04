---
id: JANI-OPS-002
title: "Configuration reference"
status: implemented-partial
owner: backend/core/src/config.rs
version: 1.4.0
last-reviewed: 2026-12-04
source:
  - backend/core/src/config.rs
  - backend/core/src/settings.rs
  - backend/core/src/mcp_servers.rs
  - backend/core/src/web.rs
  - backend/core/src/permissions.rs
tests:
  - backend/server/tests/web_fetch.rs
  - backend/server/tests/images.rs
  - backend/server/tests/mcp_servers.rs
---

# Configuration reference

Configuration is resolved in the Rust CLI parser. This page explains where values come from and what is rejected; it is not an independent source of defaults. When the parser and this page disagree, the parser and its tests win.

## How configuration is resolved

1. Built-in defaults.
2. User-wide settings from `~/.jani/settings.json` (`%USERPROFILE%\.jani\settings.json` on Windows).
3. Worktree settings from `<worktree>/.jani/settings.json`, or the file named by `--settings` / `JANI_SETTINGS`.
4. Environment variables.
5. CLI flags.

Each layer overrides the one below it. Settings files do not merge: Jani uses the first file found in the order explicit path, worktree file, user file, and ignores the others. A missing default settings file is fine; an explicitly named file that does not exist is an error. Relative settings and `JANI_USER_SETTINGS` paths resolve against the worktree selected by `--repo`. `JANI_USER_SETTINGS` overrides the user-wide path, which is useful for tests and non-standard home directories.

| Source | Selection | Missing behavior |
| --- | --- | --- |
| CLI | `--settings FILE` | Error |
| Environment | `JANI_SETTINGS` | Falls through to the worktree file |
| Default | `<worktree>/.jani/settings.json` | Falls through to the user file |
| User | `~/.jani/settings.json` (`JANI_USER_SETTINGS` overrides) | Ignored if absent |

A user-wide file is a convenience for personal defaults such as a model profile; project files shadow it entirely. An automatically discovered worktree file must not set `apiBase` or `apiKeyEnv`, at the top level or in any profile (even an unused one). Startup refuses such a file before resolving credentials or contacting a provider. Keep endpoint and credential bindings in user settings, or review the project file and explicitly select it with `--settings .jani/settings.json` or `JANI_SETTINGS` to opt in. User settings remain trusted when running from their home directory. Keep provider keys in environment variables or a user-only file, never in a committed worktree file.

## Settings file

The file is optional, capped at 128 KiB, and strict. Unknown fields fail closed. The version is `1`, keys are camelCase, and at most 32 model profiles may be defined. The shape follows Claude Code conventions: `$schema`, a top-level `model` selector and a `permissions` block. `$schema` is accepted for editor tooling and does not affect resolution.

```json
{
  "$schema": "./settings.schema.json",
  "version": 1,
  "model": "fast",
  "models": {
    "fast": {
      "model": "claude-sonnet-5-5",
      "apiBase": "https://api.anthropic.com/v1",
      "apiKeyEnv": "ANTHROPIC_API_KEY"
    },
    "deep": {
      "model": "gpt-5",
      "apiBase": "https://api.openai.com/v1",
      "apiKey": "explicitly-configured-inline-key"
    }
  },
  "maxSteps": 20,
  "permissions": {
    "defaultMode": "default",
    "allow": ["Bash(cargo test *)"],
    "ask": ["Bash(git push *)"],
    "deny": ["Read(./.env)", "Read(./.env.*)"]
  }
}
```

| Field | Required | Constraint |
| --- | --- | --- |
| `version` | Yes | Must be `1` |
| `$schema` | No | Short non-empty string, at most 512 bytes |
| `model` | No | Profile name or raw model ID, at most 256 bytes |
| `defaultModel` | When `models` is non-empty and `model` is absent | Must name an existing profile |
| `apiBase`, `apiKey`, `apiKeyEnv`, `protocol`, `maxOutputTokens` | No | Defaults inherited by profiles that do not set their own |
| `models` | No | Map of profile name to profile; at most 32 |
| Profile name | Yes, per entry | 1-64 characters: ASCII letters, digits, `-` or `_` |
| `models.<name>.model` | Yes | Non-empty model ID, at most 256 bytes |
| `models.<name>.apiBase` | No | Non-empty, no control characters; HTTPS unless loopback HTTP is explicitly allowed |
| `models.<name>.apiKey` | No | Non-empty, no whitespace or control characters, at most 8192 bytes; accepted, warned about, never printed |
| `models.<name>.apiKeyEnv` | No | Valid environment-variable name |
| `models.<name>.protocol` | No | `openai` or `anthropic` |
| `models.<name>.maxOutputTokens` | No | Integer from 1 through 200000 |
| `maxSteps` | No | Integer from 1 through 80 |
| `permissions.defaultMode` | No | `default` (same as `manual`), `acceptEdits`, `plan` or `auto`; `bypassPermissions` is refused here and in `JANI_PERMISSION_MODE`. See [permission modes](CLI_REFERENCE.md#permission-modes) |
| `permissions.allow`, `ask`, `deny` | No | Up to 128 rules each, at most 512 bytes per rule |

Select a profile with `--model-profile NAME`. Without it, a top-level `model` naming a profile applies, then `defaultModel`. A top-level `model` that does not name a profile is used as a raw model ID. Settings can change the model, API base, credential source, transport and step limit, add narrowing permission rules and choose the mode a session starts in; they cannot grant write or command authority. Order for the starting mode: `--permission-mode`, then `JANI_PERMISSION_MODE`, then `permissions.defaultMode`, then the surface default (`acceptEdits` for `run` and `--print`, `manual` for `repl`, the full-screen terminal and `ui`).

Permission rules use `Read(./path)`, `Write(./path)`, `Bash(command *)` and `Mcp(server)`. Evaluation is deny > plan read-only > ask > per-category allowlist; a `deny` on a directory covers its subtree. An `ask` match adds an external approval of class `settings-permission`; it cannot waive a policy approval. If any `allow` rule exists for a category, unmatched calls in that category are denied. Path rules reject absolute paths and `..`. Unsupported tools and malformed rules fail closed.

Rules map to the model-facing tools: `Read` covers `read`, `view_image`, `list` and `search` (directory), `Write` covers `write` and `edit`, `Bash` covers `command`, and `Mcp(server)` or `Mcp(server__tool*)` covers [MCP server](#mcp-servers) tools. No rule grants a fetch host. Native capabilities are separate `native.read` / `native.control` actions governed by the work contract and signed policy; their repository index excludes `.git`, `.jani`, `.env`, `target`, `claims`, generated directories and protected path components, but a project `Read` deny rule is not applied as an index filter.

The full example is [settings.example.json](schemas/settings.example.json) and the JSON Schema is [settings.schema.json](schemas/settings.schema.json); field notes and signing formats are in [schema notes](schemas/README.md). The worktree `.jani/settings.json` is unignored so a project can commit non-secret settings; journals, approvals and ledgers remain untracked, and the user-wide file lives outside the repository.

## Credentials

- A profile that sets `apiKeyEnv` reads that variable first. If it is unset, a profile with an inline `apiKey` uses that key; otherwise the key is reported missing, and Jani does not borrow `JANI_API_KEY` or `OPENAI_API_KEY` from another provider.
- A selected profile with an inline key and no `apiKeyEnv` uses the inline key rather than a generic environment key, so one provider's key is not sent to another endpoint.
- With no profile-bound credential, a run reads `JANI_API_KEY`, then `OPENAI_API_KEY`, then a top-level inline key.
- `JANI_MODEL` and `JANI_API_BASE` override the selected profile when set; CLI flags override both. `JANI_PROTOCOL` and `JANI_MAX_OUTPUT_TOKENS` behave the same way.
- When no protocol is configured, `api.anthropic.com` selects the Anthropic Messages API; every other base selects the OpenAI-compatible chat API.
- Inline keys are redacted from `Debug`, diagnostics and errors. `doctor` reports only the source (`settings (inline)`, `env NAME` or `missing`). Never commit a live key; prefer `apiKeyEnv` and a secret manager. Keep signing keys separate from verification keys and out of child environments and diagnostics.

## Workspace and effects

- `--repo` selects a worktree; `--state-dir` selects persistent state.
- `--allow-write` requires explicit relative `--write-path` scopes (or comma-separated `JANI_WRITE_PATHS`). There is no implicit full-repository editing. Scopes are literal paths, not globs. Write authority is frozen at startup: settings and slash commands cannot widen it; restart Jani to change the grant. Example: `jani repl --allow-write --write-path backend/core/src`. Use `jani doctor` with the same flags to inspect the configured scopes and their sources.
- `--plugin-dir DIR` loads signed plugin manifests from a folder. `--plugin-key ID:HEX` names a publisher you trust (repeatable). `--plugin-catalog SRC` (or `JANI_PLUGIN_CATALOG`) names a signed catalog, an `https://` address or a file, to install from; it requires at least one `--plugin-key`, can never add a trust root, and defaults `--plugin-dir` to `<state-dir>/plugins`. Who may use each plugin is kept in `<state-dir>/plugin-access.json`. Installing from a catalog is refused for governed runs and in a hosted workspace.
- `--allow-exec` permits only approved commands; `--exec-program` adds a constrained list of extra test runners.
- `JANI_WRITE_PATHS`, `JANI_EXEC_PROGRAMS` and `JANI_SKILL_DIRS` provide environment equivalents where supported.
- `JANI_UPDATE_SOURCE` supplies the release origin for `jani update`; `--source` overrides it. It selects where artifacts are fetched from and grants no workspace, model or authority settings. `JANI_UPDATE_KEYS` supplies comma-separated trusted Ed25519 release signers (`ID:HEX` or bare `HEX`); repeatable `--update-key` appends CLI trust roots. Update trust roots are never read from worktree settings. `JANI_UPDATE_RETRY_BASE_MS` tunes the exponential backoff base for update fetches (default 400; the cap is 8 seconds).

## Model requests and context

| Setting | Meaning |
| --- | --- |
| `--max-output-tokens N`, `JANI_MAX_OUTPUT_TOKENS`, settings `maxOutputTokens` | Output ceiling per reply. Anthropic requests default to 16,384. An OpenAI-compatible provider is sent a limit only when you set one |
| `--context-tokens N`, `JANI_CONTEXT_TOKENS` | Conversation kept before older tool output is cleared, 8,000 to 2,000,000 (default 65,536). Set it to what your model really accepts |
| `JANI_PROMPT_CACHE` | `off` stops marking Anthropic requests for prompt caching, which is otherwise on |
| `--no-project-instructions` | Do not show `AGENTS.md` or `CLAUDE.md` to the model |

## Reach beyond the worktree

These are operator inputs only. No worktree or settings file can add to them. The behaviour is described in the [command-line reference](CLI_REFERENCE.md#mcp-servers).

| Setting | Meaning |
| --- | --- |
| `--mcp-config FILE`, `JANI_MCP_CONFIG` | MCP server list; default `mcp.json` beside the user settings. `--no-mcp-servers` starts none |
| `--allow-fetch HOST`, `JANI_ALLOW_FETCH` (comma separated) | Hosts the `fetch` tool may read; both add up. At most 64 |
| `--image FILE` | Images for the first prompt of `run` or `repl`; at most 8 |
| `--vision`, `--no-vision`, `JANI_VISION=on\|off` | Whether the model takes images |

### MCP servers

Local stdio MCP entries may explicitly list `imageTools` to allow
one bounded inline PNG/JPEG image block from each named tool. This requires
explicit Jani `--vision`, remains unavailable in governed runs, and is
not accepted for HTTP MCP servers. Images can contain sensitive content;
use only approved sources and providers. See
[engineering runtime/browser](ENGINEERING_RUNTIME_BROWSER.md).

The file is strict JSON, at most 64 KB: `{"version": 1, "mcpServers": {NAME: {...}}}`, with at most 16 servers and names of 1 to 24 letters, digits or hyphens.

| Field | Meaning |
| --- | --- |
| `command`, `args` | A local server. Give either `command` or `url` |
| `env`, `inheritEnv` | Variables to set, and names to pass through, beyond a minimal base. Model credential names are refused |
| `runInWorktree` | Start in the worktree instead of beside this file |
| `url`, `bearerTokenEnv` | A streamable HTTP server: HTTPS, or HTTP to this machine; the token is read from the named variable |
| `tools` | Offer only these tools |
| `allow` | Tools that run without asking |
| `readOnly` | Tools you vouch only read: they run without asking, also in Plan mode |
| `timeoutSeconds` | Per request, default 60, at most 600 |
| `disabled` | Keep the entry without using it |

## Enterprise inputs

- Enterprise runs require a signed `--policy` with `--policy-key` trust roots, a signed `--identity` with `--identity-key` trust roots (separate from `--policy-key`), and a restricting `--contract`.
- `--revoked-key KEY_ID` rejects a signer across the configured policy, identity, plugin and verification-receipt trust lists. Known revoked IDs also deny the same public key under its other configured names. `--revoked-key sha256:HEX` pins the SHA-256 of the raw 32-byte Ed25519 public key and still works after an old ID is removed. Use distinct IDs for rotation overlap. [Key and issuer management](security/KEY_MANAGEMENT.md)
- `--audit-anchor PATH` appends hash-chained journal digests to an external append-only anchor sink, and `--verifier-key` checks signed `VerificationReceipt` files in `jani evidence`.
- `JANI_UPDATE_SOURCE` supports `--allow-insecure-local-update` only for explicit loopback plain-HTTP test origins.
- A work contract and enterprise policy narrow operator scope; neither can widen it. New actions, such as `repo.search`, `web.fetch` and `mcp.SERVER.TOOL`, are refused by a signed policy until a rule permits them.
- Enterprise and signed runs refuse images; enterprise and signed MCP runs refuse `--mcp-config`; `--mcp-agent-only` also refuses `--allow-fetch`.
- `--sandbox-mode` and network restrictions must not be used to weaken required confinement. `jani sandbox doctor` reports support, not certification.

## Operational rules

- No remote configuration control plane exists. Review every flag and its precedence directly against the parser when shipping a release.
- `--help` and `--version` return without reading credentials or settings, so a broken settings file cannot block diagnosis.
- Configuration errors fail closed rather than falling back to a less restrictive mode.

## Acceptance

Verify `--help` without credentials, rejection of invalid scopes or programs, refusal of enterprise runs missing required authority, refusal of unknown settings fields, `bypassPermissions` and malformed permission rules, profile selection without a settings file, CLI-over-environment-over-settings precedence, inline credentials accepted without ever appearing in output, and settings permits that cannot widen `--allow-write` or `--allow-exec`.

## Change control

Source changes require review against negative tests; model assessments do not replace execution evidence.
