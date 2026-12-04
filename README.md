# Jani

**Engineering with boundaries. Execution with evidence.**

Jani is an open-source, Rust-native coding agent for working inside a Git worktree under explicit operator authority. It can read files and skills, consult a configured model, propose changes and run separately authorised tools. A Rust execution broker mediates operations against scopes, policy, data-egress rules, approvals and budgets, recording what happened in an audit journal.

**Start safely:** follow the [read-only quick start](#quick-start), inspect active authority with `jani doctor`, and use the interactive terminal to explore your repository before granting any write or command rights.

**Current status: supervised prototype — not enterprise certified or production-validated.** Windows Job Objects are not filesystem/network confinement, the macOS (Seatbelt) and Windows (AppContainer) sandbox backends are new and have had no escape audit, only signed sidecar plugins can execute (and that path is untested in CI), resuming an ended process runs nothing again, and no live-provider engineering session is recorded. See [validation evidence](VALIDATION.md) and [security boundaries](SECURITY.md) before allowing untrusted command execution.

**Read-only run diagnostics:** `jani recovery status` identifies unfinished runs; `jani evidence RUN_ID` exports an audit-only receipt. Neither command resumes work or independently verifies the requested engineering outcome.

**Development direction:** [product and execution excellence programme](docs/PRODUCT_EXECUTION_PROGRAM.md) · [engineering roadmap](docs/ROADMAP.md) · [release acceptance](docs/RELEASE_ACCEPTANCE.md). For Windows contributors, [the phase-1 verification script](tools/verify_tui_phase1.ps1) runs the source gates and terminal probe without installing or publishing.

**Browser workspace:** `jani ui` opens a loopback-only, token-protected view of runs, broker decisions, approvals, the audit journal, recovery, policy, evidence, Mirror, agents, Lab, system status, native tools and an interactive session. It uses the process's own frozen authority and never widens it. See the [web workspace guide](docs/WEB_WORKSPACE.md). A prototype single-container hosted deployment with ifinsta sign-in lives in [`cloud/`](cloud/README.md); it is not production ready.

**Self-improvement experiments (limited):** [Jani Lab](docs/LAB.md) exposes evidence-linked hypotheses and comparison of independent signed test receipts. It cannot execute trials, sign evidence, approve patches or deploy. The feature is advisory and not production-certified.

**Telemetry:** Edge is the operational telemetry owner. Jani consumes scoped observations through [Edge integration](docs/EDGE_OBSERVABILITY.md). The historical [JSMT/1 specification](https://github.com/ifinsta/jani/blob/48aa48c584dfeeb3d0661164dda9beac8f7a2b3c/protocol/jsmt/v1/SPEC.md) is accessible only in immutable Git history; the old probe and gateway are no longer built or supported from main. Production migration remains independently gated.

## Choose your path

| If you want to... | Start with |
| --- | --- |
| Install the binary | [Install](#install) |
| Try it safely in a few minutes | [Quick start](#quick-start) |
| Look at the browser workspace first | [See it](#see-it) |
| Understand what stops a bad edit or command | [How authority works](#how-authority-works) |
| Review the security posture | [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) |
| See exactly what is tested and what is not | [VALIDATION.md](VALIDATION.md) and [docs/TESTING.md](docs/TESTING.md) |
| Assess enterprise or release readiness | [docs/PROJECT_CONTRACT.md](docs/PROJECT_CONTRACT.md), [docs/RELEASE_ACCEPTANCE.md](docs/RELEASE_ACCEPTANCE.md), [implementation review](docs/jani_enterprise_proposals/IMPLEMENTATION_REVIEW.md) |
| Change the code | [CONTRIBUTING.md](CONTRIBUTING.md) |
| See what changed | [CHANGELOG.md](CHANGELOG.md) |
| Browse every subsystem document | [docs/INDEX.md](docs/INDEX.md) |

## See it

`jani ui` opens a local browser workspace. These pictures are of a seeded, fictional project and a scripted offline model, not of live work; [`tools/ui_screenshots.py`](tools/ui_screenshots.py) regenerates them from the real binary.

**Today** is one box to ask for work, with anything waiting on you and your recent work underneath.

![Today: a greeting, one box to ask for work, a decision waiting for you and recent work](docs/images/ui-today.png)

**You follow the thinking, not the machinery.** While Jani works, each thing it finds becomes a point joined to what led there: the files it surveyed, what a file defines, what a search matched, whether a check passed. Open any point in place, or spread the whole line of thought out and wander through it. A Progress panel keeps each request, the step under way and everything used within reach.

![Explore: one point opened into its parts, with what was found beside it](docs/images/ui-explore.png)

**Approvals happen in the conversation.** You allowed one edit inside the folder you named. Running `cargo test` is a separate decision, so Jani stops and asks again. Nothing has run until you choose, and your choice is recorded in Proof.

![Approving an edit: what would be removed and added, before anything is written, with the plan and its progress beside it](docs/images/ui-change.png)

![Work: Jani asks before running a command; Allow once, Allow for this session, Always allow, Deny](docs/images/ui-approval.png)

| | |
| --- | --- |
| ![Work: a finished answer with a diff, in light mode](docs/images/ui-work.png) | ![Work: the same answer in dark mode](docs/images/ui-work-dark.png) |
| ![Tasks: each task keeps its place and has a short title taken from what you asked](docs/images/ui-tasks.png) | ![Proof: a plain record of who did what, with a check that nothing was altered](docs/images/ui-proof.png) |

The same workspace fits a phone-width window:

<img src="docs/images/ui-phone.png" alt="The workspace in a 390 px wide window" width="300">

Regenerate every image with `python tools/ui_screenshots.py` after `cargo build -p jani` and `python -m pip install -r tools/requirements-browser.txt`. It uses a throw-away repository and state directory and touches none of yours.

## What Jani is, and is not

Jani is a standalone coding agent. The agent loop, tool dispatch, workspace handling, policy checks and model client are Rust. It works directly in a Git worktree and reads installed `SKILL.md` guidance on demand; any collaboration workflow is an external process invoking Jani, not part of its privilege model.

Jani is **not** a production hosted control plane (`cloud/` is a one-container prototype), a multi-agent runtime (coordination between agents is external to this binary), an OS sandbox on every platform, or an unattended operator for many users. What exists today, and where it stops:

- **Identity:** enterprise mode verifies signed identity assertions (issuer, tenant, principal, expiry, nonce replay protection), and the `cloud/` prototype signs people in through ifinsta-auth against ifinsta accounts. There is no qualified production identity provider integration and no external entitlement (Authority) service.
- **Coordination:** state is local SQLite. There is no distributed coordinator and no cross-host lease or fencing.
- **Checkpoints:** a task's conversation is saved during each turn, with secrets scrubbed, and `jani resume --task ID` continues it, including after the process died. A stopped turn or a provider failure keeps the completed steps; a turn a rule blocked is removed. The web workspace lists what was interrupted, and a `/goal` resumes with the files it still has to read. Nothing is run again, and a call without a result is reported as having an unknown outcome. A queued `work` task whose worker died mid-way is quarantined, not replayed.
- **Plugins:** only signed sidecar plugins can run, brokered through bubblewrap on Linux. WASM and builtin plugin types are declared but not executable. The end-to-end test of the sidecar path is skipped in CI because it needs a bubblewrap host. Plugins can be installed from a signed catalog (`--plugin-catalog`), switched on or off per person and team, and add declarative commands and panels to the workspace; see [Plugin runtime](docs/integrations/PLUGIN_RUNTIME.md).
- **Unattended work:** `jani work run --watch` keeps polling the queue and runs tasks inside their granted authority with nobody present. It is a local worker, not a managed service.

These are stated limits, not hidden fallbacks. Several controls are tested to fail closed when a requirement is unavailable; this page does not claim that every control does.

## Install

From a clone, on Windows x64:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

The installer reads `releases/latest.json`, selects the artifact for your host, verifies its SHA-256 digest, refuses a mismatch, and copies the binary to `%LOCALAPPDATA%\Jani\bin`. If that directory is not already on `PATH`, it asks before changing your user environment: answer `y`, pass `-AddToPath` to add it without prompting, or pass `-NoPath` to skip the question. A non-interactive run without `-AddToPath` never modifies `PATH`. It does not configure credentials or grant write or command authority, and release binaries are unsigned. Layout, manual verification and the release process are in [releases/README.md](releases/README.md).

To build and install from source instead, on any supported platform:

```powershell
cargo install --path backend/server --locked
```

## Quick start

**Prerequisites**

- Rust 1.95.0, pinned by [rust-toolchain.toml](rust-toolchain.toml).
- A provider implementing OpenAI-compatible `POST /chat/completions` tool calling, plus an API key and a tool-capable model ID.
- Python 3.11 only if you want to run the synthetic corpus tooling.

If you installed the release binary above, skip the build and go to Configure.

**Build and verify**

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo build --release -p jani
./target/release/jani --version
```

On Windows use `target\release\jani.exe`. If Cargo is missing, follow the official [Rust installation instructions](https://www.rust-lang.org/tools/install).

**Configure and run read-only**

```bash
export JANI_API_KEY=YOUR_PROVIDER_API_KEY
export JANI_MODEL=YOUR_TOOL_CAPABLE_MODEL
./target/release/jani doctor
./target/release/jani --print "Map the main modules and their risks. Do not edit anything."
```

`doctor` prints the worktree, discovered skills, model configuration, settings source and active permissions. `JANI_API_BASE` defaults to `https://api.openai.com/v1`; point it at another compatible endpoint if needed. A model call may incur provider charges.

**Continue a conversation interactively**

```bash
./target/release/jani
```

Run `jani` with no arguments from a terminal to open a full-screen interactive session: scrollable conversation transcript, multi-line input box, frozen-authority meta line, key hints and a status bar. While a turn runs, the meta line shows the current step and tool activity, finished tools appear as transcript entries, the answer previews as rendered Markdown, and each block of model reasoning stays folded behind `▸ think` until you click it or press `Ctrl+T`. The view follows the newest line; `PgUp`/`PgDn`, the mouse wheel, and `Home`/`End` with an empty input scroll the transcript and a scrollbar shows where you are. Type a task and press Enter, or type `/` on an empty input to open a command palette that filters as you type and runs the highlighted command with Enter (`Tab` fills the name, `Esc` closes). `/model` opens a picker for the settings profiles, or switches to a raw model ID typed into the filter; Enter applies the choice to the running session and the journal records the switch. `jani repl` opens the same session explicitly. When stdin is not a terminal, bare `jani` prints help instead, so scripts and pipes keep their previous behavior; with redirected stdin or stdout the session falls back to a line-mode prompt.

The session keeps history across turns under one task ID and one run ID per turn. Authority is fixed when the session opens, so restart Jani to change write, command or policy scopes; the model is runtime state and can be switched with `/model` without restarting. Slash commands such as `/status`, `/model`, `/undo`, `/image`, `/budget`, `/inspect`, `/new` and `/exit` are listed by `/help`. Approvals remain external: a gated tool call reports the request ID, a verified approver decides it outside the session, and `/approval ID` attaches the decision. See the [command-line reference](docs/CLI_REFERENCE.md#interactive-terminal).

**Reach further only when you ask**

```bash
./target/release/jani --allow-fetch docs.rs --image screenshot.png --print "Why does this layout break?"
./target/release/jani resume --task TASK_ID   # continue a task whose process ended
./target/release/jani undo                    # put back the files the latest turn changed
```

Web fetch reaches only the hosts you name. Images need a model that accepts them. MCP servers come from `mcp.json` beside your user settings. See [web fetch](docs/CLI_REFERENCE.md#web-fetch), [images](docs/CLI_REFERENCE.md#images) and [MCP servers](docs/CLI_REFERENCE.md#mcp-servers).

**Enable scoped work only when intended**

```bash
./target/release/jani --print "Implement the requested change, then run the tests" \
  --allow-write --write-path src --write-path tests --allow-exec
```

Writes require explicit relative scopes, and commands must match the allowlist. Use a disposable checkout or container for any run that executes project code.

## Settings

Settings hold model profiles, a model selector and Claude-style permission rules. Jani reads `<worktree>/.jani/settings.json` when present, otherwise the user-wide `~/.jani/settings.json` (`%USERPROFILE%\.jani\settings.json` on Windows); the first file found wins and files are not merged. A missing file is fine. Automatically discovered worktree files cannot set `apiBase` or `apiKeyEnv`, including in unused profiles: startup refuses them before contacting a provider. Put the example below in user settings, or review the project file and explicitly opt in with `--settings .jani/settings.json` or `JANI_SETTINGS`. Precedence is **CLI flag > environment variable > settings file > built-in default**.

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
      "apiKey": "sk-explicitly-configured-inline-key"
    }
  },
  "maxSteps": 20,
  "permissions": {
    "defaultMode": "default",
    "allow": ["Bash(cargo test *)", "Bash(cargo check *)"],
    "ask": ["Bash(git push *)"],
    "deny": ["Read(./.env)", "Read(./.env.*)"]
  }
}
```

The top-level `model` is a profile name or a raw model ID. `--model-profile deep` overrides it. Use `--settings FILE` or `JANI_SETTINGS` for a different file; `JANI_USER_SETTINGS` overrides the user-wide path. Relative paths resolve against the worktree.

Each profile may set `model`, `apiBase`, `apiKey`, `apiKeyEnv`, `protocol` (`openai` or `anthropic`) and `maxOutputTokens`. An inline `apiKey` is accepted for convenience but `doctor` warns that the file now holds a secret; prefer `apiKeyEnv`. Key values are never printed. Anthropic's Messages API is selected automatically for `api.anthropic.com`; `--protocol` or `JANI_PROTOCOL` overrides detection.

Permission rules use `Read(./path)`, `Write(./path)` and `Bash(command *)`. Evaluation is deny > plan read-only > ask > per-category allowlist. If any `allow` rule exists for a category, unmatched calls in that category are denied. These rules only narrow: they cannot enable a write or command that the CLI, contract or signed policy did not already permit, and `bypassPermissions` cannot be set in a settings file.

### Permission modes

Five modes change how often Jani asks. Switch with `Shift+Tab` in the terminal, `/mode` in any terminal session, or the mode picker in `jani ui`.

| Mode | What it does |
| --- | --- |
| Manual (default) | Asks before each edit and before any command that is not already allowed |
| Edit automatically | Edits inside the folders you allowed without asking; commands still ask |
| Plan | Read-only for every tool; Jani proposes a plan and cannot change anything |
| Auto | Decides by fixed rules and never asks: known build and test commands run, anything that would have asked is refused |
| Bypass permissions | Lifts the write-scope and command limits and the prompts for this run. Only with `--dangerously-bypass-permissions` at startup; refused under enterprise mode, a signed policy, identity or contract; every deny rule and the hard-deny list still apply |

A mode never grants what the startup flags did not (Bypass is the one deliberate exception), and the model can never switch modes. Details: [CLI reference](docs/CLI_REFERENCE.md#permission-modes). Unknown fields fail closed. The full example is [docs/schemas/settings.example.json](docs/schemas/settings.example.json); the JSON Schema is [docs/schemas/settings.schema.json](docs/schemas/settings.schema.json).

The worktree `.jani/settings.json` is unignored so a project can commit non-secret settings; journals, approvals and other state stay out of Git. The user-wide file is outside the repository and should be readable only by the operator.

## How authority works

Jani narrows authority at every layer. No layer can widen a layer above it, and none can be skipped by model text.

| Layer | What it decides | What it cannot do |
| --- | --- | --- |
| Operator flags | Whether writes or commands are allowed at all, and which relative paths or programs | Grant access outside its declared scopes (except `--dangerously-bypass-permissions`, local runs only) |
| Permission mode | How often Jani asks; Plan makes every tool read-only | Widen anything above it, and the model cannot change it |
| Work contract | Narrows the operator's allowed effects for one task | Widen operator or policy scope |
| Signed policy and identity | Tenant-bound allow/deny rules, risk tiers, approvals and budgets in enterprise mode | Be satisfied by an unsigned or wrong-tenant assertion |
| Mediating broker | Validates each call, enforces policy, scope and budget, journals before acting | Be bypassed by a tool, skill or model response |

Defaults are deny. Children run with argv only, no shell, bounded time and output, and no provider API key in their environment. Protected and symlinked paths are refused. Sandbox selection has no silent fallback: an unsatisfied isolation profile is an error, not a weaker mode.

## Capabilities at a glance

| Area | What exists | Boundaries |
| --- | --- | --- |
| Agent runtime | Bounded turn loop, OpenAI-compatible and Anthropic tool calling, `SKILL.md` and `AGENTS.md` guidance, paged read and search, exact-text edit, guarded write, commands, resume and undo | Guidance is advisory; undo covers `write` and `edit` only |
| Reach beyond the worktree | MCP servers you configure (local or streamable HTTP), web fetch from hosts you name, images from you or the worktree | Local MCP servers run unsandboxed; enterprise runs refuse configured servers and images |
| Governance | Default-deny PDP/PEP, signed tenant-bound policy and identity, narrowing work contracts, single-use approvals with exact binding | No IdP, policy admin API, role claims or key rotation |
| Data protection | Classification, secret/PII detection and redaction, per-request envelopes, fail-closed provider/region/purpose egress matrix | No tenant-partitioned or encrypted local state |
| Audit and budgets | Hash-chained journal (`jani audit verify`, `jani inspect RUN_ID`), persisted tool/time/token/USD ledgers | Provider billing remains authoritative; spend is not reconciled |
| Sandboxing | bubblewrap on supported Linux, Seatbelt on macOS, AppContainer on Windows (explicit); Windows Job Object for the process tree | Not escape-audited; no destination-level network allowlist; [platform differences](docs/PLATFORM_SUPPORT.md) |
| Lifecycle and alerts | Local `agent`, `alerts` and `wake` commands with durable attention state | Alerts never launch tools; wake is not durable model resume |
| Extensions | Mirror retrospective critique, signed MCP delegation gateway, 12 governed native tools, verified plugin manifests | Only signed sidecar plugins run; the signed gateway supports only authorized `tools/call`, and configured servers offer tools only |

Detailed contracts: [ARCHITECTURE](docs/ARCHITECTURE.md), [AUTHORIZATION MATRIX](docs/AUTHORIZATION_MATRIX.md), [TOOL EXECUTION CONTRACT](docs/TOOL_EXECUTION_CONTRACT.md), [AGENT LIFECYCLE](docs/AGENT_LIFECYCLE.md), [ATTENTION PROTOCOL](docs/ATTENTION_PROTOCOL.md), [MCP GOVERNANCE](docs/MCP_GOVERNANCE.md), [MIRROR](docs/MIRROR.md), [NATIVE TOOLS](docs/NATIVE_TOOLS.md), [PLUGIN RUNTIME](docs/integrations/PLUGIN_RUNTIME.md).

### Mirror and MCP in one minute

**Mirror** deterministically reviews Jani's recorded runs, compares timelines and saves evidence-linked proposals only when explicitly asked. It never executes or self-applies a recommendation. The `jani-mirror` package has no model-client or coordination dependency.
<!-- jani-claim: {"id":"README-MIRROR-ENGINE","kind":"source_contains","path":"backend/mirror/src/lib.rs","needle":"pub fn run_report("} -->

**MCP governance** is a signed, fail-closed delegation gateway: the initiator's verified identity and task roles must match an approved server contract, remote results need signed authorization and classification receipts, and agent invocations of user-only commit tools are always blocked. Only the explicitly authorized `tools/call` transport is available. Outside enterprise and signed MCP runs you can instead [configure ordinary MCP servers](docs/CLI_REFERENCE.md#mcp-servers); their calls go through the same broker.
<!-- jani-claim: {"id":"README-MCP-COMMIT-GUARD","kind":"source_contains","path":"backend/mcp/src/lib.rs","needle":"USER_COMMIT_REQUIRED"} -->

## Deliberate limits

- **Platform confinement differs.** bubblewrap confines files, network and processes on Linux hosts that support it. Seatbelt on macOS has no process-tree guarantee and relies on the deprecated `sandbox-exec`. AppContainer on Windows is used only when you ask for it, and tools installed for one user need a grant. The Windows Job Object, which `auto` uses there, bounds a process tree but is not an OS sandbox. One confinement test is not an escape audit.
- **Local MCP servers are not sandboxed.** A server you configure runs with your own authority.
- **Plugins execute only as signed Linux sidecars.** Manifests are signed and verified; only the sidecar runtime runs, and only with bubblewrap. There is no WASM or MCP plugin runtime, and no plugin has been run in CI.
- **No managed identity or policy control plane.** There is no IdP/SCIM, policy administration, key rotation/revocation, signed execution receipt or nonce replay cache; approval roles are caller-asserted.
- **Local state is plaintext.** Journal, approvals and budget ledgers are JSON in `--state-dir`, with no encryption, tenant partitioning, retention/erasure or external anchoring.
- **Signatures are not RFC 8785/JCS.** They cover this binary's `serde_json` field order, and no issuer CLI ships.
- **Allowlisted test commands are still code execution.** `cargo test`, `pytest`, `go test` or `npm test` can run malicious build scripts or test code. Use a container with restricted secrets and a disposable checkout.
- **Path checks can lose a race.** A hostile process replacing files concurrently needs OS ACLs or a sandbox, not path checks alone.
- **Resume is not replay.** A turn that stopped, or whose process ended, continues only when you ask, and nothing is run again. Alert leases are not process-ownership leases.
- **Budgets are ceilings, not billing.** `--max-steps` and persisted budgets bound what Jani attempts; the provider invoice remains authoritative.

## Repository map

| Path | Purpose |
| --- | --- |
| `backend/core/` | Shared contracts, configuration, settings, identity, policy and governance primitives |
| `backend/server/` | The `jani` executable, agent loop, tools and CLI |
| `backend/store/` | Durable transactional state, including the attention store |
| `backend/mirror/` | Deterministic retrospective critique of recorded runs |
| `backend/mcp/` | Signed MCP delegation and response-receipt gateway |
| `backend/native/` | Twelve bounded native tools exposed through `jani native` and the broker |
| `contract/` | Protocol definitions |
| `tools/` | Architecture, documentation and claims gates, plus release packaging |
| `synthetic/` | Deterministic fault-corpus generation and readiness evaluation |
| `docs/` | Normative contracts, schemas and subsystem guides |
| `claims/` | Generated documentation-claims register and open findings |
| `releases/` | Versioned binaries, SHA-256 checksums and manifests; `latest.json` drives the installer |
| `install.ps1` | One-command, checksum-verifying installer for the current host |

The root intentionally has no `src/` or `crates/`; this is a virtual Cargo workspace. See [WORKSPACE ARCHITECTURE](docs/WORKSPACE_ARCHITECTURE.md).

## Verification helpers

- **Documentation claims:** `cargo run -p jani-claims -- sync` refreshes `claims/`; `-- check` fails if the register is stale, and `-- strict` also fails on open deterministic findings.
- **Documentation manifest:** `python tools/doccheck.py` verifies the manifest, frontmatter, IDs and source/test references.
- **Synthetic corpus:** `python -m synthetic.generate generate --output synthetic/generated/full_5m` then `verify` builds and checks a deterministic 5,000,000-case corpus. This proves corpus integrity, **not** that Jani executed those cases. Use [synthetic/readiness.py](synthetic/readiness.py) with independent execution receipts; see [synthetic/README.md](synthetic/README.md).
- **Architecture gate:** `cargo run -p jani-check`.

## Documentation and license

Start at [docs/INDEX.md](docs/INDEX.md). Source code and executable tests are the implementation authority; proposals and AI-authored summaries are not. Jani is licensed under the [MIT License](LICENSE).
