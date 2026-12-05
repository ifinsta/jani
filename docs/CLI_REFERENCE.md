---
id: JANI-OPS-004
title: "Command-line reference"
status: implemented-partial
owner: backend/server
version: 1.6.0
last-reviewed: 2026-12-04
source:
  - backend/core/src/config.rs
  - backend/server/src/repl.rs
  - backend/server/src/tui.rs
  - backend/server/src/agent.rs
  - backend/server/src/dispatch.rs
  - backend/server/src/update.rs
  - backend/server/src/mcp_client.rs
  - backend/server/src/fetch.rs
  - backend/server/src/images.rs
  - backend/server/src/undo.rs
  - backend/server/src/instructions.rs
tests:
  - backend/server/tests/cli.rs
  - backend/server/tests/dispatch.rs
  - backend/server/tests/update_e2e.rs
  - backend/server/tests/e2e.rs
  - backend/server/tests/web_fetch.rs
  - backend/server/tests/images.rs
  - backend/server/tests/mcp_servers.rs
  - backend/server/tests/sandbox_confinement.rs
---

# Command-line reference

Use this page to find the command family or safety switch you need. It is an entry point, not a substitute for `jani --help` or the parser. When a flag's behavior or rejection rule matters, verify it against `backend/core/src/config.rs` and its tests.

## Command families

| Command | Purpose |
| --- | --- |
| `run` / `--print` | Execute a model-driven task subject to operator scope, policy and budgets |
| `resume --task TASK_ID` | Resume a checkpointed task (`TaskStore` SQLite state) with fenced epoch increment and idempotent side-effect tracking, including one whose process ended mid-turn. Bare `resume` names the interrupted tasks of this worktree. See [recovery](RECOVERY_AND_REPLAY.md#resuming-a-task-whose-process-ended) |
| `undo [list]` | Put back the files the latest turn changed with `write` or `edit` (`--task`, `--run` choose another); `list` shows what is kept |
| `verify --contract FILE` | Run model-free `acceptanceChecks` and write-scope checks via `jani-verifier` and optionally sign a `VerificationReceipt` |
| `dispatch --event FILE --contract FILE` | Claim an incoming webhook or schedule delivery once in the local task store, then launch the bounded task |
| `dispatch dry-run --event FILE --contract FILE` | Validate the event and work contract and show a redacted preview without claiming the delivery or calling a model |
| `repl`, bare `jani` | Open an interactive session that keeps conversation across turns under one task; bare `jani` does this only when stdin is a terminal, otherwise it prints help |
| `doctor`, `skills`, `sandbox`, `plugins`, `policy`, `audit`, `recovery status`, `evidence RUN_ID`, `inspect`, `approvals`, `budget`, `identity`, `contract` | Inspect configuration, unfinished runs, audited evidence and safety state. `plugins invoke` runs eligible sidecars on Linux with Bubblewrap. See [Plugins](#plugins). |
| `agent`, `alerts`, `wake` | Operate local attention state and org kill switch (`agent kill-switch enable\|clear\|status`); neither alerts nor wake automatically invokes a model |
| `ui` | Serve the local web workspace on loopback: run graph, approvals, journal, budgets and an interactive terminal; see [Web workspace](WEB_WORKSPACE.md) |
| `mirror` | Produce deterministic critique and evidence-linked proposals from recorded runs |
| `mcp` | Access governed MCP sources under signed contracts and task delegation. `mcp servers` starts the servers in `mcp.json` and lists their tools. See [MCP servers](#mcp-servers) |
| `sandbox doctor\|check`, `sandbox run --sandbox MODE -- PROGRAM ARGS` | Report sandbox backends, or run one command you typed under a confining backend to see what it allows. `run` refuses to run unconfined |
| `native TOOL OPERATION` | Run bounded indexing, planning, context, evidence, workspace and simulation operations |
| `update check\|install\|watch` | Deliver verified release-channel artifacts to this or other local agent binaries |
| `--version`, `--help` | Print version or help without reading credentials or settings |

## Plugins

| Command | What it does |
| --- | --- |
| `plugins [list]`, `inspect ID`, `verify [ID]` | What the registry holds and whether each manifest verifies. |
| `plugins catalog` | List the signed catalog named by `--plugin-catalog`, with each entry's state (`available`, `installed`, `update`, `changed`, `older`) and any problem. |
| `plugins install ID [DIGEST]` | Without a digest, show what the plugin asks for and stop. With the digest you read, install exactly that. The plugin arrives off. Journaled first; refused for governed runs. |
| `plugins uninstall ID` | Remove a plugin the catalog installed. |
| `plugins enable ID`, `plugins disable ID` | Turn a plugin on or off for everyone. |
| `plugins access ID [ACTION person:NAME\|team:NAME]` | Show who may use a plugin, or `allow`, `disallow`, `block`, `unblock` a person or team, or `everyone`. Blocking beats allowing. |
| `plugins commands` | The commands and panels the plugins you may use declare. |
| `plugins run COMMAND [ARGS]`, `plugins panel PLUGIN:PANEL` | Run a plugin's command or load its panel through the broker. |
| `plugins invoke PLUGIN CAPABILITY [JSON]` | Call a capability directly through the broker. |

Inside `jani repl` and the full-screen view, `/plugin` lists what you may use, `/plugin NAME ARGS` runs a command, `/plugin panel PLUGIN:PANEL` loads a panel, and `/plugin on|off ID` switches a plugin for everyone (refused in a hosted workspace). Catalog flags: `--plugin-catalog SRC` (or `JANI_PLUGIN_CATALOG`) and at least one `--plugin-key ID:HEX`; the managed folder defaults to `<state-dir>/plugins`. Plugins run in a sandbox, so use `--sandbox auto`.

## Model and settings switches

- `--settings FILE` loads settings from an explicit path. `JANI_SETTINGS` supplies the same path through the environment. Relative paths resolve against the worktree. An explicitly named missing file fails closed.
- Without `--settings` or `JANI_SETTINGS`, Jani reads `<worktree>/.jani/settings.json`, then the user-wide `~/.jani/settings.json` (`%USERPROFILE%\.jani\settings.json` on Windows). `JANI_USER_SETTINGS` overrides the user-wide path. Only the first file found is used; files are not merged. A missing default file is not an error.
- Automatically discovered worktree settings with `apiBase` or `apiKeyEnv` at the top level or in any profile are refused. Store those fields in user settings, or review the file and explicitly opt in with `--settings .jani/settings.json` or `JANI_SETTINGS`. User settings are not subject to this worktree restriction.
- `--model-profile NAME` selects a named profile from the settings file. Without it, a top-level `model` naming a profile applies, then `defaultModel`. Selecting a profile when no settings file exists is an error.
- `--model ID` overrides the selected profile's model. `--protocol openai|anthropic` and `--max-output-tokens N` override profile transport settings; `JANI_PROTOCOL` and `JANI_MAX_OUTPUT_TOKENS` are the environment equivalents.
- Precedence is **CLI flag > environment variable > settings file > built-in default**.
- Settings select the model, API base, credential source and step limit, and supply narrowing permission rules. They never grant write or command authority.

See [Configuration reference](CONFIGURATION_REFERENCE.md) for the schema and [the example](schemas/settings.example.json).

## Interactive terminal

`jani` with no arguments opens the interactive session when stdin is a terminal; with redirected or piped stdin it prints help instead. `jani repl` opens the same session explicitly regardless of stdin type. Both run over the governed agent loop used by `run`, keep conversation history across turns and fix authority at startup:

- One task ID spans the session; every prompt typed in the session gets its own run ID and journal entry. A prompt argument or `--run` on the command line is rejected because those belong to `run`.
- Policy, identity, contract, worktree, write scopes, executable programs, sandbox profile and network policy are loaded once. Slash commands cannot widen them; restart Jani to change authority.
- History is kept within `--context-tokens` (default 65,536; `JANI_CONTEXT_TOKENS`). When it is full, Jani first clears the output of older tool calls and the file text they sent, then lets go of whole earlier requests, always keeping the system prompt and the newest turn, and says what it did. Tool output is clipped at 64,000 bytes.
- A turn that is stopped, or that the provider fails, keeps its completed steps in the conversation, so the next prompt can carry on. A turn that a data or security rule blocks is removed. The interface says which happened ([the rules](RECOVERY_AND_REPLAY.md#turns-that-stop-while-jani-is-running)). Neither undoes file changes, commands or external side effects, and nothing is run again. The conversation is checkpointed per task; `jani resume --task ID` continues it in a later process.
- With redirected or piped stdin, `jani repl` warns that stdin is not a terminal and reads commands until EOF. Answers go to stdout; the banner and `jani> ` prompt go to stderr.

On the initial empty full-screen view, `F1`–`F4` prefill read-only starter task drafts (repository map, change plan, security review, test coverage). Shortcuts never submit a prompt or execute a tool; review and press Enter to send. The terminal displays a configured sandbox **profile**, not proof of operating-system isolation. Use `jani sandbox doctor` for the actual backend capabilities.

When **both** stdin and stdout are terminals, the session runs as a full-screen terminal interface: an alternate-screen workspace with a scrollable conversation transcript and its scrollbar, a multi-line input box, a frozen-authority meta line, key hints, a rotating tip and a status bar. Rendering requires a terminal of at least 40x10; smaller windows show a resize message instead of a clipped layout. A terminal emulator is not required for correctness: if either stream is redirected, Jani falls back to line mode with a warning, so pipes and existing automation keep working.

Keys in the full-screen interface:

| Key | Effect |
| --- | --- |
| `Enter` | Submit the current input; with the command palette open, run the highlighted command |
| `Shift+Enter` | Insert a newline into the bounded composer; pasted text keeps its line breaks |
| `F1`–`F4` | On the empty welcome screen, prepare (without submitting) a safe repository inspection, plan, risk review or test-coverage draft |
| `/` | On an empty input, open the command palette |
| `Tab` | Complete a slash command; with the palette open, fill the highlighted command name or model profile into the input |
| `Up` / `Down` | Walk input history; with the palette open, move the selection and wrap at the ends |
| `Left` / `Right`, `Home` / `End` | Move the cursor; `Ctrl+A` / `Ctrl+E` jump to the ends. With an empty input, or with `Ctrl` held, `Home` jumps the transcript to its top and `End` resumes following |
| `Backspace` / `Delete` | Edit by Unicode scalar, not byte |
| `PgUp` / `PgDn` | Scroll the transcript ten lines; scrolling up pauses follow mode until you return to the bottom |
| Mouse wheel | Scroll the transcript three lines per notch; `Home` / `End` and `PgDn` also resume following |
| Mouse click | On a `▸ think` label, expand or fold that one block; on the scrollbar, jump to that proportion of the transcript |
| `Ctrl+T` | Expand or fold the most recent thinking block; blocks start folded |
| `Esc` | Clear the input; with the palette open, close it and clear the input |
| `Ctrl+U` | Clear the input before the cursor |
| `Ctrl+C` | Clear non-empty idle input or exit with empty idle input; during execution request cooperative cancellation at the next safe boundary |
| `Ctrl+D` | Exit when the input is empty |

Typing `/` into an empty input opens a command palette above the input box. It lists every slash command with its usage and a one-line summary; typing filters by command name, `Up`/`Down` move through the matches, `Enter` runs the highlighted command through the same checked path as typed input, `Tab` fills the name into the input for review, and `Esc` closes the palette and clears the input. `/approval` requires an ID, so selecting it fills `/approval ` and leaves the cursor in the input for the ID; every other command runs immediately (`/inspect` uses the latest turn). The palette reads the same command catalog as `/help` and is only a launcher: it never widens scopes, never decides an approval and never bypasses the frozen authority checks.

`/model` opens a second-level picker instead of running immediately. It lists the model profiles from the active settings file (the current one is marked `current`) and, when a query matches no profile, offers the typed text as a raw model ID that keeps the current transport and credential. Typing filters by profile name or model ID, `Up`/`Down` move, `Enter` switches the running session, `Tab` completes the profile name, and `Esc` closes the picker. A profile switch applies that profile's model, API base, protocol, output ceiling and credential binding; a raw model ID keeps the current API base, protocol and credential and clears the profile. Switches are runtime state, not authority: policy, identity, contract, write scopes, executable programs, sandbox and network remain frozen, and every switch is journaled as an `agent.model` event before it takes effect. A model with no resolvable credential, or a non-HTTPS non-localhost API base, is refused and the current selection stays active. The transcript continues across the switch.

Once the transcript is taller than the viewport, Jani reserves its rightmost column for a vertical scrollbar and the tip line reports how many lines sit below the bottom; windows at the 40-column minimum keep the full width for text and scroll without a bar. Follow mode pins the view to the newest line; any scroll-up gesture unpins it and the view stays where you put it while the next turn streams. Mouse capture is on, so the pointer scrolls and clicks instead of selecting text in the window — use the terminal's own selection override (Shift in Windows Terminal and most emulators) to copy.

The interface never decides an approval and never prints provider credentials. The per-turn run banner that line mode writes to stderr is suppressed in full-screen mode so it cannot corrupt the frame; the same run identity is available through `/status` and `/inspect`. Assistant answers are rendered as Markdown: headings, bold and italic, inline code, bullet and numbered lists, block quotes, rules, tables and fenced code blocks are formatted, and the raw markers are not shown. Rendering is style-aware for wrapping and falls back to literal text for malformed constructs.

While a turn runs, the interface streams progress. The meta line shows the current step and action, each finished tool adds a `tool` entry with a short summary (for example `reading notes.txt`), and the answer preview is rendered as Markdown as it arrives. Model reasoning, when the provider emits it, becomes its own thinking block with a one-line `▸ think` summary: click that line, or press `Ctrl+T` for the newest block, to expand it, and a block you left open stays open once the turn is committed to the transcript. The view is pinned to the newest line until you scroll up with `PgUp`, the mouse wheel or `Home`; the tip line then counts the lines below the bottom, and `PgDn`, `End` or a wheel-down gesture resumes following.

Streaming keeps the same output inspection as non-streaming turns: preview text is inspected before it is shown, only complete lines are released, and an unterminated private-key block is withheld from its header. As a consequence, an answer with no newlines appears only when the turn completes, and a streaming request cannot be retried after the provider has sent response headers. Providers must support SSE streaming; line mode uses the non-streaming request path. Ctrl+C requests cancellation at a safe agent boundary; it does not preempt an already-running command or a blocking model HTTP request. Earlier tool effects may remain and require reconciliation.

Slash commands are read-only with respect to authority:

| Command | Effect |
| --- | --- |
| `/help` | List commands |
| `/status` | Show frozen authority, task, model, run count and history size |
| `/model [NAME]` | List model profiles, or switch the session to a profile or raw model ID |
| `/skills` | List discovered skills |
| `/inspect [RUN_ID]` | Show journal events for a run, defaulting to the latest turn |
| `/budget` | Show the persisted task budget |
| `/approvals` | List approval requests |
| `/approval ID` | Attach an approval a verified approver already decided |
| `/undo [RUN_ID]` | Put back the files the latest turn changed |
| `/image [FILE\|clear]` | Attach a picture to your next prompt, list what is waiting, or drop it |
| `/mode [MODE]` | Show or switch the permission mode |
| `/new` | Clear conversation history; the task and budget continue |
| `/exit`, `/quit` | End the session |

Approvals stay external. A denied or approval-gated tool call reports the request ID, but the session never decides it. After a separate approver acts, `/approval ID` reloads the approval store and attaches it only if the request belongs to this tenant and task, is approved, has not expired, and was decided by someone other than the session principal. Unknown, pending, expired or foreign requests are refused.

## Reading, searching and changing files

- `read` returns a file a page at a time (`offset`, `limit`) and says how many lines there are. `list` and `search` say when there is more and how to get it, and `list` says when `.gitignore` entries were left out.
- `search` finds a regular expression in the worktree's text files, skipping protected and ignored files and files over 1 MB.
- `edit` replaces exact text. `write` creates a file, or replaces one only if the conversation has been shown all of its current contents.
- Before `write` or `edit` changes a file, the earlier contents are kept under `<state-dir>/undo/` (at most 400 changes and 64 MB per task). `jani undo` leaves alone any file that changed since. Effects of commands, plugins, native tools and MCP servers are not covered.
- A reply cut off by the output limit is continued, up to three times; a tool call cut in half is refused, not run.

## Project instructions

`AGENTS.md` at the worktree root, or `CLAUDE.md` when there is none, is shown to the model (at most 16 KB, secrets scrubbed, journaled by digest as `agent.instructions`). Anyone who can change the repository can change it, so it is advisory: it cannot grant authority. A hostile file can still try to steer the model within the authority you gave; use `--no-project-instructions` for repositories you do not trust.

## MCP servers

Jani can use tools from MCP servers you configure, local programs (standard input and output) or streamable HTTP endpoints. The list is `mcp.json` beside your user settings, or `--mcp-config FILE` (`JANI_MCP_CONFIG`); `--no-mcp-servers` starts none. It must lie outside the worktree (or under `.jani`), so that neither a cloned repository nor the agent can name a program to run. See the [example](schemas/mcp.example.json) and [fields](CONFIGURATION_REFERENCE.md#mcp-servers).

- **A local server is a program running with your own authority.** Jani does not sandbox it. It starts beside the configuration file unless `runInWorktree` is set, gets a minimal environment plus what you list, and never receives the model credential. A server whose arguments load files from the worktree runs code the agent can change.
- Tools appear to the model as `mcp__SERVER__TOOL`. Every call goes through the broker: contract, mode, permission rules (`Mcp(server)`, `Mcp(server__tool*)`), policy, consent, budget, journal (`mcp.SERVER.TOOL`) and output inspection. Descriptions and results from a server are untrusted.
- Without a signed policy, a call asks you first unless the tool is listed in `allow` or `readOnly`, you chose to allow it for the session, or you are in Bypass. Only `readOnly` tools run in Plan mode; the server's own claim to be read-only is not believed. Auto mode does not ask, and where nobody can answer there is nobody to ask: in both cases the call is refused.
- Enterprise and signed MCP runs refuse this list; they use the [signed MCP gateway](MCP_GOVERNANCE.md). A run under a signed policy, identity or contract reads no default `mcp.json`, only one named explicitly, and the policy must permit each action.
- Only tools are supported: no resources, prompts, sampling or OAuth sign-in. An HTTP server can take a bearer token from an environment variable.

## Web search

Set `BRAVE_SEARCH_API_KEY` in the process environment and launch a local, unmanaged Jani workspace with `--web-search`. Jani can send public search terms to Brave Search and receives titles, links, and snippets. The journal records the `web.search` action.

```sh
jani ui --web-search --allow-fetch docs.celeryq.dev
```

`--allow-fetch` authorizes Jani to open pages on the specified host. It is optional for search itself. [Brave Search API documentation](https://api-dashboard.search.brave.com/documentation/services/web-search)

## Web fetch

`--allow-fetch HOST` (repeatable; `JANI_ALLOW_FETCH`) adds a `fetch` tool that reads one page. Without it the tool does not exist, and settings files cannot add hosts. `HOST` is a name (`docs.rs`), a wildcard for names below it (`*.example.com`), optionally with a port, or the local machine (`localhost:3000`).

- HTTPS on port 443 unless the entry names another port. Plain HTTP is allowed only to a listed local host.
- Jani resolves the name, refuses it if any address is private or reserved, and connects only to those addresses. No HTTP proxy is used, so fetch does not work where a proxy is the only way out.
- Each redirect (at most five) passes the same checks, and one that leaves the original page must be permitted outright by the contract and policy.
- Text types only, at most 2 MB and 30 seconds; HTML is turned into text; long pages come in pieces. No cookies or credentials are sent. The result is marked untrusted. The action is `web.fetch`, and the journal records it.
- A URL that looks like it contains a secret is refused. **This is not a guarantee.** What the agent has read can be encoded into a URL, so list only hosts you would trust with it.

## Images

`--image FILE` (repeatable, with `run` or `repl`) and `/image FILE` send a PNG, JPEG, GIF or WEBP, up to 4 MB, with your next prompt. A `view_image` tool lets the agent open images in the worktree under the same read rules as `read`; it is offered once you have attached an image, or with `--vision`. `--no-vision` sends none. `JANI_VISION=on|off` is the environment form. Only a model that accepts images can use this; others refuse the request. The newest eight images are sent with each request; their bytes are kept in `<state-dir>/images/`. Enterprise and signed runs refuse images, because data governance cannot inspect a picture. The web workspace has no image upload.

## Permission modes

A mode decides how often Jani asks before it acts. It never grants authority the startup flags did not (Bypass is the one deliberate exception, below), and the model cannot read, request or change it.

| Mode | `--permission-mode` | Edits | Commands |
| --- | --- | --- | --- |
| Manual | `default` (or `manual`) | Ask before each edit | Ask unless already allowed |
| Edit automatically | `acceptEdits` | Inside `--write-path` scopes without asking | Ask unless already allowed |
| Plan | `plan` | Refused for every tool; read-only | Refused |
| Auto | `auto` | Inside scopes without asking | Fixed rules, never asks: known build and test commands run even without a sandbox, anything that would have asked is refused |
| Bypass permissions | `--dangerously-bypass-permissions` only | Anywhere in the worktree | Everything except the hard-deny list and your deny rules |

- **Starting mode.** `--permission-mode`, then `JANI_PERMISSION_MODE`, then `permissions.defaultMode` in settings, then the surface default: `acceptEdits` for `run` and `--print` (which cannot ask), `manual` for `repl`, the full-screen terminal and `jani ui`. Answering **Allow for this session** to an edit prompt moves the live mode to Edit automatically.
- **Switching.** `Shift+Tab` in the full-screen terminal cycles Manual, Edit automatically, Plan, Auto; `/mode` lists the modes, `/mode plan|manual|edit|auto|next` switches; the web workspace has a mode picker and a palette entry. A session can only switch among the modes available at startup. The model has no tool or text that switches modes.
- **Plan.** Every tool is read-only, including commands. Settings `deny` and the operator's ceilings still apply; Plan only subtracts. Leaving Plan restores the previous behaviour exactly.
- **Bypass.** Typed on the command line only (`--dangerously-bypass-permissions`, or `--permission-mode bypassPermissions` together with it); neither the environment nor a settings file can select it. It lifts the write-scope and `--exec` limits and every prompt, so a local run can edit any file in the worktree and run any command. It does **not** lift the hard-deny list (privilege escalation, disk and system tools, force-push, publishing), operator `deny` rules, protected-path and symlink refusals, secret redaction, budgets or the journal. It is refused with `--mode enterprise`, a signed policy, identity, work contract or MCP contract. Startup ceilings are ignored while Bypass is on and are not rewritten, so switching to another mode restores them. A Bypass session shows a persistent banner in the terminal and in `jani ui`, and Bypass appears in the switch cycle only when the flag was given.
- **Audit.** Every switch, and a Bypass start, is journaled (`agent.mode`, reasons `permission_mode_switched` and `permission_bypass_started`) before it takes effect; if the journal cannot be written, the switch is refused.

## Safety-relevant switches

- `--repo` selects the worktree; `--state-dir` selects persistent state.
- `--allow-write` requires explicit relative `--write-path` scopes (or comma-separated `JANI_WRITE_PATHS`). There is no implicit full-repository editing. Scopes are literal paths, not globs. Write authority is frozen at startup: settings, permission modes and slash commands cannot widen it (only `--dangerously-bypass-permissions` lifts it, for the whole run); restart Jani to change the grant. Example: `jani repl --allow-write --write-path backend/core/src`. Use `jani doctor` with the same flags to inspect the configured scopes and their sources.
- `--permission-mode MODE` and `--dangerously-bypass-permissions` choose the starting [permission mode](#permission-modes).
- `--allow-exec` permits only approved executable commands; `--exec-program` adds a constrained list of extra test runners.
- `--mode enterprise`, `--policy`, `--policy-key`, `--identity`, `--identity-key`, `--revoked-key`, `--audit-anchor`, and `--contract` supply enterprise authorization and tamper-evident anchoring. Missing, unverified, or revoked authority is refused.
- Dedicated identity roots are required; policy fallback is refused. Duplicate identity key IDs or public keys and reuse of an identity public key in policy, plugin, Lab, MCP, verifier or update roots are rejected even under aliases. Authentication alone does not grant task authority.
- `--verifier-key KEY`, `--signing-key FILE`, `--key-id ID`, `--out PATH`, and `--event FILE` configure model-free contract verification (`jani verify`), `evidence` receipt verification (`jani evidence`), and event intake (`jani dispatch`).
- `--allow-insecure-local-update` permits plain HTTP only for explicit loopback update sources.
- `--approve` in native planner verification is permitted only for a verified human identity.
- `--sandbox MODE` chooses `bwrap` (Linux), `seatbelt` (macOS), `appcontainer` or `windows-job` (Windows), `auto` or `off`; see [platform support](PLATFORM_SUPPORT.md). Sandbox and network restrictions must not be used to weaken required confinement. `jani sandbox doctor` reports support, not certification.
- `--update-key ID:HEX` (or bare `HEX`) supplies an explicit trusted Ed25519 release signer and may repeat. `JANI_UPDATE_KEYS` is the comma-separated environment equivalent. Neither worktree settings nor the release origin can add a trust root.

## Self-update delivery

`jani update check|install|watch` reads the typed channel (`releases/<type>/<platform>/latest.json`) from `--source` or `JANI_UPDATE_SOURCE` and delivers the referenced `jani.release/v2` artifact to local binaries.

For each configured non-self target, `install` and `watch` retain the original signed manifest under the operator-owned state directory. A later `check`, `install` or `watch` uses the recorded version only when the currently trusted signature and the installed file’s size and SHA-256 all match. Keep the same state directory, configured source URL and target across restarts. Unsigned diagnostic receipts carry no version authority.

The updater records the incumbent and verified candidate manifests before replacing a non-self target. `install` and `watch` require writable state and serialize with other updaters sharing that directory. `check` uses the existing state lock in shared mode and writes no proof records. A malformed bounded proof blocks that target unless the operator supplies `--force` to authorize a verified replacement. Windows non-self replacement requires a single rename. A target in use can cause a sharing error.

`watch` exits after a successful self-update so a supervisor or operator can start the new executable. A Windows self-update records the incumbent and candidate fingerprints before replacing the running image. It retains a sibling `.jani-self-backup-<original filename>` and reports its path. If the replacement outcome needs reconciliation, `watch` reports `recovery-required` and exits with an error.

On Windows, `update recover --to ORIGINAL --state-dir STATE` uses the prepared record offline. Run the command from a separately trusted Jani or a backup whose executable provenance you already trust. Supply the same state directory and the exact original path, including its filename spelling when the original is absent. Recovery checks the recorded backup’s exact size and digest before a no-overwrite move. It accepts a recognized executable already in place and refuses unexpected bytes. Recovery spawns no child process and respects the restored-state hold. Older `.jani-old-*` backups lack this recovery record and require operator review.

- `check` verifies the channel and an Ed25519-signed `jani.release/v2` manifest before inspecting each target; it never downloads or executes the artifact or an existing target. It refuses an origin that is not HTTPS or loopback HTTP, an unsupported platform/target, a dirty build, an unknown schema, an unsafe file name, a missing trust root, an unsigned manifest or an invalid signature.
- Existing targets are identified without execution: the running executable uses its built-in version, byte-identical copies use that same version, and an exact signed-artifact match uses the manifest version. Any other existing file reports `unknown-version` and is left alone unless `--force` is supplied.
- `install` verifies the signature, exact size and SHA-256, writes a candidate beside the target, confirms the candidate's `--version` with built-in and configured provider credentials removed, replaces the target and records a receipt in `<state-dir>/updates/`. `--to PATH` adds targets and may repeat; the default is the running executable. `--force` replaces targets regardless of the detected version, including unknown targets.
- `watch` polls at `--interval` seconds (default 300) and applies each newer release; `--cycles N` bounds the loop and zero means forever. Unknown external targets require `--force`. The process does not exit on a failed poll; it reports the error as JSON and retries on the next cycle.
- Redirects are refused, downloads are bounded, and a signature, size or digest mismatch leaves every target untouched. Release signatures cover `b"jani-release-manifest/v2\0"` followed by compact, sorted-key UTF-8 JSON of the manifest with `signature` removed.

`jani update` runs before skill discovery and does not require model credentials. It is available on the agent binary; the probe binary deliberately exposes no self-update interface.

## Reproducible run evidence

`jani evidence RUN_ID [--verifier-key ID:HEX]` verifies the journal hash chain and reports the recorded model outcome, audited invocations and final run-event digest. Legacy task-scoped `VerificationReceipt` signatures are reported separately and never certify a specific run. The optional `jani.run-certification/v1` attestation binds the exact tenant, task, run and journal tail to an independent signer and asserted evidence digests. `independentAttestationVerified` means the signature and binding checks passed, not that the evidence artifacts were independently fetched or evaluated. `outcomeVerified`, `effectsReconciled` and `safeToAutoReplay` remain false. Corrupted journals are refused.

## Operational rules

- Keep provider credentials in environment variables referenced by `apiKeyEnv`. An inline `apiKey` is accepted when explicitly configured, but the file then holds a secret: `doctor` warns about it, never prints the value, and the file should stay out of version control.
- `--help` and `--version` must work without credentials or a readable settings file.
- No remote configuration control plane exists. Every default lives in the Rust parser.

## Acceptance

Test unknown flags, missing option arguments, invalid write scopes, rejected programs, protected credential paths, unavailable sandbox profiles, missing settings files and profile selection without settings.

## Maintenance

Review the exact source and tests before asserting support for a platform or operation. Missing evidence blocks readiness.
