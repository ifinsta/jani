---
id: JANI-GOV-002
title: "Changelog"
status: implemented-partial
owner: project
version: 1.8.0
last-reviewed: 2026-12-04
source:
  - README.md
  - backend/server/src/update.rs
  - tools/release_signing.py
  - install.ps1
  - tools/release.ps1
tests:
  - backend/server/tests/update_e2e.rs
  - tests/test_release_catalog.py
---

# Changelog

This page records what changed and what it means for compatibility. It is a development record, not a release certification. Evidence for the current state is in [VALIDATION.md](VALIDATION.md).

## Release status

Commit IDs in the documentation are the ones on `main` since its history was rewritten on 2026-12-03. Release manifests and validation records keep the original IDs; [commit-id-map.tsv](docs/commit-id-map.tsv) pairs them.

- **No Git tags exist.** The workspace version in `Cargo.toml` is `0.1.2`.
- `releases/` is a commit-based channel, not a tagged release feed. `releases/agent/windows/v0.1.2/` contains the Windows binary built from commit `da7fb07` with clean build inputs (SHA-256 `5c11ec31…`, 9,818,112 bytes); the installed copy at `%LOCALAPPDATA%\Jani\bin\jani.exe` has the same digest.
- This page describes commit `da7fb07` (2026-10-27). Later documentation, probe and evidence changes are listed under Unreleased.

## Unreleased: the browser tab

Tested in Chrome on Linux with a scripted provider: headless, and for the pulse a real window on a virtual screen. Firefox, Safari and Edge were not checked.

- **Tab icon.** Jani now uses the ifinsta mark as its favicon, in the workspace and on the pages `jani-cloud` writes. It replaces the black "j" tile.
- **Status on the icon.** A round dot, in a colour for each status, shows working, needs you, done, stopped or not responding, and the title says the same in words, with the part number during a goal. Done and stopped appear only if you were away, and clear when you look.
- **Working pulse.** While Jani works, the dot eases in and out every two seconds, also in a background tab. The account menu can hold it still, as does a system request for reduced motion. The page's Content-Security-Policy now allows a worker built from its own text (`worker-src blob:`), which keeps the beat.
- **Fixed: doubled lines.** The tab change above could draw the same steps several times when you returned to the tab while Jani was working. Each entry is now taken once.

## Unreleased: picking up stopped work

Tested with scripted providers, a headless Chrome pass on Linux and the existing browser suite. No real-model run.

- **Stopped and failed turns are kept.** Stop, a provider error, an unusable reply or a spent budget used to discard the whole turn. The completed steps now stay, unfinished calls are marked as unknown, and "proceed" continues. Turns that a data or security rule blocked, or the kill switch halted, are still removed. See [recovery](docs/RECOVERY_AND_REPLAY.md#turns-that-stop-while-jani-is-running).
- **Goals resume.** Progress is saved after each part. `/goal resume` or **Resume goal** reads only what is left, including after a restart.
- **Interrupted work is shown.** The web workspace lists turns and goals that stopped, with the reason, **Continue** or **Resume goal**, and **Dismiss**.
- **Compatibility.** A failed turn's request and tool results can now appear in later requests to the model, after the same egress checks as any other history.
- **Web workspace stack.** A turn in `jani ui` could overflow its thread's stack and end the server; the Windows debug build on CI did. Session threads now get 8 MiB, as the main thread has. Release builds were not checked for it.

## Unreleased: agent reliability and reach

Tested with scripted providers and local test servers. No real-model evaluation was run.

**Reliability**

- **Files.** `read`, `list` and `search` are paged and say what they left out. New `search` and exact-text `edit` tools. `write` replaces a file only if the conversation has been shown all of it.
- **Long turns.** A turn is trimmed to fit the context (`--context-tokens`). A reply cut off by the output limit is continued up to three times, and a tool call cut in half is not run. The default output limit is 16384 tokens; OpenAI-compatible requests carry a limit only when one is set.
- **Cost.** Anthropic prompt caching is used (`JANI_PROMPT_CACHE`).
- **Project instructions.** `AGENTS.md`, or `CLAUDE.md` without it, is shown to the model; `--no-project-instructions` turns this off.
- **Undo.** `jani undo` and `/undo` put back files changed by `write` and `edit`, leaving files that changed since. Command and MCP effects are not covered.
- **Resume.** `jani resume --task ID` continues a task whose process ended. Nothing is run again. A live task is refused with `TASK_STILL_RUNNING`.
- **Evaluation.** A stress suite covers large files, wide trees and long turns (`eval/stress`).

**Sandboxing**

- New `--sandbox seatbelt` (macOS, also chosen by `auto`) and `--sandbox appcontainer` (Windows, only when asked for). Per-user toolchains on Windows need a grant to `ALL APPLICATION PACKAGES`; credential files are set apart for the length of a command. `jani sandbox run` tries one command under a backend. See [platform support](docs/PLATFORM_SUPPORT.md).

**Reach**

- **MCP servers** from `mcp.json`, local or streamable HTTP, with tools only. Every call goes through the broker; unlisted changes ask, and Auto mode refuses them. Local servers are not sandboxed.
- **Web fetch** from hosts named with `--allow-fetch`.
- **Images** from the operator (`--image`, `/image`) and the worktree (`view_image`). The web workspace has no image upload.

**Compatibility**

- Signed policies deny the new actions `repo.search`, `web.fetch` and `mcp.SERVER.TOOL` until a rule permits them.
- Settings permission rules accept `Mcp(...)`.

**CI**

- A `sandbox-hosts` job runs a confinement test on Linux, macOS and Windows runners. The test step uses `--no-fail-fast`.

## Unreleased: goals and following the work

- **`/goal` in the web workspace.** Lists the project's source files with git, has the model read them in parts, retries skipped files once and writes one report followed by the coverage Jani measured. At most 40 parts; not saved across restarts; not available in the terminal interfaces. Tested with a scripted provider only.
- **Following the work.** The model's short updates are shown as text between folded work, the headline names the plan step under way with the current action and its time, and the tab title shows Working or Needs you.
- **Fixed.** After an approval or answer the page no longer keeps saying that nothing happens until you decide. File names keep their underscores. The account menu fits the sidebar.
- **Design.** The line of thought is no longer a boxed card, control edges meet 3:1, corners are at most 16 px, and there is a skip link.

## Unreleased: product wording

- The help text, the agent's instructions and the package description no longer name the implementation language. The documentation still does.
- The CI workflow is now called `CI` and its main job `build-and-test` (previously `Rust CI` and `rust`).

## Unreleased: plans, change previews and better following

- **A plan you can watch.** A new `checklist` tool lets the agent record the steps it intends to take and how far it says it has got. The web workspace shows it as it changes; the terminal shows the step under way. It is read-level (`agent.checklist`). **Compatibility:** under a work contract or signed policy it is refused until listed, and each call counts against the tool-call budget.
- **See a change before allowing it.** The Manual-mode edit card in the web workspace shows lines removed and added, or before and after, subject to the same inspection as a read. An edit is now refused if the file changed while the operator was deciding.
- **Following along.** A jump-to-latest button, copy, helpful or not helpful with an optional note (kept only in `<state-dir>/feedback.jsonl`), read aloud with on-device voices, and the age of each answer.
- **No silent forgetting.** When old requests are removed to keep the conversation inside its limit, the web workspace and terminal now say so, and the panel shows how full memory is. Earlier requests are still not summarised.

## Unreleased: a calmer web workspace that shows the line of thought

- `jani ui` has a new look: an off-white sidebar, one box on Today, serif headings, a quiet status line, and light, dark and phone layouts.
- The Work page replaces the list of calls with a line of thought. Each finished step says what it found, a point opens into its parts, and **Explore** spreads a turn out as connected points.
- `/api/session` adds `live`, `musing` and `draft`, and each step entry carries `insight`, derived by the server and passed through output inspection. Existing fields are unchanged.
- Today no longer shows the row of counts.
- A **Progress** panel on Work shows each request, the steps under way with a running timer, and what was used in the session. `/api/session` adds `elapsed`.
- The name **Jani** is now the only mark. The symbol files in `design/brand/` are replaced by `jani-wordmark.svg` and `jani-wordmark-inverse.svg`.

## Unreleased: plugin catalog, per-person access, and plugin commands and panels

- **Install from a catalog, inside the Plugins page.** `--plugin-catalog SRC` (or `JANI_PLUGIN_CATALOG`) names a signed catalog, an HTTPS address or a file. The catalog and every manifest in it are verified against the same `--plugin-key` roots as a hand-placed plugin, so a catalog can never add a trust root, and at least one `--plugin-key` is required with it. Each entry pins its artifact's sha256 and size. Install shows the exact capabilities and permissions first and installs only the digest that was reviewed; it is journaled before anything is written and rolled back if the result does not load. It is operator-only and refused for governed runs (enterprise mode, a signed policy, identity or contract) and in a hosted workspace. Updates replace the old version; downgrades and replacing a hand-placed plugin are refused. `jani plugins catalog|install ID [DIGEST]|uninstall ID`. Sign a catalog with `jani-issuer sign-catalog`.
- **Turn a plugin on or off for a person or team.** Rules live in `<state-dir>/plugin-access.json` and are read on every check, so a change applies from the next call. A plugin is on for everyone until a rule says otherwise; a new catalog install starts **off**. Rules can limit a plugin to people and teams, or block them; blocking beats limiting. People and teams are matched from the verified identity. The broker refuses a plugin the caller may not use (`plugin_not_available`), the model is told only about plugins the caller may use (refreshed every turn), and an unreadable rules file turns every plugin off. Every change is journaled first (`plugin_access_changed`). `jani plugins enable|disable ID`, `jani plugins access ID [block|unblock|allow|disallow|everyone person:NAME|team:NAME]`.
- **Plugins add commands and panels, declaratively.** A signed manifest may carry `spec.ui` with slash commands and read-only panels bound to its own capabilities. Jani draws them; no plugin code reaches the page. Panels must use a read capability at risk R1 or below with no approval. Results are rendered server-side into clipped plain text and drawn with escaping only. Every call goes through the broker like a model's, so policy, budget, approvals and the journal apply. Web: **Plugin panels** page, **Run…** dialog, palette entries. Terminal: `/plugin`, `jani plugins commands|run|panel`. Manifests without `ui` keep their digest and signatures.
- Plugins run in a sandbox, so on a local run started without one the call is refused with the reason and `--sandbox auto` as the fix. Real sidecar execution still needs Linux with bubblewrap.
- Tests: core unit tests (access rules, catalog format, `validate_ui`); server unit tests; `tests/plugin_catalog.rs` and `tests/ui.rs` end to end; headless-browser (`tests/browser/plugins_browser.py`) and pseudo-terminal (`tests/pty/plugin_line_e2e.py`) checks. Not exercised on this host: a plugin that actually runs (no bubblewrap), Windows, macOS, an enterprise identity.

## Unreleased: permission modes and Bypass permissions

- Jani now has five permission modes, available from the terminal (`--permission-mode`, `/mode`, `Shift+Tab` in the full-screen view) and the web workspace (mode picker, palette): **Manual**, **Edit automatically** (`acceptEdits`), **Plan**, **Auto** and **Bypass permissions**. See [permission modes](docs/CLI_REFERENCE.md#permission-modes).
- **Behaviour change:** `jani repl`, the full-screen terminal and `jani ui` now start in Manual and ask before each file edit (edits show an exact-path consent prompt or card; **Allow for this session** moves to Edit automatically). `jani run` and `--print`, which cannot ask, start in Edit automatically. Pass `--permission-mode acceptEdits` or set `permissions.defaultMode` to keep the old no-prompt edits.
- Plan makes every tool read-only for the session and replaces the settings-only `plan` behaviour. Auto decides by fixed rules and never asks: known build and test commands run, anything that would ask is refused.
- **Bypass permissions** exists only as `--dangerously-bypass-permissions` on a local run. It lifts the write-scope and command limits and the prompts; the hard-deny list, operator deny rules, protected-path refusals and the journal still apply. It is refused with enterprise mode, a signed policy, identity, contract or MCP contract, and `bypassPermissions` is still rejected in settings and `JANI_PERMISSION_MODE`. A persistent banner shows in the terminal and the browser.
- `permissions.defaultMode` and the settings schema now accept `default`, `manual`, `acceptEdits`, `plan` and `auto`. Every mode switch and a Bypass start are journaled before taking effect (`permission_mode_switched`, `permission_bypass_started`); the model cannot switch modes.
- Tests: unit tests for mode parsing, the live mode cell, classifier and broker per mode; web e2e tests; headless-browser checks of the picker, edit card, Plan card and Bypass banner and confirmation.

## Unreleased: documentation accuracy

- README and architecture overview now say what exists: identity assertion verification and the ifinsta-auth sign-in in the `cloud/` prototype, task checkpoints that resume a conversation, signed sidecar plugin execution, and `jani work run --watch`. They no longer claim there is no identity integration, no checkpointing and no plugin executor, and they state the real limits instead.

## Unreleased: mission templates (proposal 08, R1a)

- `jani-core` gains a strict, versioned `MissionTemplate` (canonical bytes and digest, size and depth limits), deterministic per-run materialization into a `WorkContract`, and a signed mission-run binding tied to the existing MCP assignment grant. Parameters can only narrow scope. Templates are validated by the same restricted-profile check `Scope::load` uses.
- `jani-store` persists immutable template bytes beside the existing mission revision; digest-only revisions stay non-executable.
- `jani-store` `dispatch::admission` adds idempotent run admission against the current published revision, independent manager approval of the exact run digest, withdrawal, a readiness recheck and an append-only outbox. Single store only; no endpoint, signer or consumer yet.
- `jani-core::mission_completion` adds a versioned mission completion certificate and verifier that binds the run binding, the exact acceptance checks, one evidence digest per check and the v1 completion, with a verifier independent of the initiator and manager. Library only; not stored or wired into the runtime yet.
- Local fixture tests only (721 workspace tests pass, 1 ignored). Not wired to any endpoint, not independently reviewed, not certified. See [the tracker](docs/jani_enterprise_proposals/08_IMPLEMENTATION_TRACKER.md).

## Unreleased: enterprise controls in the store and policy kernel (proposal 07/08 gates)

- `jani-store` gains tested implementations for the seven rows the Organisation page listed as "Not built": groups, bindings and SCIM 2.0 parsing (`groups.rs`, `scim.rs`); per-group mission entitlement and a rechecking outbox consumer (`entitlement.rs`, `admission.rs`); shared limits with atomic reservation and chargeback rollups (`usage.rs`); host registry, epoch-fenced leases, fair queueing and failover that never retries work that may have had effects (`fleet.rs`); cross-department audit search, logged export, two-person legal holds and a retention purge with erasure evidence (`audit.rs`); and region and retention settings enforced at proposal, admission, queueing and host choice (`residency.rs`).
- `jani-core::policy_scope` resolves signed policies by organisation and department, refuses a department policy that widens its organisation's, blocks revoked revisions without falling back, and pins a run to a revision and digest. `PolicyBundle` metadata gained an optional `department`, skipped when absent so existing signed bytes are unchanged.
- The managed `cloud/` gateway now serves five of those rows over HTTP (Phase 7b in `cloud/README.md`): manager group and binding admin, mission entitlement, audit search, export, legal holds and erasure evidence, chargeback reports, and organisation-admin region and retention settings, plus an optional bearer-only SCIM 2.0 endpoint (`JANI_CLOUD_SCIM_TOKEN_SHA256`) and offline `org-admin attest-region` and `purge` commands. Actor, tenant and department always come from the verified session and the bound scope. The fleet scheduler is deliberately not exposed, and the Organisation dashboard in that gateway now has tabs for groups, missions, audit and holds, usage and residency and retention. The screens were checked in a real browser against a mock gateway only; the `jani-server` Organisation page still has none.
- The Organisation page says per row how far it is connected ("Managed gateway only", "Partly connected", "Reports only", "Not connected yet") instead of "Not built". Regions are operator-attested labels, nothing reserves against usage limits yet, and no real directory, browser, multi-host or external-identity test was run.
- Workspace tests pass (1 ignored), as do the `cloud/` tests against a local `ifinsta-auth` checkout; clippy, fmt, doccheck and claims are clean. Written and tested by the same agent, not independently reviewed, not certified. See [09](docs/jani_enterprise_proposals/09_ENTERPRISE_STORE_CONTROLS.md).

## Unreleased: the web workspace for people who are not engineers

- `jani ui` serves a redesigned workspace (`backend/server/src/ui/index.html`), the same data and the same trust boundary (loopback or socket, token, nonce CSP, no third-party hosts) in plain language. Today shows what needs you first, then tasks to pick up and recent work. Work is a run, not a transcript: state, activity, and cards that stop before anything changes (a command consent, a question, an approval) and say exactly what would happen. Tasks resume through `/api/session/resume`. How it fits follows one run from what it read, through the rules and the people who decide, to what changed and the record. Proof is the journal in sentences with a re-verify button, evidence downloads and unfinished work; Rules, Insights and Setup replace Policy, Mirror/Agents/Lab and System/Native/Updates. A "Show technical details" switch keeps digests, reason codes and actions one click away.
- Everything shown is read from the running process; nothing is sample data, and empty pages say nothing has happened yet. The earlier prototype is in `design/missions/`.
- The workspace is organisation- and role-aware: the rail shows the organisation (`JANI_CLOUD_TENANT`) and your role (Member, Approver, or Operator on a local machine). Approvers get **Approvals** (an inbox that sorts by risk and expiry, searches and filters, with two-click decisions and no bulk approve) and **Organisation** (what is in force, and the existing emergency stop). Hosted members do not see operator pages. Organisation also lists, as "Not built", what a multi-organisation rollout still needs: directory sign-in and provisioning, a mission catalogue, per-organisation policy, usage and cost, fleet health, central audit and data residency. The in-app inbox keeps the `data-testid` hooks of `/cloud/approver`, which still works.
- The shell borrows from three places and is compact by default. From the WebOps panel: a titled, collapsible sidebar with counts, an account menu that opens upward with theme and density, and an icon-only collapsed state. From VS Code: a status bar (worktree, authority, record, what needs you, model, organisation and role), a command palette (`Ctrl+K`), `Ctrl+B` for the sidebar and `Ctrl+J` for the details panel, a draggable sidebar edge, and a full-bleed working area. From Claude: a New task button, a recent-tasks list in the sidebar, and a centred conversation column with a rounded composer; a Wide switch lets long output use the full width. Tables scroll inside their panels with sticky headers.
- No header bar. The page starts at the top. Search moved into the sidebar (`Ctrl+K` still works), the Details toggle into the status bar, and on a phone a small menu button floats over the content. A conversation shows its state and a Stop button in the composer instead of a title block, the details panel starts closed, and the conversation column is wider.
- **Plugins** (sidebar, Extend). `/api/plugins` and `/api/plugin?id=` show the signed plugins the registry holds, each one's capabilities with plain-language effect, risk tier and approval class, what it asks for (outside services, secret names, data purposes, files), and a **Use in a task** button that fills the composer. When no plugin directory is set it says how to add one. Installing from a catalog, per-person enabling, and plugins that add UI are listed as not built. Plugin execution itself is unchanged: the `plugin` tool, signed manifests, the sandbox and the zero-secret proxy.
- The sidebar is calmer. Today, Work, Tasks and Approvals stay in view; Understand, Govern, Extend and System pages sit behind one **More** row that remembers whether it is open, and the page you are on is always shown. Recent tasks are no longer pushed out of view. The accent is ink (near-white in dark mode) with soft hairline borders, and Jani has its own mark and favicon (`design/brand/`).
- Tasks get short titles taken from what you asked first, so the sidebar and Tasks no longer show a truncated sentence. The title is computed from the stored transcript and is not a new field in the store.
- Screens for the README and `docs/WEB_WORKSPACE.md` live in `docs/images/` and are regenerated with `tools/ui_screenshots.py`, which drives the real `jani ui` against a scripted offline model and a throw-away repository.
- Markdown in the conversation. Jani's replies (and its optional reasoning) render CommonMark with GitHub tables, task lists, strikethrough, autolinks and footnotes: headings, nested lists, quotes, rules, inline code, and fenced code with a language label, syntax colours for common languages, coloured diffs and a Copy button. It is written in the page, so nothing is loaded from outside. Everything is escaped first, raw HTML is shown as text, links are limited to http, https, mailto and tel and open in a new tab with `noopener noreferrer nofollow`, and images only render when they are inline data (outside images show as a link). Replies over 80,000 characters fall back to plain text. Your own messages stay plain. `backend/server/tests/browser/markdown_unit.js` unit-tests the renderer (including script, `javascript:` and attribute-breakout inputs); the browser test checks the rendered page end to end.
- The composer is a single rounded pill: a plus (commands, starting ideas, Plugins) on the left, "Type / for commands", and on the right a mic that gives way to Send once there is text and to Stop while Jani works. Typing `/` opens a menu of the real session commands (`/model` lists your profiles). The mic is browser dictation and asks first, because a browser's speech service may send audio to its maker. All focus outlines sit flush: no `outline-offset` anywhere.
- The page no longer refreshes itself. Today, Tasks, Proof, Rules and the other pages redraw only when their content actually changed, keep scroll position, focus and half-typed text, show a page you have already seen immediately instead of a loading line, and the sidebar, status bar and side panels do the same.
- Proof can be taken away in four forms, all made in the page from the verified evidence export (nothing is sent anywhere): a readable **Report** that opens as a styled page with a Print or save as PDF button (at a glance, what happened in plain words, decisions by people, how to read it, and a technical table for an auditor), the same report as **Markdown**, a **Spreadsheet** (CSV, one row per step; text that could be read as a formula is neutralised), and the **Verification file** (the original JSON, for `jani audit verify` and other tools). The JSON is no longer the only download.
- The consent shortcuts (`y`, `s`, `a`, `n`) and question digits still work after focusing inside the conversation. `cloud/e2e/cloud.test.mjs` selectors were updated for the new pages and have **not** been run here (they need Docker and an accounts server).

## Unreleased: delivery

- **`jani deliver "TASK" --accept CMD`** runs a task on its own git branch (a worktree; your checkout is untouched), then has the **host** run the acceptance checks, which the model cannot run, skip or edit. A failing check goes back to the agent for up to `--repair-rounds` turns of the same conversation. Changes inside the write scope are committed (hooks disabled) with the outcome in the message; `--push` and `--pr` publish if asked. The report (`deliveries/<id>/report.md`) lists every check, the diff, and any test files the agent changed. Outcomes are `verified`, `unverified` (no checks declared) or `failed`; a false "all tests pass" is `failed`. See [DELIVERY.md](docs/DELIVERY.md).
- Journal: `acceptance.run` and `delivery.run` events.
- **Ask before guessing** ([ASK.md](docs/ASK.md)): an `ask` tool (question plus up to six options). In the web workspace it is a card with option buttons and a text box, in the terminal UI a panel (digit or typed words), in `--print` and the line REPL a prompt on the terminal; with nobody there the turn ends on the question, and in the work queue the task becomes `blocked`, keeps its worktree and conversation, runs no checks and commits nothing, and resumes with `jani work answer ID TEXT`. Evals score an unanswered question as `asked_instead_of_finishing`. Under a work contract or signed policy, `agent.ask` and `memory.write` must be permitted like any action.
- **Durable work** ([WORK.md](docs/WORK.md)): `jani work add|list|run|show|answer|cancel|retry` is a queue of tasks with leases. A worker that dies mid-task is replaced: the lease lapses, the next worker reuses the worktree and **resumes the saved conversation**, and a worker presumed dead cannot overwrite the new one's result (fencing; tested with SIGKILL). A task carries no authority; the worker's flags do. Conversations resume through the task store's epoch-fenced checkpoints (`jani resume`), which are now **redacted** and restarted under the fresh system prompt. A `remember` tool and `jani memory list|add|forget` keep short project notes for the next session, scrubbed, bounded, journaled and labelled advisory.
- **`jani eval run|validate|compare`** measures completion on a suite (`eval/starter`: eight small tasks). Visible checks drive the repair loop; **hidden checks** the agent never sees decide `solved`, so special-casing the visible test scores zero. `validate` proves each case is fair without any model. Reports pass@1, pass@n, clean solves (tests untouched), tokens, rounds and failure causes. Verified with scripted models only; no real-model result is recorded yet. See [EVAL.md](docs/EVAL.md).

## Unreleased: smart command execution

- **`--exec smart`**: the agent is no longer limited to a fixed list of test commands. Read-only inspection (`ls`, `grep`, `rg`, `find`, `git status`...) runs on its own; builds and tests (`cargo`, `npm run`, `make`, `pytest`...) run on their own when a sandbox confines them (worktree read-only apart from the write scope, no network) and ask otherwise; privilege escalation, disk tools, deleting outside the worktree, force-push and publishing are always refused; everything else asks the operator. See [EXECUTION.md](docs/EXECUTION.md).
- **The operator answers in the web workspace**: Allow once, for the session, always (saved as an operator rule), or deny, with keyboard shortcuts. Cancelling a turn answers no. Under a signed policy, an unclassified command needs a signed approval instead.
- **`jani exec rules|allow|deny|forget|check`** manages operator rules in `<state-dir>/exec-rules.json` and explains any verdict. The model and the settings files cannot write rules; an unreadable file stops all commands.
- **`--print` and the line-based REPL ask too** when a person is at an interactive terminal: the question goes to stderr, the answer is read from the terminal itself (never from piped input), Enter denies. With no terminal the command is still refused with instructions.
- **Windows**: the line prompt reads from the console input buffer (`CONIN$`), falling back to stdin on terminals that are not consoles (mintty); it understands `\r\n` and a stray Ctrl+Z; the line-mode REPL no longer holds the stdin lock across a turn. The current pinned MSVC build is clippy-clean and the real Windows console probe passes, including terminal-origin consent prompts.
- **The terminal UI asks too**: a panel above the composer (`Alt+Y` once, `Alt+S` session, `Alt+A` always, `n`/Esc deny; Ctrl+C cancels and denies), with each answer noted in the transcript. Approval requires a fresh key press, exact Alt modifiers, focus inside the card and a fully rendered question; clipped layouts disable approval shortcuts.
- Journal events record why each command ran or was refused (`exec_confined_build`, `exec_operator_once`, `exec_consent_required`, ...).
- A confining sandbox now opens a tool's build-output directory (`target/`, an existing `build/`, ...) for writing; nothing else in the worktree.
- Fixed: the web workspace hid the first message of every session (and kept the welcome screen up during the first turn).

## Unreleased: fail-closed security and correctness hardening

- **Settings cannot silently reroute credentials.** Auto-discovered worktree settings containing top-level or profile `apiBase`/`apiKeyEnv` are refused before provider connections or state creation. Explicit `--settings`/`JANI_SETTINGS` and the trusted user-settings path opt in deliberately; permission and step limits still narrow runtime authority.
- **URL and command parsing is narrower.** Malformed authorities, userinfo, backslashes, controls and invalid ports are rejected; attached or clustered execution override flags no longer qualify as safe inspection. Permission glob matching is bounded, and Windows case, alternate-data-stream and trailing-dot aliases cannot evade protected-path checks.
- **DLP fails closed on incomplete secrets.** Quoted JSON/YAML assignments, escaped and truncated values, short unquoted values and unmatched private-key headers are withheld. Streamed private-key bodies never reach the browser, and an unterminated block is rejected without poisoning the next turn.
- **Native and skill reads obey current Read policy.** Direct source reads check policy at access time; existing index, context, evidence and workspace metadata are filtered by current rules. Repository skill roots and leaves reject symlink/reparse-point escapes, and frontmatter names cannot inject prompt text.
- **Approvals are tenant- and human-bound.** Every mutation reloads disk state under a stable cross-process lock and persists atomically, preventing stale stores from resurrecting consumed requests. Wrong-tenant, non-human, wrong-role and self-approval decisions are refused.
- **MCP delegation is bound to its server and request class.** Signed server ID/audience, exact resource scope, role/entitlement and request classification are verified; secret requests are refused and the classification is part of the authorized digest.
- **Windows children join their Job Object before execution.** Processes start suspended, are assigned to the Job Object, and resume only through the enumerated primary thread. Canonical `\\?\` worktree paths are retained for containment checks but normalized at the child working-directory boundary.
- **Model transport is bounded and cancellable.** Aggregate bodies, SSE lines/events and retry backoff have explicit limits; cancellation is checked before requests, during reads, between retries and before accepting replies. Cancellation is cooperative and does not preempt a blocked synchronous transport call.
- **Updates require explicit release trust.** Repeatable `--update-key`/`JANI_UPDATE_KEYS` roots verify a domain-separated Ed25519 manifest signature before artifact download. Existing `--to` targets are never executed for inspection; unknown targets require `--force`, and only a downloaded, hash-verified candidate runs with built-in and configured provider credentials removed.
- **Release tooling signs before publishing.** Windows and Unix typed installers require an explicit trusted public key; the publisher requires an out-of-tree Ed25519 private key and signs before advancing the typed channel. Frozen legacy v1 installation remains a separate explicit opt-in. Windows binaries are still not Authenticode-signed.
- **UI secrets and consent are stronger.** Browser tokens and CSP nonces use OS entropy, consent cards cannot steal composer focus, and TUI approval shortcuts cannot fire from key repeats, modifier combinations, hidden questions or another pane.
- **Journal appends and evidence views avoid repeated full scans.** Append handles cache the chain head and reread only the tail after another writer changes the file; UI journal, run and evidence views use one verified snapshot per request. Same-length external tampering still fails evidence verification, and large tail records remain supported.
- **Windows verification covers 438 Rust tests with zero failures.** The serial workspace run includes 187 server unit tests, 70 server integration tests, 126 core tests and 55 tests in the remaining crates. A real Windows console probe passes streaming, rendered-layout, plain-key rejection and deliberate `Alt+Y` consent checks; a connected-browser trial confirms composer focus isolation, explicit approval, real command execution and a verified four-event audit chain.
- **Release gates stay current.** CI installs the pinned toolchain components explicitly and runs the strict claims register gate; the Windows verification script runs clippy, tests, architecture, claims, documentation and a locked release build serially to avoid MSVC linker memory exhaustion.



## Unreleased: turns end in a deliverable, not in a cutoff

- **A spent step allowance is a handoff, not a failure.** Before, a turn that used all its steps failed with "model stopped after 20 turns without a final answer" and the conversation was rolled back to the last successful turn, discarding everything the agent had read. Now Jani asks the model, with tools forbidden, for a handoff (done and verified, not done, next steps), records the turn as completed (`step_checkpoint`), keeps the conversation, and "continue" resumes.
- **The default allowance is 100 steps** (was 20) and the settings ceiling is 400 (was 80). It is a backstop; real limits remain the token and tool-call budgets, cancellation, and the approval gates.
- **Runway warning:** four turns before the end the model is told to stop exploring, finish and verify.
- **Repeat detection:** the same call with the same arguments three times in a turn gets a note in its result; six ends the turn with a handoff (`repeated_calls`).
- The system prompt now says to work toward a deliverable, not a number of calls.
- Mirror still reports `step_budget_exhausted` for checkpointed runs.

## Short tool names and rendered hash-led tables — `da7fb07`

- The model-facing workspace tools are now `list`, `read`, `write` and `command` (previously `workspace_list`, `workspace_read`, `workspace_write` and `workspace_command`); `skill_read` and `native_tool` keep their names. The transcript shows the short names. Journals are unaffected because they record actions such as `repo.read`, and project permission rules still map through `Read`, `Write` and `Bash`; the broker rejects the old names as unknown.
- Markdown tables whose first column header is `#` now render as tables. The heading parser previously claimed the line before the table parser saw it, so a table with a row-number column was emitted as raw pipe text. The real-console probe now streams a table with a `#` header and asserts the rendered header and row.
- `v0.1.2` release proof recorded in `validation/updates/2026-10-27/`: the typed artifact passed all 52 boolean console-probe checks (rendered `#` table, folded section with the last three `read` calls), `cargo test --workspace --all-targets` passed 260 tests, and `jani update install` over a loopback origin replaced the installed 0.1.1 bytes with 0.1.2 (SHA-256 `5c11ec31…`) under the channel manifest. The command ran from the installed 0.1.1 image, so it reported `restartRequired`; a fresh invocation reports `jani 0.1.2`. The live 0.1.0 session (PID 9836) was not killed.

## Unreleased

- Fix a Windows-only journal regression introduced with the interleaved-writer fix: the writer re-read the chain head through a second file handle while holding an exclusive lock, which Windows rejects with `ERROR_LOCK_VIOLATION` (os error 33), so every append failed. Appends now read the tail through the locked handle, and inspection takes a shared lock so it waits for a writer instead of failing. A journal already broken by the earlier stale-head bug remains unverified; rotate it with an operator-kept backup rather than rewriting its chain.

- The workspace UI now follows a code-editor layout: title bar with menus, command box and layout toggles; an activity bar of icons; a collapsible sidebar; editor tabs for the graph, terminal and each screen; an optional inspector and panel; a status bar; and a command palette (Ctrl+Shift+P). Panes are optional, draggable and remembered. See `docs/WEB_WORKSPACE.md`.

- jani-cloud now isolates each workspace's network (own namespace, outbound only through an allowlist proxy to the model provider), enforces per-person memory, process, CPU, file and disk limits, listens on per-user Unix sockets instead of loopback ports, and adds designated approvers: an operator-listed person can approve another person's held action through an approver page, using Jani's own approval store (separation of duties, role, expiry) with a hash-chained decision journal. cgroup v2, the Dockerfile and bubblewrap inside a container remain untested. See `cloud/README.md`.
- `cloud/` adds jani-cloud, a prototype single-container Linux deployment: people sign in with ifinsta (`siwi` against `accounts`), and each gets a private worktree, journal and `jani ui` process, optionally under their own Unix user and bubblewrap, reached through an authenticated reverse proxy that keeps the workspace token server-side. `jani ui` gains a `proxied` flag in `/api/overview` and, when proxied, shows the signed-in account with Sign out and Sign out everywhere. 13 end-to-end tests run against a real `accounts-server`. The Dockerfile has not been built, and bubblewrap inside a container, TLS, Redis and a live model are unverified. See `cloud/README.md`.

- `jani ui` serves a local browser workspace (see [Web workspace](docs/WEB_WORKSPACE.md)): a run graph of broker decisions, an inspector, approvals, the verified audit journal, budgets and an interactive session that reuses the terminal's slash commands. It binds loopback only, requires a per-process token and the exact loopback `Host`, serves a nonce-based CSP and never widens the authority the process was started with. Approval decisions need a verified identity and keep the store's separation-of-duties rules. It also has full-page Recovery, Policy, Evidence, Mirror, Agents, Lab, System, Native tools and Updates screens that call the same subsystems as their commands and refuse anything that mutates state. Covered by `backend/server/tests/ui.rs`; a connected-browser trial against a scripted loopback provider confirms pending-command focus isolation, explicit approval, real tool execution and an intact audit chain.

- `v0.1.1` release proof recorded in `validation/updates/2026-10-27/`: the typed artifact passed all 51 boolean console-probe checks (folded tool section with `last 3 shown`, expansion to five calls, scrollbar, palette, model picker). Real-channel evidence shows two 0.1.0 device copies upgraded to 0.1.1 with digest verification and a receipt, a repeated install that was up-to-date with no download, a watch process that started on v0.1.0 and installed v0.1.1 published while it ran over eight cycles, and update delivery over a loopback origin that replaced the installed `%LOCALAPPDATA%` client from 0.1.0 to 0.1.1 with the channel SHA-256. The live 0.1.0 session was not killed; it keeps its mapped image until restarted, and the installed bytes are already 0.1.1. The probe now derives its status-line marker from the binary's `--version` and waits for the full model-picker query, removing two hardcoded-version and settle-race failures.

- Self-distributed update delivery: `jani update check|install|watch` reads the typed release channel over HTTPS (loopback HTTP is allowed for local trials), verifies a domain-separated Ed25519 manifest signature against explicit operator trust roots, then verifies the artifact's exact size and SHA-256 before executing the downloaded candidate's `--version` with provider credentials removed. It replaces one or more local binaries (default: the running executable) with rename-aside on Windows and records a receipt under `<state-dir>/updates/`. Redirects, foreign platforms/targets, dirty builds, unsafe names, untrusted signatures and digest or size mismatches are refused before replacement. Existing targets are fingerprinted without execution and unknown versions require `--force`. `watch` polls the channel and applies releases published while it runs; an unreachable origin produces an error cycle instead of an exit, and the next reachable poll installs the release. New `tools/serve_updates.py` serves `releases/` for loopback trials, and an end-to-end suite covers multi-target push, a release published mid-watch, an origin outage and recovery, replacement of the running executable with `restartRequired`, target non-execution, signed-manifest trust failures and tamper rejection. The initial unsigned delivery described in earlier validation records is superseded by this explicit-trust workflow.

- Tool calls in the full-screen transcript now group into a foldable section per assistant turn: the header counts calls and failures, the three most recent calls stay visible with durations when collapsed, and clicking the header or Ctrl+T expands the whole turn and toggles it back. The real-console probe drives five calls through this path.

- Model transport hardening: an SSE stream that ends without a completion marker is rejected as truncated; connect timeout and bounded retry with exponential backoff cover transport errors and selected 408/429/5xx responses; the 180-second request timeout remains.

- Autonomous assignment proof: an end-to-end test drives `workspace_list` → `workspace_write` → `workspace_read` → final answer through the real broker, policy, budget and journal, asserting the written deliverable, journaled actions and a verified audit chain.

- Reliability soak: `tools/soak.py` ran 2,000 turns against a fault-injecting provider (1,117 injected HTTP 503/429, dropped and truncated faults at a 35% failure rate, maximum consecutive streak 4) with 2,000 completed runs, 0 failed runs, 80 tool reads and `audit verify` ok. The accelerated run simulates 66.67 hours (2.78 days) at a 120-second turn interval and is recorded in `validation/soak/2026-10-26-accelerated.json`; this is simulated time, not wall-clock days.

- `/skills` in the full-screen interface now renders a structured catalog instead of one dim paragraph: an accent header with the discovered count, each skill name marked and bold, its description in normal text, and a faint `SKILL.md` path with the Windows verbatim prefix and home directory shortened. Long descriptions and paths wrap to the transcript width, empty descriptions are labelled, and skills are separated by blank lines. The command remains read-only and makes no provider call. Line-mode `/skills` and `jani skills` keep their existing plain one-line-per-skill output. A new TUI test covers ordering, empty descriptions, path shortening and 40-column wrapping, and the real-console probe asserts the styled block and zero provider requests.

- Corrected failed-turn context restoration: rather than truncating by message count after potentially dropping old turns, the runtime restores the exact pre-turn conversation snapshot. A regression fixture above the 256 KiB trimming threshold passes in the current workspace suite.

- Added `jani evidence RUN_ID`, a standalone read-only evidence receipt built from a hash-chain-verified journal. It marks task outcome verification, effect reconciliation and automatic replay as false; CLI and UI regressions cover tampered-journal rejection and verified receipt generation.

- Phase 1B source: multiline bounded terminal composer with Shift+Enter and newline-preserving paste, status-marked tool activities, and audit-only run evidence that explicitly does not independently certify completion.
- Phase 2 foundation: read-only `jani recovery status` flags unfinished runs without unsafe replay; journal inspection checks integrity; Ctrl+C now requests cooperative cancellation at agent-safe boundaries. The current workspace suite and Windows terminal probe exercise recovery inspection, journal integrity and terminal cancellation.

- Failure notices in TUI and line-mode now explicitly distinguish model-context restoration from filesystem or external effects that may survive a failed turn. This is a disclosure improvement, **not** crash recovery or automatic rollback.

- Product excellence programme established with phased UX, recovery, verification, security and extension gates. README now leads with the governed engineering-agent purpose and an explicit supervised-prototype warning.
- First-run terminal now displays four starter options (F1–F4) that only prefill read-only drafts, never execute tools. The configured sandbox is labelled a **profile**, not proof of isolation. Rust TUI tests and the current Windows console probe cover those behaviours.

- The full-screen interface now streams live turn progress instead of waiting for a complete reply. The meta line shows the current step and action, each finished tool adds a `tool` entry with a short summary such as `reading notes.txt`, the answer preview updates as inspected lines become available, and model reasoning is folded behind `Ctrl+T`. OpenAI-compatible providers use `stream: true` with `stream_options.include_usage`; the Anthropic adapter streams `text_delta`, `thinking_delta` and `input_json_delta` blocks and folds thinking. Line mode keeps the non-streaming request path.
- Streaming preserves output governance: previews are inspected before release, only complete lines are emitted, and an unterminated private-key block is withheld from its header. The final assistant message is inspected whole. An answer without newlines therefore appears when the turn completes rather than character by character, and a streaming request cannot be retried after the response headers arrive.
- The transcript is now scrollable and keeps its own focus. The mouse wheel scrolls three lines per notch, `PgUp`/`PgDn` ten, and `Home`/`End` — always with `Ctrl`, or bare when the input is empty — jump to the top or resume following; `Left`/`Right` and cursor movement are unaffected while you are typing. Once the transcript is taller than the viewport Jani reserves the rightmost column for a vertical scrollbar (windows at the 40-column minimum scroll without one) and the tip line reports how many lines sit below the bottom. Following stops as soon as you scroll up and resumes when you return to the last line, so a streaming turn can no longer pull the view away from what you are reading. Mouse capture is now on for the whole session: the pointer scrolls and clicks instead of selecting text, so use the terminal's selection override (Shift in Windows Terminal and most emulators) to copy.
- Each block of model reasoning folds on its own. A thinking block shows a one-line `▸ think` summary; clicking that line expands or folds just that block, and `Ctrl+T` toggles the newest one, including the live block while a turn is still streaming. A block you left open is committed to the transcript still open, so older thinking stays readable after later turns arrive.
- Typing `/` on an empty input now opens an interactive command palette above the input box. It lists every slash command with its usage and summary, filters by name as you type, moves with `Up`/`Down` (wrapping at the ends), runs the highlighted command with `Enter`, fills its name with `Tab`, and closes with `Esc`. `/approval`, which requires an ID, prefills `/approval ` so the ID can be typed; every other command runs immediately through the same checked command path. The palette reads the same command catalog as `/help` and cannot widen the frozen authority.
- The model can now be switched from the palette without restarting. `/model` opens a second-level picker over the profiles in the active settings file; typing filters by profile name or model ID, the current profile is marked, `Up`/`Down` move, `Enter` applies the choice, `Tab` completes, and `Esc` closes. When no profile matches, the typed text is offered as a raw model ID that keeps the current transport and credential. A profile switch applies its model, API base, protocol, output ceiling and credential binding. The selected model is runtime state, not authority: policy, identity, contract, write scopes, executables, sandbox and network stay frozen, and each switch is journaled as an `agent.model` event before it takes effect. Switches with no resolvable credential or a non-HTTPS non-localhost base are refused, and `/model NAME` remains available in line mode.
- The real-console probe now serves SSE. Its fake provider returns a `workspace_read` tool call on the first request and a streamed Markdown answer with reasoning on the second; the probe asserts the live step, the rendered tool activity, formatted bullets, folded reasoning, exactly two key-free streaming requests and exit 0. It now injects console mouse input records as well, so `/help` overflowing the viewport proves the scrollbar and the below-bottom tip, `PgUp` and the wheel prove scrolling, and a synthetic click on the `▸ think` label proves the fold opens.
- Staged Sentinel native hardening for read-only Linux journald/file collection, per-source coverage, bounded persistent spooling, operator mTLS enrollment and revocation, normalized central metrics/logs/incidents, data retention and supervised systemd pilot templates. Source and tests are not a production-certified release.
- Settings now fall back to a user-wide file: Jani reads `--settings` / `JANI_SETTINGS` when given, then `<worktree>/.jani/settings.json`, then `~/.jani/settings.json` (`%USERPROFILE%\.jani\settings.json` on Windows). Only the first file found is used; files are not merged. `JANI_USER_SETTINGS` overrides the user-wide path. A malformed or explicitly named missing file still fails closed, and integration tests point `JANI_USER_SETTINGS` at a nonexistent path so a developer's personal settings cannot change test behavior.
- `.jani/settings.json` now follows Claude Code conventions: optional `$schema`, a top-level `model` selector that is a profile name or a raw model ID, per-profile `protocol` and `maxOutputTokens`, and a `permissions` block with `defaultMode`, `allow`, `ask` and `deny`. The legacy `defaultModel` remains accepted.
- Inline `apiKey` values are now accepted when explicitly configured, alongside `apiKeyEnv`. Values are redacted from `Debug`, diagnostics and errors; `doctor` reports only the source and warns that the file holds a secret. This supersedes the earlier rejection of inline keys.
- Added Claude-style permission rules `Read(./path)`, `Write(./path)` and `Bash(command *)`, enforced in the broker after the work contract and before policy. Evaluation is deny > plan read-only > ask > per-category allowlist. Settings denies are journaled; ask matches require an external `settings-permission` approval; allow rules never widen CLI grants, contract capabilities or signed policy. `bypassPermissions` is refused.
- Added Anthropic Messages transport (`/v1/messages`, `x-api-key`, `anthropic-version`) with tool-call translation, auto-detected for `api.anthropic.com`. `--protocol`, `JANI_PROTOCOL`, `--max-output-tokens` and `JANI_MAX_OUTPUT_TOKENS` override it.
- `doctor` now reports the protocol and API base, the credential source, settings warnings and the compiled permission mode and rule counts.
- Bare `jani` in a terminal now opens a full-screen interactive interface: alternate-screen transcript, multi-line input with history and slash-command completion, a frozen-authority meta line, key hints, a tip line and a status bar. It runs over the same governed session as `jani repl`; line mode remains when stdin or stdout is redirected. With redirected stdin, bare `jani` still prints help, so existing scripts are unchanged.
- The full-screen interface suppresses the per-turn stderr run banner, which would otherwise corrupt the frame. Run identifiers remain available through `/status` and `/inspect`.
- The full-screen interface renders assistant answers as Markdown without new dependencies: headings, emphasis, inline code, bullet and numbered lists, block quotes, rules, tables and fenced code blocks are formatted, with style-aware wrapping and a literal fallback for malformed constructs. A real-console probe serves a Markdown answer and asserts that the screen shows formatted text and no raw `**` or backticks.
- A rolled-back turn is now explicitly marked in both interfaces: after a failed turn the transcript adds a note that the model does not retain it and that the next message continues from the last successful turn, and line mode writes the same note to stderr. The system prompt also tells the model not to claim memory of a rolled-back turn.
- The full-screen editor is Unicode-safe, restores an in-progress draft when walking history, requires a 40x10 terminal and restores the console on exit, error or panic.
- Added `jani repl`, an interactive session over the existing agent loop. One task ID spans the session, each prompt gets its own run ID, and authority (policy, identity, contract, write scopes, executable programs, sandbox and network) is loaded once and frozen. History is trimmed at user-turn boundaries above 256 KiB and tool output is clipped at 64,000 bytes; a failed turn rolls back to its pre-prompt checkpoint.
- REPL slash commands are read-only: `/help`, `/status`, `/skills`, `/inspect [RUN_ID]`, `/budget`, `/approvals`, `/approval ID`, `/new`, `/exit`. None widens authority. `/approval` only attaches a request that a separate verified approver already decided, after reloading the store and rechecking tenant, task, status, expiry and separation of duties.
- Redirected stdin is accepted for automation with a warning; answers go to stdout and the prompt to stderr. The budget ledger is written when a session opens so `/budget` is readable before the first model call.
- Added a root `releases/` channel with a versioned Windows binary, SHA-256 checksum and manifest, plus `install.ps1` for one-command, checksum-verifying installation and `tools/release.ps1` for packaging future releases.
- The installer now asks before adding its install directory to the user `PATH`, defaults to no, never prompts in a non-interactive session, and accepts `-NoPath` to suppress the question or `-AddToPath` to add the entry without prompting.
- `tools/release.ps1` now measures dirty state over tracked build inputs only, records commit, build time and dirty state per artifact, refuses to mix commits within a version, and requires `-Replace` to rebuild an existing target from a different commit.
- Rebuilt the `v0.1.0` Windows artifact from clean build inputs at `bcf0c49`, so its manifest records `"dirty": false`. The first local build had recorded `"dirty": true` while the release tooling was uncommitted.
- Repackaged the typed `releases/agent/windows/v0.1.0/` artifact from commit `643c732` with clean build inputs (SHA-256 `14233b98…`, 9,552,384 bytes); the real-console probe passed twice against the identical bytes, command palette checks included. `install.ps1 -Type agent -NoPath` then installed and re-verified the same SHA-256 over the running session by renaming the image first, so the installed copy and the channel now agree; the open session keeps the previous code until it is restarted. The legacy `releases/v0.1.0/` alias remains the earlier `bcf0c49` artifact.
- Rewrote the root guides so each has one purpose: evaluation and quick start (README), evidence and gaps (VALIDATION), reporting and guarantees (SECURITY), the contribution gate (CONTRIBUTING) and this record.
- Documented `--settings`, `--model-profile` and `JANI_SETTINGS` in the CLI and configuration references.
- Corrected the contribution instructions to use `jani-claims sync` then `check`; `scan` only prints findings.

## Model profiles and documentation contracts — `9b16033`, `4a94403`

- Added `.jani/settings.json` with named model profiles, a default profile and a `maxSteps` limit. Precedence is CLI flag > environment > settings > built-in default.
- Added `--settings FILE`, `--model-profile NAME` and the `JANI_SETTINGS` environment variable. Relative paths resolve against the worktree.
- Settings are strict: version 1, camelCase, unknown fields rejected, at most 32 profiles, `maxSteps` 1..80. At that commit an inline `apiKey` was rejected; the Unreleased entry above changes this to accepted-with-warning. `apiKeyEnv` remains the recommended credential source.
- Settings cannot grant write or command authority. `doctor` reports the loaded settings file and profile.
- Added a source-linked documentation contract library, `docs/documentation_manifest.json`, and `python tools/doccheck.py` as a CI gate.

**Compatibility:** the settings file is optional, so existing environment-only setups are unchanged. A profile that names `apiKeyEnv` will not fall back to `JANI_API_KEY` or `OPENAI_API_KEY`; this is intentional, to avoid sending one provider's key to another endpoint.

## Twelve native tools — `72e2e86`

- Added Index, Context, Planner, Pruner, Checkpoint, Verifier, Impact, Scheduler, Workspace, Evidence, Optimizer and Simulator under `backend/native`.
- Exposed them through `jani native TOOL OPERATION` and the governed `native_tool` broker function. They receive no additional permissions, and test execution still routes through the governed `workspace_command`.

## Fault corpus and release gates — `de7df77`, `4e13098`

- Added a deterministic 5,000,000-case fault-injection corpus covering 23 subsystem domains, 371 failure hooks, 32 mutation variants and 17 profiles, with sharded output, SHA-256 manifests and a coverage summary.
- Added a readiness evaluator in `synthetic/readiness.py` and tightened release-acceptance evidence requirements.
- CI generates and verifies small samples only. Generating a corpus is **not** execution evidence for Jani.

## Documentation claims audit — `41ccaf2`

- Added `tools/jani-claims` to check Markdown links, source references and explicit source-backed assertions, and to write discrepancies to `claims/`.
- Added `scan`, `sync`, `check`, `strict` and `queue`. AI-submitted review candidates are never treated as verified facts.

**Compatibility:** changing Markdown can make the claims register stale. Run `cargo run -p jani-claims -- sync` before `-- check`.

## MCP governance — `b66c94a`, `af300ef`, `1665049`

- Added signed, fail-closed MCP delegation: verified initiator identity and task roles must match an approved server contract, and results require signed authorization and classification receipts.
- Agent invocations of user-only commit tools are always blocked.
- Rejected wildcard grants and unsafe signed endpoints.
- Only the explicitly authorized `tools/call` transport is supported.

## Mirror retrospective critique — `c80d2ee`, `d79584c`

- Added deterministic review of recorded runs, run comparison and evidence-linked improvement proposals that are saved only on request.
- Added tenant boundaries and journal-tamper tests. Mirror does not execute or self-apply recommendations and has no model-client dependency.

## Workspace, store and attention lifecycle — `9c9e707`, `d0b8cc1`, `ff4b75a`

- Introduced the virtual Cargo workspace and a transactional attention store.
- Added local `agent`, `alerts` and `wake` commands, delivery leases and replay-safe publish keys. Alerts never authorize or launch tools.
- Aligned package layout with the `backend/*` workspace convention.

## Governed agent vertical slice — `c5017f9`

- Added the broker-mediated agent loop, signed tenant-bound policy and identity, work-contract narrowing, audit journal, persisted budgets, single-use approvals, data classification and fail-closed egress.
- Added the enterprise implementation review documenting what is enforced and what is missing.

## Initial standalone agent — `8f2e70d`, `9cdc3a1`, `cefa29d`

- Added the first standalone skill-aware Rust coding agent with a bounded model/tool loop and scoped writes.
- Added architecture, testing and validation documentation plus the MIT license.
- `abf87d6` (`v0.1.2`) broadened hardening and tests across configuration, crypto, MCP, Mirror, native tools and attention, and added `Cargo.lock`; `cd2312f` removed an archived synthetic data file. `ec81829` (`v0.1.1`) was a marker commit with no functional change.

## Compatibility notes

- Rust 1.95.0 is pinned. The root workspace has non-default members, so use `--workspace` for full tests and lint.
- Python 3.11 is required only for synthetic tooling.
- Settings affect model selection, transport, limits and narrowing permission rules only. They never replace `--allow-write`, `--write-path`, `--allow-exec` or signed policy, and an inline key does not change precedence over operator flags.
- Documentation with frontmatter must be registered in the manifest; claims must be synced after Markdown changes.
- No migration path exists from an earlier published release because none has been published.

## Known exclusions

- No executable plugin runtime.
- No portable or certified OS sandbox; Windows and macOS cannot satisfy enterprise isolation profiles.
- No managed identity control plane, key rotation/revocation, encrypted tenant storage or signed execution receipts.
- No durable model checkpoint/resume.
- No certified execution of the five-million-case fault corpus.

## Release discipline

When a release is actually tagged, record at minimum: the commit, binary digests, platform and runner, migration or compatibility implications, security advisories and links to execution evidence. Do not summarize a release with test counts alone. A breaking contract change needs a version note and either a migration path or an explicit refusal path. No release may be labeled enterprise production-ready without the evidence required by [docs/RELEASE_ACCEPTANCE.md](docs/RELEASE_ACCEPTANCE.md).

## Maintenance

Keep this document aligned with implemented code and record uncertainties instead of inventing support.
