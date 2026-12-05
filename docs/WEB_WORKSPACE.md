# Jani web workspace (`jani ui`)

**Status:** implemented for one trusted local machine; supervised prototype. It is a browser view over the state the CLI already reads and writes. It adds no new authority, no remote access and no hosted control plane.

`jani ui` serves a single-page workspace on `127.0.0.1`. It shows a run as a graph of the broker's decisions, an inspector with the journal events behind each node, approvals, the audit journal, budgets, and an interactive terminal that runs the same session as bare `jani`.

```bash
jani ui --repo . --state-dir .jani                    # read-only authority
jani ui --repo . --allow-write --write-path src       # same flags as `jani repl`
```

The command prints one URL. Open it as printed, including the part after `#`:

```text
Jani workspace: http://127.0.0.1:41873/#token=…
```

`--port N` selects a fixed port; the default is an ephemeral one.

## Screens

Pictures of the main screens are in the README's [See it](../README.md#see-it) section. They are made from the real `jani ui` against a throw-away repository and a scripted offline model, so they show seeded, fictional work. To regenerate them:

```bash
cargo build -p jani
python -m pip install -r tools/requirements-browser.txt
python tools/ui_screenshots.py            # writes docs/images/ui-*.png
```

`--jani PATH` selects another binary, `--browser PATH` uses an installed Chrome, Edge or Chromium instead of Playwright's, and `--out DIR` writes somewhere else. The script uses its own temporary state directory and a local model stub on a free port; it does not read your repositories, state or credentials and makes no network requests.

## Layout

A sidebar (New, Search, Today, Work, Tasks, Approvals, More, recent tasks and your account) sits beside one wide page. A quiet status line under the page names the worktree, mode, authority, record check and model. The name **Jani** is the only mark. On the Work page a **Progress** panel sits to the right: on a wide screen it opens once there is work, and if you close it, it stays closed. The arrangement is remembered in the browser.

In a local workspace, hover over or focus a task in **Recents** to open its actions menu. **Rename** updates the conversation name, **Copy link** copies its address, and **Delete** asks for confirmation before removing the conversation and canvas from the workspace. Execution and audit records are retained.

Open **Operator preferences** from the account menu or command palette to set defaults for decisions, verification, and reports. Add short working notes about conventions you want Jani to carry across conversations. Personal settings are shared across your local workspaces. Project settings override individual choices for that folder, and project notes take precedence over personal notes when they conflict. Select the default option or clear the notes to remove a preference.

Saved preferences apply on the next turn. They are editable only by the operator through the local workspace and are stored separately from Jani’s learned project memory. The agent receives a bounded copy through the usual model egress checks. Task requirements, project standards, verification requirements, and runtime permissions still apply.

| Shortcut | Action |
| --- | --- |
| Ctrl+K or Ctrl+Shift+P | Command palette: open any screen, pick up a task, switch mode |
| Ctrl+B | Sidebar |
| Ctrl+J | Progress panel on the Work page |

**Today** is a greeting, one box to describe the job (Enter starts it), the project and mode in words, four example jobs, anything waiting for you, and recent work.

## Projects and context

Select the workspace name in the status bar or search for **Switch workspace** in the command palette. Use **Browse folders** or paste the absolute path of a folder on this computer. Ordinary folders and Git checkouts both work. Jani opens the folder in a separate browser tab with read-only access and the startup model configuration. Open the same path again to return to its existing session. Switched workspaces keep their own tasks and journal under `~/.jani/ui-workspaces`. To grant write or command access, start `jani ui --repo PATH` with the appropriate scopes.

On **Work → Progress → Limits**, select **Adjust context**. You can also search for **Adjust context window** in the command palette. Choose **256K**, **512K**, **1M**, or a **Custom** budget between 8,000 and 2,000,000 tokens. The configured startup value is selected initially and marked as the default. The budget is an estimate. Leave room within the provider’s context limit for instructions, tool definitions, and replies. When a request exceeds the budget, Jani clears older tool output first and may drop older turns.

For supported models, use **Effort** below the composer. DeepSeek Flash and V4 Pro offer **Low**, **High**, and **Maximum**. **Model default** lets the provider decide. Context and effort changes apply to the next model request, including during an active turn, and last until the workspace process restarts. Effort is remembered per model during that session.

These controls are available in the local unmanaged browser workspace. Hosted or governed workspaces use their startup settings.

## Document canvas

On **Work**, select **Canvas** in the status bar to open the task’s Markdown document beside the conversation. Use **Open Markdown** to import a file, **Add to canvas** on a Jani answer to append it to the draft, or write directly in **Edit**. **Preview** renders the Markdown, and **Download Markdown** exports the document.

Canvas edits autosave with the task in local Jani state. Starting a new task opens a fresh canvas. Reopening a task brings back its saved document. If two tabs edit the same revision, the later save shows a conflict and keeps the unsaved text available to copy or download. Canvas storage is separate from files in the worktree.

Select a passage and choose **Ask Jani** to put the excerpt in the message box. You can add a request before sending it, then decide which parts of the reply to add to the canvas. The canvas is available in local unmanaged workspaces.

## Following the work

Choosing a task in **Recents** or **Tasks** opens its conversation at `#work/<task-id>`. Use **Copy link** to copy the conversation URL. It works in an authenticated session at the same workspace address. Opening a conversation restores its saved messages and any available **Continue** action. Work starts when you send a message or explicitly continue an interrupted turn.

The local web workspace saves user messages and Jani’s visible replies separately from model context, with secrets redacted on save. Earlier tasks can restore the messages still present in their checkpoint. Tool activity remains available through the run’s records. The conversation view loads up to 2,000 recent messages.

Use **Continue from here** below a saved reply to create a separate conversation through that reply. The original conversation, canvas, project files, and execution records remain available. The new conversation carries the retained user messages and final replies as model context. Jani reads the current workspace when it needs evidence. Historical tool calls, approvals, and workspace state are outside the saved chat copy.

Use **Verify copied history** on the continuation notice to compare the new conversation’s saved prefix with the original and its recorded fingerprint. This verifies the saved chat copy. For older conversations, the copy starts at the first message retained in the checkpoint. The history through the selected reply must fit within 1,999 saved entries and 2 MiB.

The Work page does not list calls. Each turn is shown as a line of thought: your request, the reasoning the provider sends, each finished step with what it found, the step under way, and where it landed. What the model says on the way is shown as ordinary text, and the work before it folds into one line. While work runs, the headline is the plan step under way, with the current action and its own running time below; the browser tab shows the status too ([below](#the-browser-tab)).

- **What a point says.** A read names the file, its length and what it defines or covers. A listing says how many files and folders and of what kind. A search says how many matches in how many files. A command says whether it passed. A failed step stays on the line, in words, with its reason.
- **Progress.** The panel lists each request with its state in words. The one under way shows its latest steps, what is happening now and a running timer. Selecting a request scrolls to it and opens it.
- **Used in this session.** See the five most recently used files, with a count to expand the rest. Commands and guides are under **Other activity**. Select an item to inspect its recorded step.
- **Project files.** Open **Files** in the status bar or **Project files** in the side panel to browse folders in the local worktree. The browser follows read rules and skips protected paths, ignored files and symlinks. Selecting a file inserts its relative path in the message draft.
- **Plan.** For work with several steps the agent keeps a task list with the `checklist` tool (at most 12 steps, one under way). It shows in the panel, and in the conversation when the panel is closed, with each step not started, under way, done or dropped. It is the agent's own account: it changes nothing and proves nothing, so check results against the steps on the line and in Proof. A turn that ends with steps unfinished says so and ticks nothing off. A model that never calls the tool shows no plan.
- **Opening a point.** Selecting it shows its parts (definitions, matches, entries), a short excerpt, and why it is joined to other points. **Ask about this** drafts a question and sends nothing.
- **Explore.** Spreads one turn out as connected points you can pan, zoom and select. A selected point opens into its parts. Arrow keys move along the line, Escape steps back out. On a narrow screen it runs top to bottom.
- **Honesty.** Points come only from what this session recorded. Findings are derived by the server (`backend/server/src/insight.rs`) from the step's own result and pass the same output inspection as what the model reads; restricted content is named as withheld. A dashed line means two points share a file or a name, and says which. With **Show technical details** on, an opened point also names the call and its duration.
- **Limits.** The line of thought belongs to the live session; the durable record is still **Proof**. Text the model shares as reasoning appears only if the provider sends it. A part list holds at most eight entries and an excerpt at most 24 lines.

## The browser tab

The tab icon is the ifinsta mark ([`design/brand/ifinsta-favicon.svg`](../design/brand/ifinsta-favicon.svg)). While there is something to say, a round dot is drawn in its lower corner, in a colour for each status, and the title starts with the same status in words. On the icon alone, as in a pinned tab, colour is the only difference between dots, apart from the pulse of the working one.

While Jani works, the centre of the cyan dot eases in and out, one beat every two seconds; its dark ring and the other dots hold still. **Working dot on the tab** in the account menu switches between **Pulse** and **Still** and is remembered on this browser. The dot also holds still while the system asks for reduced motion.

| Dot | Title starts with | When |
|---|---|---|
| Cyan | `(Working)`; for a goal, `(Working 3/40)` or `(Writing report)` | A turn or goal is running |
| Amber | `(Needs you)` | A question, a consent request or a pending approval is waiting |
| Green | `(Done)` | Work finished while the tab was hidden |
| Red | `(Stopped)` or `(Incomplete)` | Work stopped, failed or ended short while the tab was hidden |
| Grey | `(Not responding)` | The page has had no answer from `jani ui` for five seconds or more |
| None | The page name | Nothing is waiting |

**Done**, **Stopped** and **Incomplete** clear when you look at the tab. The page asks for no news while it is hidden and idle, so work started somewhere else does not show until you return. Browsers slow a hidden tab's own timers, so a small worker made by the page keeps the pulse's beat; where a worker cannot start, the dot stays still. A change of status can reach a hidden tab a second or so late, or later where a browser slows it further. Chrome redrew the icon only a few times a second in testing, so the pulse is a series of small steps.

The pulse was watched in a real Chrome window on a virtual Linux screen, with the tab in the background, including after more than five minutes there. The other behaviour was checked in headless Chrome. Firefox, Safari, Edge, macOS, Windows and a laptop on battery saver were not checked.

## Goals: covering the whole project

`/goal Review the entire project` (web workspace only) lists the project's files with git and reviews the source in sections of at most 12 files. Completed sections fold into a heading, the measured file count, and a short note. Expand a section to see its recorded activity. Jani gives skipped files one more chance and uses the section notes for a short consolidated report with evidence and limits.

In the local unmanaged workspace, a successfully saved section can replace its tool traffic in the next model request with a bounded note. The chat and run records keep the available details. The final synthesis receives the saved notes separately.

An explicitly comparative goal such as `/goal Compare our task queue with Celery` starts a focused evidence pass. Jani is asked to identify both systems early and inspect representative local files. With `--web-search` and `BRAVE_SEARCH_API_KEY`, it can discover official sources by name, then open pages on any host granted through `--allow-fetch`. If Jani has only search snippets, it labels them as such. Performance claims require a common workload and measurements.

- **Measured, not claimed.** Only reads that succeeded count. The closing coverage note shows the totals for unread, partially read, protected, and oversized files. Each group starts with five paths and can expand to show the rest of its named paths. Up to 20 paths are named per group, with a count for any additional files. The note also counts files left out as not source.
- **Cost and limits.** Each part is at least one model turn. One run of a goal takes at most 40 parts. Stop ends it.
- **Saved progress.** After each part, `<state-dir>/goals/` keeps the goal, the part's notes with secrets scrubbed as in checkpoints, and a hash of each file read. **Resume goal** (or `/goal resume`) lists the project again, reads only what no saved note covers, including files that changed since, and writes the report from all the notes. A part that failed counts as unread. A report written with files still unread can be resumed from the conversation or the panel. Restricted MCP runs save nothing. A task keeps one goal: starting another replaces it.

## Work that stopped

When a turn stops and its steps are [kept](RECOVERY_AND_REPLAY.md#turns-that-stop-while-jani-is-running), the conversation says why and offers **Continue**. **Today** and an empty **Work** page list interrupted work in this worktree, including turns cut off when Jani's process ended and goals without a report: at most four, newest first, each with its reason and **Continue** or **Resume goal**, and **Dismiss**. Continuing sends "Continue from where you stopped." in that task. Dismissing hides the item and deletes nothing. The endpoints are `GET /api/interrupted`, `POST /api/interrupted/dismiss` and `POST /api/goal/resume`, each with `{taskId}` for the last two.

## Deciding, going back and saying what you think

- **Before and after.** In Manual mode the card that asks about an edit shows what would change: lines removed and added with their numbers, or **Before** and **After** on their own. A new file is shown whole. The comparison is made by the server (`backend/server/src/preview.rs`) before anything is written. Showing the current file follows the rules for reading it: protected paths, read rules, the contract and output inspection apply; restricted content is withheld, masked values are declared, and characters that can disguise text are written out. At most 400 lines are carried, and a shortened preview says so. If the file changes while you decide, the edit is refused and nothing is written. This is a comparison and not an atomic lock: a program racing the write itself is not excluded. The terminal interfaces show the path and size only.
- **Jump to latest.** Scrolling up stops the page following new work. A button above the composer takes you back; it shows moving dots while Jani is still working and says when it needs you.
- **Answers.** Each can be copied, marked helpful or not helpful with an optional note, and shows when it arrived. Opinions are appended to `<state-dir>/feedback.jsonl` with secret-looking text masked, the first 200 characters of the answer and its digest. Nothing sends them anywhere, the model does not read them, and they change no permission. **Read aloud** appears only where the browser has a voice that runs on this computer.
- **Conversation memory.** The panel shows how full the conversation the model sees is (the limit is 256 KiB). When it fills, the oldest earlier requests are removed whole and a note says how many. They stay on screen, but there is no summary of them: Jani has no summarising ("compacting") step.

## Screens

Each view is backed by the subsystem the matching command already uses, run with this process's own configuration, identity and policy. The names in this table are the command areas; the sidebar groups and words them for people who do not use the command line.

| Screen | Same data as | What it adds |
| --- | --- | --- |
| Workspace | `inspect`, `evidence`, `approvals`, `budget`, bare `jani` | Run graph of broker decisions, per-node journal events, approvals with detail rows, a searchable journal (by text, decision, run; pageable to 1,000 events), budget meters, a live session. |
| Recovery | `recovery status` | Runs that did not finish cleanly and why none is ever "safe to replay". |
| Policy | `policy explain`, `policy check`, settings | Effective policy, data-egress rules, budgets, rules, model profiles, and a "would this be allowed?" checker that evaluates without running or journaling anything. |
| Evidence | `evidence RUN_ID`, `audit verify` | Receipts for the latest 30 runs, chain verification, and a JSON export of the receipt plus the run's events. |
| Mirror | `mirror workflows`, `recommendations`, `history`, `critique`, `compare` | Rule-based findings, per-run critique with timeline, and descriptive run comparison. `mirror record` is not offered. |
| Agents | `agent status`, `alerts list` | Agents with lifecycle phase and the alert queue. Read-only. |
| Lab | `lab propose` | Hypotheses linked to evidence. `lab evaluate` stays on the command line because it needs an independently signed file. |
| System | `sandbox doctor`/`check`, `plugins`, MCP and key configuration | What each confinement backend actually confines, plugin verification, key counts (never key material). |
| Native tools | `native TOOL OPERATION` | The twelve tools and their operations. Only operations that neither change state nor are operator-only can be run. |
| Updates | `update check` | Release source and version. The check is an outbound request and runs only when you press the button. |

Journal events record a resource **digest**, not the path or command text, so the graph shows digests and reason codes. It does not reconstruct file names the journal never stored. The journal has no per-call model events, so the agent node reports tool calls and the model node reports profile switches. Operations that share the journal but never start an agent run (native tools, for example) are not listed as runs.

Even a read-only native operation is governed: it passes policy and identity and records `started` and `completed` events in the journal.

## What stays on the command line

The browser never offers: signing a catalog (`jani-issuer sign-catalog`, offline), installing from a catalog in a governed or hosted run, `mirror record`, native operations that change state (`index build`, `context pin`/`assemble`, `planner create`/`report`, `pruner run`, `checkpoint create`, `workspace snapshot`, `evidence record`), operator-only operations (`planner verify`, `workspace rollback`, `verifier run`), agent registration and alert send/claim/resolve, `lab evaluate`, `update install`, and anything that would change authority or policy.

## Permission modes in the browser

The composer shows the live mode as a chip. Opening it lists Manual, Edit automatically, Plan and Auto with a sentence each; choosing one switches immediately (`POST /api/mode`, loopback and token only, journaled before it applies). The palette (`/`) has the same switches. In Manual the conversation shows an **edit** card with the exact path and content summary: **Allow once**, **Allow for this session** (moves to Edit automatically) or **Deny**. In Plan, Jani ends with a plan card instead of changes.

Bypass permissions appears in the picker only when `jani ui` was started with `--dangerously-bypass-permissions`. Choosing it asks first, in plain words, and a banner stays on every page while it is on, with a one-click way back to Manual. The page cannot turn Bypass on in a session that was not started with the flag, and the model cannot switch modes. The browser never binds `Shift+Tab` (it would trap keyboard focus).

## Plugins in the browser

The **Plugins** page shows the signed plugins the registry holds: each one's capabilities with effect, risk tier and approval class, what it asks for (outside services, secret names, data purposes, files), who may use it, and what it adds to the workspace.

- **Install from a catalog.** With `--plugin-catalog SRC` and a `--plugin-key` for each publisher you trust, the page lists the signed catalog (`GET /api/plugins/catalog`). **Review and install** shows exactly what the plugin asks for, and `POST /api/plugins/install` with `{id, digest}` installs only the digest that was reviewed. The install is journaled first, the plugin arrives **off**, and `POST /api/plugins/uninstall` removes it. A catalog that fails its signature is shown as an error and offers nothing. Install and uninstall are refused with 403 when `JANI_UI_PROXIED=1` (a hosted workspace keeps these in its own admin screens) and with 422 for a governed run.
- **Who can use it.** `POST /api/plugins/access` takes `{id, action, kind?, name?}`: `action` is `enable`, `disable`, `allow`, `disallow`, `block`, `unblock` or `everyone`, and `kind` is `person` or `team`. The rules are enforced in the broker, not the page, and every change is journaled.
- **Commands and panels.** `GET /api/plugins/contributions` lists what the signed manifests of plugins you may use declare. The **Panels** page loads each panel (`POST /api/plugins/panel`) and **Run…** in a plugin's detail runs a command (`POST /api/plugins/command`). The page draws plain strings the server rendered. A plugin ships no page code and the CSP is unchanged. Each call is a broker call, journaled as `connector.<plugin>.<capability>`.

Plugins run in a sandbox. On a local run started without one, a command or panel says so and names `--sandbox auto`.

## Authority is the process's authority

Scopes are frozen when `jani ui` starts, exactly as in the terminal session. The page cannot grant write or command rights, change policy or widen a budget; the mode picker only changes how often Jani asks within them. To change authority, restart with different `--allow-write`, `--write-path`, `--allow-exec`, `--exec-program`, `--policy`, `--identity` or `--contract` flags.

## Approvals keep separation of duties

A tool call that needs approval creates a request and stops. Nothing runs until a **different, verified** principal decides it and the requesting session attaches it with `/approval ID`.

- The browser can decide a request only when the process was started with a verified identity (`--identity FILE --identity-key ID:HEX`). Otherwise the request is refused with HTTP 403.
- The store still enforces its own rules: the requester cannot approve their own action, the role must match, and expired requests are refused. The UI surfaces the refusal text.
- In practice, run one `jani ui` as the operator and a second, on another port and with the approver's identity, against the same `--state-dir`.

## Trust boundary

- Binds `127.0.0.1` only. There is no flag to listen elsewhere.
- Every `/api/` call needs the random per-process token in `X-Jani-Token`. It is printed in the URL fragment so it never reaches a server log or `Referer`, and the page removes it from the address bar after reading it.
- The `Host` header must be exactly `127.0.0.1:PORT` or `localhost:PORT`, which blocks DNS rebinding.
- `POST` requires `Content-Type: application/json` and, if an `Origin` is sent, the same origin.
- The page is served with a nonce-based Content-Security-Policy, `default-src 'none'`, `connect-src 'self'`, no third-party hosts and no framing. The only worker it may start is one built from its own text (`worker-src blob:`), for the [tab's pulse](#the-browser-tab).
- Requests are bounded: 8 KiB per line, 64 headers, 64 KiB per body, 32 concurrent connections, 10 s read timeout.
- Transcript and journal text is rendered as text, never as HTML.

Anyone who can read the printed URL, or who can run code as your user on the same machine, can use the workspace with the authority the process was started with. Treat the URL like a credential. This is a convenience for a single operator, not a multi-user service.

## Limits

- No authentication beyond the token; no TLS; no remote or multi-user mode. `jani ui` itself stays loopback-only by design. A hosted, multi-user prototype is a separate front end, [jani-cloud](../cloud/README.md), that signs people in with ifinsta and runs one `jani ui` per person behind it.
- One agent session per process. A turn that is already waiting on the model cannot be preempted; Esc cancels cooperatively between model calls and tool calls.
- The graph shows 40 tool calls at a time with a pager for earlier ones. The journal view loads 200 events at a time, up to 1,000 matches; narrow with the filters beyond that.
- Verification: `backend/server/tests/ui.rs` covers the trust boundary, the refusals above, paging and filtering, and the real session wiring. Browser behaviour was exercised by hand against a scripted local model provider, in light and dark, at desktop and 400 px width. Not exercised: Windows, macOS, a live model provider, enterprise mode with a signed policy bundle, and a plugin that actually runs (this needs Linux with bubblewrap). The plugin pages are covered by `tests/plugin_catalog.rs`, `tests/ui.rs` and `tests/browser/plugins_browser.py`; the line of thought and the explorer are covered by `tests/browser/ui_browser.py`.
