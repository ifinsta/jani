# Local runtime and browser engineering (P2/P3)

Status: opt-in Linux engineering implementation; not production certification.
The existing Jani broker is the model-facing authority. The helper is a trusted
local MCP server, not a second authorization system or OS sandbox.

## Install and configure

Install trusted copies of the following seven Python modules outside the
agent-writable worktree:
`jani_engineering_mcp.py`, `jani_engineering_common.py`, `jani_runtime.py`,
`jani_process_guard.py`, `jani_browser.py`, `jani_debugger.py`, `edge_telemetry_summary.py`.
Use an operator-owned Python 3.11+ environment. Jani canonicalizes executable
paths; create a venv with `--copies` rather than a symlink-only interpreter.

```sh
python3 -m venv --copies /trusted/engineering-venv
/trusted/engineering-venv/bin/pip install -r tools/requirements-engineering.txt
```

Install Chromium, GDB and the intended service toolchain separately.
Configure explicit absolute paths, a single worktree and an initially empty
private evidence directory outside it. Use only a trusted disposable/test
workspace, and protect the configuration, executables, baselines and evidence
from the agent and target process with OS-level controls as appropriate.
This example uses a preconfigured local service and an operator-pinned PNG:

```json
{
  "version": 1,
  "workspace": "/trusted/worktree",
  "artifacts": "/trusted/evidence",
  "services": {
    "app": {
      "argv": ["/usr/bin/python3", "server.py", "8123"],
      "health": "http://127.0.0.1:8123/health",
      "debugArgv": ["/trusted/bin/debug-target"],
      "lifetimeSeconds": 180
    }
  },
  "browser": {
    "origin": "http://127.0.0.1:8123",
    "executable": "/usr/bin/chromium",
    "viewports": {"desktop": {"width": 800, "height": 600}},
    "baselines": {
      "desktop": {
        "path": "/trusted/reference/desktop.png",
        "sha256": "OPERATOR_SUPPLIES_ACTUAL_SHA256",
        "maxChangedRatio": 0.0
      }
    }
  }
}
```

Optional Edge configuration is exactly one of these modes, with the expected
scope specified by the operator: `{"summary":"/trusted/summary.json",
"tenant":"t","device":"d","stream":"s","epoch":1}` or the same scope
with `"inspector":"/trusted/edge-telemetry-inspect",
"database":"/trusted/native.db"` replacing summary. These consume the existing
Edge summary/1 contract and do not change Edge or grant remote execution.

Configure a separate, operator-owned MCP file outside the worktree:

```json
{
  "version": 1,
  "mcpServers": {
    "engineering": {
      "command": "/trusted/engineering-venv/bin/python",
      "args": ["/trusted/tools/jani_engineering_mcp.py", "--config",
               "/trusted/engineering.json", "--trusted-workspace"],
      "runInWorktree": true,
      "readOnly": ["runtime_status", "runtime_logs", "runtime_health",
                   "runtime_edge", "browser_dom", "browser_ax", "browser_events"],
      "timeoutSeconds": 60
    }
  }
}
```

Only add an effectful tool to `allow` when explicitly authorized for this task.
For example, start/stop, debug launch, browser navigation and clicks, screenshot
and comparison are effectful. Browser actions can change application state.
The service rejects unknown arguments and cannot choose an arbitrary
executable, PID, external origin, output location or approved baseline.
Discover the available tools with `jani mcp servers --mcp-config FILE`.
`jani deliver --mcp-config FILE` now loads explicit local MCP configuration;
it does not load default local services for unattended delivery. Existing
enterprise/signed-gateway restrictions and `--no-mcp-servers` remain intact.
For a fixture with a fixed configured workspace, use `--no-worktree` only
when expressly appropriate. Default worktree delivery requires configuration
bound to that actual worktree, not the operator's original checkout.

## P2 Runtime tools

- `runtime_start`, `runtime_status`, `runtime_stop`: a named, preconfigured
  service, supervised with an owned process group and a separate liveness
  lease watchdog. No attach/kill by arbitrary PID. A watchdog exits 124 on
  lease loss or lifetime expiration; a natural target exit retains the exit
  status (signals are mapped to 128 + signal). The PID reported is the
  supervisor PID, not necessarily the application PID.
- `runtime_logs`: bounded stdout/stderr ring, cursor, best-effort redaction.
  There is no general log persistence, external log aggregation or guarantee
  that arbitrary sensitive output will be redacted.
- `runtime_health`: one local HTTP GET, configured endpoint, no redirects,
  observed status and latency. A health result alone does not prove which
  process served a port; use a dedicated fixture port.
- `runtime_debug`: fixed GDB batch launch, run and bounded thread backtrace
  of an operator-configured target. No arbitrary commands, expression
  evaluation or attach. Persistent debugging is described below.
- `runtime_edge`: read exact-scope summary counters via the existing Edge
  reader or configured local inspector. The summary is untrusted operational
  evidence, not an attestation.

Limits: eight configured services, 5–600 seconds per configured service,
128 retained log fragments, 32 returned per call, 25-second debugger lease.
Local process-group termination does not contain a hostile child that escapes
the group. Linux only; Windows/macOS not qualified.

## P3 Browser tools

- `browser_open` / `browser_close`: isolated Chromium context with a configured
  desktop or narrow viewport. No persisted user profiles or cookies.
- `browser_navigate`: relative path on the exact numeric-loopback origin;
  intercepts requests, refuses other origins, redirects and WebSockets,
  disables service workers and downloads. No arbitrary page evaluation.
- `browser_dom`: bounded element/layout observations; `browser_ax`: bounded
  ARIA accessibility snapshot; `browser_events`: page/console/HTTP errors
  and blocked request count.
- `browser_fill` / `browser_click`: exact accessible label or role/name.
  Password, file and hidden field fills refused.
- `browser_screenshot`: immutable PNG artifact with SHA-256 and viewport.
- `browser_compare`: checks capture digest and operator-pinned baseline
  digest, same dimensions, computes changed pixels and ratio, writes a
  separate diff PNG, evaluates the fixed operator threshold. Never approves
  a baseline or claims human review.

Browser action and screenshot timeouts, 80 DOM entries, four viewports,
bounded 16 MiB artifacts, 256 calls and 30-minute/5-minute idle service
lifecycle limits apply. The browser adapter is not an OS network boundary:
browser internals, a hostile local application or deliberate process escape
are not fully contained by Playwright routing. Run in independently isolated
test infrastructure. Chromium sandbox is requested by default; an explicit
`allowNoSandbox: true` is only for trusted isolated qualification.
Screenshots remain operator evidence by default. Explicitly authorized local
vision runs can also receive bounded inline screenshot pixels (see below). No automatic
baseline updates, human approval, general web automation or WCAG certification.

## Reproduce the acceptance gate

```sh
python3 -m unittest discover -s tools -p test_jani_engineering.py -v
/trusted/engineering-venv/bin/python tools/verify_engineering_p23.py \
  --jani target/debug/jani --chromium /usr/bin/chromium \
  --out /tmp/p23-report.json --proof-dir /tmp/p23-proof \
  --disposable-trusted-fixture
```

The fixture uses an actual service, a real injected GDB crash, HTTP 503 and
disabled form/visual mismatch, then a scoped configuration repair through
the actual Jani MCP broker and write tool. Independent `jani deliver`
acceptance runs a separately stored operator program: health 200, actual
Chromium form journey by keyboard, no horizontal overflow and exact
reference screenshot at desktop and narrow mobile widths. The loopback
model provider is scripted and checks observations before issuing its known
repair; this is not evidence of general live-model debugging autonomy.
Edge summary intake is exercised against a synthetic scope; the real native
collector/inspector qualification remains separately documented in
[Edge observability](EDGE_OBSERVABILITY.md). See the dated RunPod evidence
for scope, limitations and actual measured results.

## Follow-up: interactive debugger

The operator-pinned debug executable can now be opened with `debug_open`.
Use `debug_breakpoint` with a function symbol or canonical workspace source
path and line, `debug_resume` with run/next/step/finish/continue,
`debug_stack`, `debug_remove` and `debug_close`. The GDB/MI session is
persistent and bounded, uses a separate liveness watchdog, suppresses
inferior console output and frame argument values, and closes on transport
failure or an eight-second operation timeout. No arbitrary MI, attach,
expression evaluation, or memory writes. Add only authorized effectful
operations to the MCP allowlist; stack is read-only. Real breakpoint hit,
step, stack, removal and normal exit were exercised through Jani's broker.
Process-group supervision is not an escape-proof process namespace.

## Follow-up: screenshot pixels for a vision model

The browser config may explicitly set `"allowInlineImages": true`. The
MCP operator must additionally list `"imageTools": ["browser_view_capture"]`
and expose that operation. Jani requires explicit `--vision`, and governed
runs still refuse image egress. Only local stdio MCP servers can request this
opt-in. The adapter verifies capture ownership and digest, transcodes the
PNG to a bounded JPEG (at most 1024 pixels on the longest side, 512 KiB),
and returns one MCP image block. Jani validates MIME and base64, stores
digest-addressed bytes, and expands a reference into an image part of the
next provider request. No server-provided path or remote URL is fetched.
Screenshots are sensitive and not text-redactable; use only authorized
content and a trusted vision provider. A live Qwen3-VL test read a random
synthetic code from pixels with no DOM/AX tools exposed.

## Follow-up: kernel confinement

`jani_engineering_isolation.py` is an opt-in operator-owned MCP launcher;
install it alongside the trusted modules. Run it under a dedicated
non-root UID with an externally provisioned, reviewed configuration and
profile. In the MCP server entry, replace the adapter args with
`["/trusted/tools/jani_engineering_isolation.py", "--config",
"/trusted/engineering.json", "--profile", "/trusted/isolation.json",
"--mode", "landlock"]` (or explicitly select `namespace`). Keep the
interpreter and all modules outside the agent-writable worktree. The
profile has version 1, exact workspace, canonical absolute `readOnly`
paths including the worktree and installed tool dependencies, owner-private
`writable` directories including the configured artifacts and a separate
`scratch` directory, and explicitly permitted `tcpPorts`. No writable
scope may overlap trusted read paths. Review read paths carefully: an
approved directory permits its subtree.

Landlock mode requires Linux x86_64/aarch64 ABI 4 or newer and applies
filesystem and TCP port rules, no-new-privileges, and a cleared environment
before executing the adapter. The runtime and browser children inherit the
kernel rules. This does **not** restrict destination addresses within an
allowed TCP port, UDP, arbitrary IPC, or all special files/devices.
It is not full production network or process confinement.

Namespace mode requires working Bubblewrap user, mount, PID, network, IPC
and UTS namespaces, a minimal read-only mount profile and private /proc,
/dev and /tmp. It never falls back to an unconfined process. Chromium
sandboxing remains independently configurable; do not disable it for
untrusted production pages. On RunPod the host denied new user namespaces;
strict mode refused to start. Landlock was independently exercised under a
non-root UID with real runtime/browser processes, denied outside reads and
writes, denied writes to the worktree, and denied unapproved TCP bind/connect.
A real rendered screenshot and health 200 were obtained in the narrower
profile. Full namespace and production-host qualification remain open.

## Follow-up: independent live model and Edge qualification

`tools/verify_engineering_p23_live.py` uses the operator-configured
`JANI_API_BASE`, `JANI_MODEL` and provider credential environment.
It does not script provider responses. The Qwen3 8B model, deployed via
WebOps on an isolated GPU pod, completed the scoped repair and independent
host acceptance in one round. This is a bounded synthetic task, not a
general engineering benchmark. `tools/verify_engineering_vision_live.py`
qualifies actual screenshot perception; `tools/verify_engineering_isolation.py`
qualifies real kernel filesystem/TCP restrictions and checks strict-mode
startup. Run the latter as a dedicated non-root fixture user, not root.

The connected Edge native Rust collector, producer, ingest and inspector
were built and exercised in a separate disposable test workspace. Seven
native transport scenarios passed; a real collection run delivered two
observations, and Jani's `runtime_edge` consumed the actual local
inspector result. Edge remains the telemetry owner. No private Edge/IITF
source or credentials are published in Jani. No production activation.
