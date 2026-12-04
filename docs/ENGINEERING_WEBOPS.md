# Governed WebOps integration (Phase 4 increment)

Status: real development lifecycle verified on RunPod; full Phase 4 remains open.

Jani is the engineering agent and model-facing authorization broker; WebOps
owns deployment identities, model preflight, workload admission, queues and
runtime lifecycle. The bridge does not replace either authorization boundary.
It speaks the existing owner-scoped WebOps `/api/mcp/` JSON-RPC endpoint over
HTTPS or explicit development IPv4 loopback; no redirects or arbitrary URLs
are accepted from the model. It uses a separate MCP control credential, never
the inference key. No WebOps code was changed.

## Operator installation

Install trusted copies of `tools/jani_webops.py`,
`tools/jani_model_route.py` and `tools/jani_engineering_common.py` outside
the agent-writable repository. Use Linux with Python 3.11+.
Create a private, persistent state directory (mode 0700) for one exact
worktree, tenant/account and configuration. Configure WebOps' own reviewed
runtime and issue a dedicated least-privilege MCP token. For a local MCP bridge
the token is supplied as `WEBOPS_MCP_TOKEN` by the operator, never in the
model's prompt or repository. Local MCP is an operator-trusted process,
not a tenant sandbox; prevent other subprocesses, agents or users from
accessing its credential and state using independent OS isolation. Do not
enable arbitrary command execution in the same unconfined credential-bearing
session. Use a separate read-only token for monitoring-only sessions.

Example operator-owned bridge configuration, stored outside the worktree:

```json
{
  "version": 1,
  "workspace": "/trusted/worktree",
  "endpoint": "https://panel.example.com/api/mcp/",
  "state": "/trusted/webops-ledger",
  "budgetMilliUsd": 100,
  "leaseSeconds": 900,
  "models": {
    "small": {
      "model": "HuggingFaceTB/SmolLM2-135M-Instruct",
      "capabilities": ["text"],
      "milliUsdPerHour": 240
    }
  },
  "applications": {
    "review": {
      "repository": "https://github.com/ifinsta/jani",
      "branch": "main",
      "allowLifecycle": false
    }
  }
}
```

Rates are operator estimates in thousandths of USD per hour, not provider
prices. Here the 900-second reservation is 60 milliUSD ($0.06). Reserve the
entire lease before creation; reservations are never silently refunded,
including after stop, failure or lost responses. Expiration denies new
inference/start/restart but is not a provider-side termination timer. A
stopped WebOps model may still occupy a reserved slot/storage; it does not
terminate a RunPod or release cloud billing. This is an admission estimate,
not actual metering, a hard financial cap or remote cleanup guarantee.

Explicit local MCP configuration:

```json
{
  "version": 1,
  "mcpServers": {
    "webops": {
      "command": "/usr/bin/python3",
      "args": ["/trusted/tools/jani_webops.py", "--config",
               "/trusted/webops.json", "--trusted-operator"],
      "inheritEnv": ["WEBOPS_MCP_TOKEN"],
      "runInWorktree": true,
      "tools": ["catalog", "recommend", "budget", "status", "logs",
                "provision", "control", "probe", "request_app", "reconcile"],
      "readOnly": ["catalog", "recommend", "budget", "status", "logs"],
      "timeoutSeconds": 60
    }
  }
}
```

Use Jani's normal approval flow for mutations. Add only explicitly authorized
effects to MCP `allow`; do not copy a broad allowlist into production.
Never expose credentials, arbitrary deployment IDs, URLs, commands or app
environment variables as model arguments.

## Model and deployment workflow

- `catalog`: intersect operator aliases with WebOps' live reviewed CPU
  catalog, report runtime availability and queue durability.
- `recommend`: rank approved text-completion models by operator-estimated
  rate. Vision and chat-tool requests return no CPU candidate, not a false
  capability claim.
- `provision`: recheck server preflight and reserve the entire estimated
  lease before submitting one reviewed CPU deployment.
- `status` / `logs`: exact reservation identity and live runtime state,
  bounded deployment-event logs with best-effort sensitive-line omission.
- `probe`: fixed synthetic completion; returns latency/length, not arbitrary
  prompts or source egress.
- `control`: start, stop or restart owned model within its allowed lifecycle;
  stop remains available after lease expiration. Independently re-observe
  runtime after mutation. Application lifecycle requires explicit
  `allowLifecycle` and prior WebOps operator approval.
- `request_app`: submit only the pinned public repository/branch for
  review, never bypass executable build approval. Cancel unapproved requests
  using `control` with `cancel_request`. No delete/release rollback API is
  exposed by this bridge.
- `reconcile`: search bounded owner-scoped pages for the exact unique
  recorded name; never resubmit a lost create. Unresolved intents retain
  their budget. Operator intervention is required when the remote record
  cannot be confirmed (including ambiguous cancellation). State is written
  atomically with fsync and a single-process lock; it is not a distributed
  transaction or tamper-proof journal.

The bridge has no automatic remote mutation on disconnect. Operators must
reconcile unfinished work and explicitly stop resources. WebOps' server
policy, capacity, authentication and rate limits remain authoritative.
Review the ledger and WebOps status before restarting a failed operation.

## Pre-session selection and failover

The existing WebOps CPU inference API exposes completions only and cannot
serve Jani's chat-tool conversation. Use a separately approved chat gateway
such as WebOps' development Ollama gateway for the main agent. The operator
can rank registered compatible chat/vision gateways before a new Jani
session using `jani_model_route.py`. Capabilities are operator declarations;
authenticated `GET /v1/models` proves advertisement, not actual capability.
No model/user data is forwarded during selection.

```json
{
  "version": 1,
  "profiles": {
    "engineering": {
      "base": "https://approved-gateway.example.com/v1",
      "model": "qwen3:8b",
      "keyEnv": "ENGINEERING_GATEWAY_KEY",
      "capabilities": ["chat_tools"],
      "milliUsdPerHour": 400
    }
  }
}
```

```sh
python /trusted/tools/jani_model_route.py --config /trusted/routes.json \
  --capability chat_tools --max-milli-usd-per-hour 500
python /trusted/tools/jani_model_route.py --config /trusted/routes.json \
  --capability chat_tools --max-milli-usd-per-hour 500 \
  --jani /trusted/bin/jani -- run "Inspect the repository"
```

Unavailable, unauthenticated or non-advertising candidates are skipped in
estimated-cost order. Launch pins one provider and removes other profile
keys from its environment. The launch arguments are operator-authored,
not exposed as an agent tool. No mid-session replay or cross-provider
migration occurs; sensitive source context must not be silently rerouted.
Production identity, network and secret-management controls are external.

## Qualification

`tools/test_jani_webops.py` exercises policy and lost-response recovery.
`tools/verify_engineering_p4_webops.py` requires a disposable local WebOps
panel at 127.0.0.1:8090 with Supervisor, Redis/Channels, reviewed CPU
dependencies and a working background processor. It creates a disposable
WebOps owner and control token, drives actual Jani broker operations, waits
on real model deployment, verifies inference and stops the model. It also
submits and cancels a real review request. The provider driving Jani's
operations is scripted; WebOps deployment, weights, inference and stop
are real. The fixture revokes its token and independently checks runtime
inactive. The operator must release the stopped model registration or
dispose the isolated panel.

`tools/verify_engineering_p4_route.py` runs the actual WebOps authenticated
gateway against a scripted upstream: unauthorized 401, approved fallback,
and a Jani tool turn without credential disclosure. It is protocol evidence,
not new GPU model inference evidence. The earlier P2/P3 live GPU evidence
remains separate. Two new GPU allocation attempts lacked capacity.

Remaining Phase 4 gates: native RunPod provisioning/termination from Jani,
provider-side hard spending/lease enforcement, production credential
isolation, Docker/SSH remote execution and file transfer, autonomous GPU
deployment management, mid-session safe model migration, actual executable
application deployment and version rollback. Do not infer those capabilities
from this development increment.

### Subsequent remote-execution increment

See [Governed remote execution](ENGINEERING_REMOTE_EXECUTION.md) for
the subsequent RunPod, SSH, Docker and GPU implementation and actual
A40 qualification. The development GPU lifecycle and authenticated
inference passed, and the cloud workload was terminated. Docker
positive execution remains host-blocked; hard provider TTL/spending
caps, production isolation, executable release rollback and mid-session
provider migration are not claimed.
