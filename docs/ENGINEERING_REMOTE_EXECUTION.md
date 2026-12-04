# Governed remote execution (Phase 4)

Status: implemented with real cloud and SSH qualification. Nested Docker
execution is blocked by the qualification host; no production certification.

The original Phase 4 gate is to provision a scoped workload, execute, verify,
collect evidence and release resources. The real RunPod qualification
satisfies that lifecycle through the existing Jani broker. An operator
relay used the account's connected provider instead of exporting its
credential; direct REST v2 transport is implemented and contract-tested,
but a direct credential-bearing REST session was not exercised.

## Install and authorize

Install the reviewed tools outside the agent-writable worktree:
`jani_engineering_common.py`, `jani_runpod.py`, `jani_remote_targets.py`,
and optionally `jani_webops_gpu.py`. These are operator-trusted Linux
Python 3.11+ MCP adapters, not new authorization authorities. Do not
expose them as an unattended unconfined shell or grant broad allowlists.
Use a dedicated operator identity, restricted credentials and task
contract; keep private configuration, input files and state outside the
agent's worktree. Read-only declarations do not grant authority for
mutations. Use the normal Jani broker approval flow.

All three bridges accept `--config /trusted/profile.json
--trusted-operator` from the exact configured workspace. Use a private
state directory (0700) per immutable configuration and account. They
expose named aliases and job labels, not arbitrary model-supplied commands,
paths, hosts, URLs, image tags or provider IDs. The operator authors all
argv and approves the input digest. Treat remote outputs as untrusted
evidence, not proof of correctness. Acceptance must be performed
independently. Do not put secrets in inputs, argv or job output.

## RunPod REST v2

Use a scoped RunPod key with only required pod read/write permissions.
Supply it through `RUNPOD_API_KEY` to the trusted adapter, not in config,
arguments or a prompt. The fixed TLS endpoint is
`https://api.runpod.io/v2`. The adapter uses create/get/list/exec/delete;
there is no automatic retry of an ambiguous create or job. The durable
ledger binds to both configuration and credential identity (key rotation
requires operator reconciliation rather than silently switching accounts).
Example profile:

```json
{
  "version": 1,
  "workspace": "/trusted/worktree",
  "state": "/trusted/cloud-ledger",
  "budgetMilliUsd": 200,
  "profiles": {
    "worker": {
      "image": "rust:1.95-bookworm",
      "disk": 20,
      "cloud": "SECURE",
      "gpu": {"id": "NVIDIA A40", "count": 1},
      "maxMilliUsdPerHour": 700,
      "leaseSeconds": 900,
      "inputs": {
        "input": {"path": "/trusted/input.txt",
                  "sha256": "0000000000000000000000000000000000000000000000000000000000000000"}
      },
      "jobs": {
        "check": {"argv": ["/usr/bin/python3", "-c",
          "from pathlib import Path; Path('result').write_bytes(Path('input').read_bytes().upper())"],
          "seconds": 10}
      },
      "outputs": {"result": "result"}
    }
  }
}
```

Replace the illustrative input digest with the actual approved digest.
CPU profiles use `"cpu":{"id":"cpu3c","vcpuCount":2}` instead of GPU.
The example reserves 175 milliUSD for 900 seconds at 700 milliUSD/hour;
the returned actual hourly rate is checked, and an over-price workload
is marked for termination. These are admission estimates, not actual
billing or a guaranteed provider hard spending limit. Image tags are
development examples; pin immutable reviewed images in production.

Example MCP configuration:

```json
{
  "version": 1,
  "mcpServers": {
    "cloud": {
      "command": "/usr/bin/python3",
      "args": ["/trusted/tools/jani_runpod.py", "--config",
        "/trusted/cloud.json", "--trusted-operator"],
      "inheritEnv": ["RUNPOD_API_KEY"],
      "runInWorktree": true,
      "tools": ["catalog", "budget", "provision", "status", "upload",
                "run_job", "job_result", "download", "release", "reconcile"],
      "readOnly": ["catalog", "budget", "status"],
      "timeoutSeconds": 120
    }
  }
}
```

Workflow: catalog -> provision -> status -> upload -> run_job ->
job_result (if needed) -> download -> independent acceptance -> release.
The reservation name is recorded before creation; reconcile searches
bounded owner-scoped pages and never issues a second create. Status
RUNNING is not proof that the exec endpoint is ready. An upload is
idempotent only for identical approved bytes; a job intent is exclusive,
so recover its recorded result instead of rerunning. Release verifies
exact identity, requests termination and independently checks absence.
If unavailable or ambiguous, retain the reservation for reconciliation.

Uploads/downloads are bounded to 128 KiB, digest checked at both ends and
stored as private operator evidence; no server-provided path is trusted.
Remote jobs have an operator-pinned argv, an 18-second maximum execution
duration, process-group termination and bounded log files. Long-running
deployments need dedicated lifecycle adapters. This helper is not a
container sandbox: hostile processes could escape groups or manipulate
their own evidence. It uses a dedicated workload and private directory,
not access to existing user pods.

## SSH and Docker

The `jani_remote_targets.py` adapter exposes `catalog`, `open`,
`status` (ledger observation), `upload`, `run_job`, `job_result`,
`download`, and `release`. Its config has version, workspace, state
and a `targets` object. Each target has `kind`, `transport`,
`leaseSeconds`, `inputs`, `jobs`, and `outputs`; inputs/jobs/outputs
use the same schema as RunPod.

- SSH transport requires `host`, `port`, `user`, `identityFile`,
  `knownHosts`, and `python` (absolute remote executable). Only a
  pinned non-root user and explicitly pinned host key are accepted;
  no agent forwarding, interactive terminal, proxy command or TOFU.
  SSH uploads are limited to 64 KiB. Release deletes the owned remote
  directory, not the host. The target is trusted and operator-provisioned.
- Docker transport requires `socket` (canonical Unix socket),
  `image` (immutable image digest), `python`, `memoryMiB`,
  `cpus`, and `pids`. The image must already be available and contain
  the pinned Python and /bin/sleep. No implicit image pull, host bind
  mounts, host network or privileged containers. The configured
  container is read-only, non-root, cap-dropped, no-new-privileges,
  with bounded tmpfs and CPU/memory/PID limits. The adapter inspects
  the resulting policy and releases by unique label and identity.
  A Docker socket is privileged infrastructure access; do not expose
  it to the model, and use an isolated reviewed daemon.

The actual OpenSSH fixture passed transport, non-root execution,
host-key refusal, digest transfer, result recovery and cleanup.
The Docker daemon started, but the actual image pull failed when
RunPod denied creation of a mount namespace. The actual daemon's
missing-image refusal and reconciliation passed. Positive nested
container execution is unqualified; no weaker fallback is used.

## WebOps GPU development lifecycle

`jani_webops_gpu.py` wraps the existing WebOps RunPod Ollama management
command with an explicit operator-owned profile. Its config contains
`version`, `workspace`, `state`, `webops` (canonical control-panel
directory), `python` (trusted WebOps interpreter), `install` (dedicated
install root), `name` (unique jani-prefixed name), `model`, `port`,
`upstreamPort`, and `leaseSeconds`. WebOps and Ollama must already be
installed in a disposable GPU environment, with database migrations,
the unprivileged webops user and an administrator account configured.
The development management command is privileged; do not use it as
a general production model hosting service. Expose no control-panel
or upstream port. Use a unique port/name not reserved by another
WebOps row. The bridge offers catalog, start, status, probe, stop and
reconcile; startup is queued until model installation and gateway
readiness are observed. The probe uses a fixed synthetic prompt and
the generated private local gateway key only in-process. It confirms
unauthenticated 401, authenticated model listing and actual chat
completion without disclosing the credential or model output.

A real Qwen3 1.7B deployment on A40 passed the broker-driven lifecycle:
model pull, running status, authenticated inference, GPU compute-process
observation, stop and independently closed ports. This is a live model
with a scripted engineering tool driver; not autonomous live reasoning
for the infrastructure task. The previous live engineering/vision
model acceptance is separate.

## Expiration and recovery

All three adapters offer a separate `--reap` invocation from the
same configured workspace, using the operator credential where required.
An independent operator service or timer should invoke it regularly,
including after a Jani crash; it locks the ledger per operation, identifies
expired reservations, attempts verified release and returns unresolved
effects for operator escalation. Test the timer and reconciliation in
the intended deployment environment. It must remain alive independently
of the agent. There is no automatic cloud-side TTL or hard bill cap
from this code; lock contention, host failure, provider outage or an
ambiguous create can prevent timely cleanup. Neither provider-side hard
spending limits nor production credential/namespace containment are
qualified. Never claim that a stopped model releases cloud billing.
The real A40 workload was explicitly terminated and provider absence
observed; the reaper and over-price cases were separately unit-tested.

## Evidence and scope

`verify_engineering_p4_remote.py` drives the actual Jani MCP broker
with a scripted model. Its fixture-only local file relay requires a
trusted external operator to execute the recorded exact provider
requests. This is not a production transport and does not expose the
provider credential. Real GPU provisioning, transfer, job and release
were exercised across resumed sessions after the exec readiness
failure. The actual returned file was checked independently.

`verify_engineering_p4_targets.py` exercises an actual OpenSSH fixture
and a real Docker daemon's fail-closed path. `verify_engineering_p4_gpu.py`
exercises actual WebOps model deployment and gateway on a GPU. These
scripts are for disposable environments, not production.

Application review and cancellation were previously qualified. WebOps
does not expose a version-rollback operation in the reviewed owner-scoped
MCP API. Executable application promotion, release routing and rollback
remain Phase 6 gates. Pre-session model selection remains pinned;
mid-session provider migration is not implemented because transparent
context replay could cross an authorization or data residency boundary.
No production isolation claim or positive Docker execution qualification
is inferred. Full Phase 4 closure under the programme's no-unqualified-gate
rule remains blocked by Docker target qualification.
