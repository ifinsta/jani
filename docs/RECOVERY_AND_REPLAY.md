---
id: JANI-OPS-001
title: "Recovery and replay"
status: implemented-partial
owner: backend/server/src/agent.rs
version: 1.2.0
last-reviewed: 2026-12-04
source:
  - backend/server/src/agent.rs
  - backend/server/src/dispatch.rs
  - backend/core/src/journal.rs
  - backend/core/src/recovery.rs
  - backend/server/src/deliver/completion.rs
  - backend/server/src/deliver/queued_commit.rs
  - backend/server/src/interrupted.rs
tests:
  - backend/core/src/recovery.rs
  - backend/server/tests/cli.rs
  - backend/server/tests/dispatch.rs
  - backend/server/tests/work.rs
  - backend/server/tests/reliability.rs
---

# Recovery and replay

`jani recovery status` is a read-only inventory. It checks the entire journal hash chain and lists recorded completions, recorded failures, and unfinished runs that require reconciliation. Recovery of an earlier effect requires evidence from the system that performed it.

Journal writers verify the existing chain before opening it for append. An open writer verifies new records from its last trusted digest and refuses a detected truncation. Startup, audit verification and recovery require a final newline. Concurrent writers require working filesystem locks. Detecting rollback to an earlier complete chain requires an independently held cutoff. Protect the journal from writes outside the cooperating writer protocol.

The CLI and interactive run inspection commands verify the complete chain and select the requested run from the same locked read.

For recovery after loss of the local state directory, use the [cold backup and disaster recovery runbook](BACKUP_RESTORE.md).

Queued local delivery supports recovery after the worker journals the finalization intent. The worker verifies the saved intent and current claim, compares the live branch with the recorded parent and commit, and restores the reports and queue result. Windows and Linux integration tests exercise recovery on both sides of the branch update. Independent release execution is still required. [Durable work](WORK.md)

## Webhook and schedule delivery

Each live intake delivery has one task assignment. The local task store keys the delivery by tenant, source and delivery ID, and binds it to the event, parsed work contract and workspace. The first successful invocation returns a JSON `answer` and `turnStatus`. A matching retry returns the original turn status and sets `deduplicated` to `true`. `waiting_approval`, `waiting_input` and `paused` describe work that can continue through the normal task resume command. Use a fresh task ID for a new live delivery. Keep all workers that can ingest the same event on the same durable task store.

Stop all old dispatch workers before enabling this version on a shared store. Earlier binaries do not consult the new claim table. A rollback requires reconciling the newer delivery IDs before restarting old workers. If startup reports `delivery was released`, the agent turn did not start and the same delivery can be submitted again after fixing the startup error.

An interrupted claim and a legacy delivery record require operator reconciliation before further work. Identify the task and delivery from the command diagnostic and check the audit journal and the source system for effects. A crash before the first run event can leave a claim with no matching journal entry. An earlier dry-run marker alone cannot establish the safety of replay. There is no automated claim reset or cross-host reconciliation workflow. [Command-line reference](CLI_REFERENCE.md)

## Resuming a task whose process ended

A turn saves the conversation when the model's reply arrives and after each tool result. If the process dies, `jani resume --task ID` continues it:

- Nothing is run again. The first call without a result is answered as interrupted, with an unknown outcome; later calls in the same reply are answered as not run.
- The model is told to look at the worktree before repeating anything. The earlier turn's journal run stays unfinished, and `jani recovery status` still lists it.
- A lock held for the length of a turn tells a dead run from a live one: while another process holds it, resume refuses with `TASK_STILL_RUNNING`. The lock relies on the local filesystem.
- A turn that failed or was stopped while the process lived is covered [below](#turns-that-stop-while-jani-is-running).

This is for interactive and `run` tasks. Queued `work` tasks keep their [quarantine rules](#phase-10-conservative-lease-recovery), and restricted MCP runs keep their own boundaries.

## Turns that stop while Jani is running

A turn that ends without an answer either keeps what it did or is removed from the conversation. File and external effects remain in both cases, and nothing is run again.

| The turn ended because | Conversation |
| --- | --- |
| it was stopped, the provider failed or rejected a later request, the reply could not be used, or a budget ran out | Kept. Unfinished calls are answered as interrupted, and a runtime note says why |
| data policy, egress or output inspection refused it, or the kill switch halted it | Removed, back to before the prompt |
| it never reached the model, or the provider rejected its first request outright | Removed |
| the run is a restricted MCP agent, or the failure cannot be placed | Removed |

If a kept turn is refused or blocked twice in a row before the model answers anything, it is removed as well, so one bad exchange cannot wedge a session. `jani run` and `jani resume` print the task to resume when steps were kept. `/new` drops an unfinished turn along with the conversation.

`<state-dir>/stopped/` notes which tasks are waiting and why. `jani ui` lists them, with tasks whose process ended, as [interrupted work](WEB_WORKSPACE.md#work-that-stopped).

## Required recovery protocol
1. Before any effect, persist a task/step identifier, operation digest, policy revision, identity, resource and optional source-issued idempotency key.
2. After executing, capture a verified result receipt; if process death falls between effect and result, mark the outcome unknown.
3. Query an authoritative source before retrying ambiguous remote operations. Never interpret a model assertion, HTTP timeout or synthetic fixture as evidence of nonexecution.
4. On restart, verify worktree hashes, renewed authorization, still-valid delegation, spent budget, sandbox availability and audit integrity.
5. Fence stale workers with future lease generation tokens; only one authorized owner may commit a step.
6. Compensate only when the external system supports a separately authorized compensating operation. Do not invent payment rollback.
## Cooperative cancellation boundary (source implemented, unverified)

The interactive terminal uses an atomic cancellation token. Ctrl+C requests cancellation while keeping the session open. The agent checks before model/tool work and subsequent tool calls, and records `cancelled_by_operator` in its journal. It cannot forcibly stop an already-running command or blocked model request. Earlier external effects remain subject to reconciliation.

## Source-level recovery inventory

`jani recovery status` emits `jani.recovery-status/v1` with tenant/task/run IDs, last recorded run outcome, event counts and denials. Every run has `safeToAutoReplay: false`. A crash between the actual effect and its journal outcome can remain ambiguous even if the hash chain validates; only independent source reconciliation can resolve that. Three unit tests cover abandoned runs, recorded model completions and tampered journals.

## Evidence for independent review

`jani evidence RUN_ID` produces a verified audit-only run receipt without executing models or tools. It records a digest and outcomes as observed in the journal, explicitly distinguishing these from acceptance test results. A matching CLI integration test checks both valid evidence and refusal of corrupted evidence. No autonomous resume or signed attestation is implied.

## Current gaps
- There is no tool-outcome reconciler or external effect transaction: after an interrupted call, finding out what happened is up to the model and the operator.
- Planner checkpoint resume explicitly reports agentExecutionResumed false and externalSideEffectsReplayed false.
## Acceptance
- Inject crashes before and after side effect, expiry during downtime and competing resume; show no duplicate irreversible action.

## Change control
Source changes require review against negative tests; model assessments do not replace execution evidence.


## Phase 10: conservative lease recovery

Expired unsealed local work is quarantined as uncertain after its local
execution lock is released. A worker cannot automatically resume it, even
if its conversation checkpoint survived. Sealed local finalization is
still recoverable under the saved generation, journal intent and renewed
authority; missing evidence cannot fall back to a model turn. Previously
recorded explicit operator retries of failed/cancelled work remain a separate
local workflow and require operator judgment about earlier effects.

The native organisation dispatch store also supports a transactional,
supervisor-scoped quarantine of an expired running assignment. Wrong tenant,
department, epoch, role, or still-live lease is refused. A quarantined
assignment cannot be reoffered through the normal state machine. This is a
single-authority SQLite transition, not a distributed lease server.
Neither expiry nor process death proves remote effects were absent.

Stop earlier binaries before upgrading. They do not implement the new
quarantine rules. State directories, locks, clocks and trust roots must be
controlled by the trusted host. Distributed worker enrollment, monotonic
lease fencing at each external effect, authoritative source reconciliation,
replication, failover and independent crash/fault verification remain
release gates. No multi-host deployment is authorized by this change.
