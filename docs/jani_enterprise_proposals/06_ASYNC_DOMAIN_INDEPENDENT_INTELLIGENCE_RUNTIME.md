# 06 — Asynchronous, domain-independent intelligence runtime

- Status: PROPOSED; no implementation or production certification implied.
- Date: 2026-11-30
- Target: ifinsta/jani, main
- Jani inspected baseline: c1b0eafb45e0e64b094e05219cc62d298296b5ec
- ifinsta inspected baseline: ec6f9fccb00b8f39206408dcf1614bb034139cc8
- Dependencies: proposals 01–05; their sandbox, governance and plugin safety constraints remain normative.

## 1. Objective and scope

Evolve Jani from a coding-first agent into a reusable Rust intelligence runtime for engineering, commerce, education, finance, aviation and other applications. Borrow the strongest patterns from ifinsta Assistant rather than copying its Django internals. Make the managed execution path asynchronous end to end, with explicit isolation for unavoidable blocking work, durable execution, independently verifiable outcomes, and no loss of existing local CLI behavior.

Jani is not the business database, identity provider, financial ledger, or a replacement for source-side authorization. No consuming application must depend on a specific LLM, database, Jani UI, or sibling repository to use the basic runtime. Do not hardcode merchant terminology, provider names, tool lists, workflows or domain-specific policies in the engine. No production claim based solely on compilation, documentation, mocked integrations or generated test cases.

## 2. Current state and source-derived opportunities

| Source | Pattern to preserve or generalize |
|---|---|
| [ifinsta assistant_turn_service.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/assistant_turn_service.py) | Channel-neutral turn entry point, context, persistence, audit |
| [orchestrator.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/orchestrator.py) | Multi-turn tool loop, parallel independent calls, fallback |
| [llm_adapter.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/llm_adapter.py) | Configuration-driven provider adapter and normalized results |
| [provider_runtime.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/provider_runtime.py) | Capability probes, health states, cooldowns and fallback |
| [tool_registration.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/tool_registration.py) | Dynamic app-owned capability registration |
| [workflow_executor.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/workflow_executor.py) | Versioned workflow DSL; ten step types; persistent step state |
| [agent_plan.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/agent_plan.py) | Structured plans, step status, blocking and completion |
| [autonomous_runner.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/autonomous_runner.py) | Scheduled goal-oriented runs and human approval |
| [context_assembler.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/context_assembler.py) | History budgets, knowledge, planning and context assembly |
| [retrieval.py](https://github.com/ifinsta/ifinsta/blob/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/assistant/services/retrieval.py) | Scoped retrieval and tool ranking; no cross-tenant retrieval |
| [mcp services](https://github.com/ifinsta/ifinsta/tree/ec6f9fccb00b8f39206408dcf1614bb034139cc8/backend/apps/platform/mcp/services) | OAuth, filtered catalogues, context resolution and propose/confirm/execute |
| [Jani model.rs](../../backend/server/src/model.rs) and [Cargo.toml](../../backend/server/Cargo.toml) | Blocking Reqwest, blocking stream readers and thread sleeps; migrate |
| [Jani agent.rs](../../backend/server/src/agent.rs) | Synchronous run-turn entry points; migrate with compatibility adapters |
| [Jani tasks.rs](../../backend/store/src/tasks.rs) | Existing SQLite checkpoints, epochs and effect gates; extend, not discard |
| [Jani broker](../../backend/server/src/broker.rs), [verifier](../../backend/verifier/src/lib.rs), [evidence](../../backend/core/src/evidence.rs) | Keep trusted broker, signed verification, hash-chain, budgets and fail-closed governance |
| [Jani cloud](../../cloud/README.md) | Async Tokio gateway and SIWI prototype; not production-ready |

Existing Jani MCP is constrained and not a general model-facing tool interface. Plugin execution and complete durable model continuation are not established. Existing task checkpoints are a starting point, not evidence of full resumability. The ifinsta assistant audit persistence is best-effort; do not copy that property for protected effects. Neither source has been benchmarked in this proposal.

## 3. Architectural decisions

- Tokio runtime, async Reqwest/rustls, bounded futures, async channels and cancellation tokens. Axum HTTP/SSE is the initial service adapter; optional gRPC/SDK adapters share one execution API.
- Separate transport, orchestration, policy, state and domain adapters. Extend existing jani-core/store/mcp/verifier crates; avoid duplicate registries, ledgers and brokers. Add runtime/provider/workflow/memory/scheduler modules or crates only when dependency boundaries justify them.
- Sync policy and cryptography may remain pure bounded CPU operations. Blocking legacy SQLite, process wait, filesystem, native calls, embedding and heavy verification must use bounded dedicated workers or async implementations; never block Tokio executor threads. A running blocking worker is not magically cancellable: use process isolation, time bounds and termination/reaping where required.
- No unbounded queues, detached tasks, per-request thread creation, holding locks across await, polling loops using thread sleep, or nested runtimes. Supervise all spawned tasks. Runtime owns cancellation and shutdown.
- Use one logical authoritative execution history; keep business transactions in source systems. Local mode can use SQLite through an isolated worker; managed mode proposes PostgreSQL with transactional outbox, leases and fencing. Redis is optional cache/rate-limit infrastructure, not authoritative durable execution state.
- Single tenant/subject/task context propagated and verified at every boundary. Profiles restrict tools and context; they cannot grant authority. Engineering tools absent in commerce mode unless separately authorized.
- Jani may execute permitted reads and prepare external mutations. Preserve existing human-only external MCP commit constraint; any broader delegated mutation requires a separately approved governance ADR and source-side controls.

```mermaid
flowchart TD
  A[CLI TUI Web SDK or application] --> I[Channel-neutral ingress]
  I --> Q[Bounded admission and durable task queue]
  Q --> R[Async session supervisor and orchestration]
  R --> C[Context and memory]
  R --> P[Provider router and streaming adapter]
  R --> W[Workflow and planning engine]
  W --> B[Trusted execution broker]
  R --> B
  B --> G[Identity policy budget approval and egress gates]
  G --> T[Governed tools MCP and sandbox adapters]
  T --> S[Authoritative source services]
  T --> V[Independent verifier]
  R --> D[Durable checkpoints events and outbox]
  B --> D
  V --> D
  D --> E[Replayable event stream and evidence receipts]
  E --> A
  H[Schedule event and goal engine] --> Q
```

## 4. Async runtime contract

Define versioned request, event, capability, checkpoint, approval, error and receipt schemas before implementation. Suggested public operations: submit, get task, stream events after cursor, cancel, submit approval, get result/evidence. Submission returns task ID after durable admission, not after inference. Client disconnect detaches stream; explicit cancel or deadline controls task lifecycle. An interactive profile may opt into disconnect cancellation; durable schedules must continue. Stream delivery is at-least-once with monotonically ordered per-task sequence IDs and client deduplication; reconnection supports cursor and snapshot if retention expired.

Every request carries authenticated principal, verified tenant, task/turn ID, trace ID, profile, deadline, allowed scopes, budget and idempotency key. Immutable identity comes from verified server context, not model or caller claims. Versioned tool definitions include schema, risk, effect, idempotency semantics, resource limits, classification, approval requirements and result schema.

Proposed lifecycle: accepted -> queued -> running -> waiting_for_approval/waiting_for_event -> running -> verifying -> succeeded. Failure paths include retry_wait, cancelling, cancelled, failed, expired, blocked, and uncertain_effect. Illegal transitions fail. A task cannot be marked succeeded before required acceptance checks and receipts are persisted. Cancellation is not rollback; reconcile already-committed or ambiguous effects.

Provider streams use incremental bounded parsing (UTF-8 splits, malformed SSE/JSON, fragmented tool calls, terminal usage events, size and nesting caps). Tool proposals are untrusted; dispatch only after full validation and authority check. Apply backpressure from clients, provider streams and tool pools; bounded per-tenant queues, weighted fair scheduling, concurrency limits, circuit breakers, retry budgets, jitter, absolute deadlines. Do not replay a partially executed turn or blindly retry a remote mutation. Cancellation propagates to descendants and tools, closes streams and releases permits. Shut down by stopping admission, draining or durably checkpointing safe work, cancelling remaining tasks, reconciling unknown effects and releasing leases.

## 5. Capability transfer

### Conversation and planning
Generalize channel-neutral turns, role-aware prompts, structured plans, plan status and context assembly. Use typed session and task state, separate user message, model proposal and tool result. Bound recursive calls, number of rounds, tokens and time. Persist plans and checkpoints; do not store hidden model reasoning as required state. Schedule parallelism only for independent calls; serialize conflicting effects with resource keys and revalidate authority at execution.

### Providers
Config-driven protocol adapters, capability catalogue, model selection, streaming, health probes, per-provider/tenant budgets, cooldown, fallback and latency telemetry. Preserve Jani egress and secret broker. Do not fallback across data classification, allowed regions or budget; no arbitrary endpoint from model input. Keep model IDs external configuration. Retry reads/transient transport before external effects only under bounded policy. Record estimated versus actual usage and reconcile unknown cost.

### Tools and plugins
Typed registry with dynamic discovery, schema validation, version pinning, per-principal catalogue filtering, explicit read/prepare/commit effect metadata and bounded asynchronous handlers. Unify registry contract with existing broker, not authorization across internal/external/plugin registries. MCP model-facing calls must enforce signed delegation, source authorization, source-signed receipts, nonces, expiry and result classification. Preserve human-only commit path. Plugin manifests do not imply executable support; executable WASM/sidecar adapters require separate sandbox and supply-chain gates.

### Workflow engine
Borrow all ten ifinsta DSL types: collect, tool, branch, parallel, approve, wait, subworkflow, notify, compensate, delegate. Compile versioned definitions into a validated execution graph, bound cycles and nesting, reject invalid references and incompatible schemas. Durable checkpoints at safe transitions; pause without holding worker slots. Parallel joins define failure/cancel policy; compensation is an explicit authorized action, never a guaranteed rollback. Version existing workflow runs immutably and support explicit migrations.

### Goals, missions, scheduling and autonomy
General-purpose goals with measurable criteria, deadlines, ownership and permitted budgets. Durable recurring schedules, event triggers, timezone/DST handling, deduplication and missed-run policies. Agent leases and fencing; no duplicate ownership. Event/outbox dispatch, retries and dead-letter queues. Human approval expires and resumes only after fresh permissions. Optional Hivewire coordination through an adapter, with bounded delegation depth and budgets. No self-granted privileges or uncontrolled recursive agents.

### Memory, retrieval and learning
Borrow scoped merchant knowledge, conversation retrieval, ranked tool selection, history compression and feedback. Define pluggable keyword/vector/hybrid retrieval, metadata filtering before retrieval, reranking, provenance, retention, deletion and reindexing. Distinguish ephemeral scratch state, conversation history and approved long-term knowledge. Do not silently learn permissions, secrets or cross-tenant facts. Learning proposes changes; approved versions and independently evaluated receipts gate promotion. Lab remains advisory until execution and promotion controls are separately verified.

### Verification and evidence
Preserve the Jani verifier and evidence journal. Extend verification beyond repository checks with source-side acceptance predicates and signed receipts that bind task, tenant, actor, input/output hashes, source transaction reference and version. Verification is independent of model claims; never infer success from HTTP 200 alone. Protected effects require durable pre-effect audit. If source outcome is unknown, stop and reconcile. Persist idempotency claims atomically with source effects where possible; do not promise distributed exactly-once execution. No source idempotency or reconciliation contract means no automated retry for that mutation.

## 6. ifinsta first integration

Keep assistant_turn_service as business/channel entry point and preserve existing customer, merchant, employee, store, subscription, conversation and message rules. Define an opt-in Jani runtime adapter that maps a verified context to delegated capabilities. Register a dedicated Jani MCP client profile and expose only approved tools through existing catalogue and transport, adapting signed contract/receipt interoperability. Source-side role/row/field checks remain authoritative. Reuse SIWI/accounts for user identity, short-lived audience-bound service delegation for calls and optional Authority policies where available. Service-to-service authentication is separate from browser sessions.

Start with read-only stock and sales queries and model streaming. Next prepare a purchase order and show source-generated preview; human confirms through ifinsta, not Jani; verify persisted source outcome. No direct SQL, admin token, shell or unrestricted filesystem from business profiles. Keep current Python engine selectable per tenant. Shadow only read-only or simulated operations, never duplicate writes. Fall back before side effects or after reconciliation; do not switch engines during ambiguous transactions. Preserve current UI and channel contracts. Expand to other applications only after the vertical slice passes.

## 7. Phases and acceptance checklist

| Phase | Work | Exit gate |
|---|---|---|
| 0 Baseline | Inventory blocking paths, dependency graph, current behavior, reproducible load/fault harness | Baseline report with hardware, workload, existing CLI/contract tests and known gaps |
| 1 Async foundation | Tokio supervisor, bounded admission, cancellation, deadlines, event protocol, sync compatibility facade | No blocking on executor threads; shutdown, overload and cancellation tests |
| 2 Provider engine | Async streaming/HTTP, provider config/health, fallback, token/cost tracking | Fragmented and malicious streams, cancellation, timeouts, failover and egress policy tests; live provider smoke |
| 3 Broker/tools | Async handler registry, MCP discovery and signed delegation/receipts, bounded pools, profiles | Fail-closed audit/approval/authority tests; no cross-tenant or unauthorized execution |
| 4 Orchestrator | Channel-neutral turns, plans, context, parallel read execution, event replay | Existing CLI and tool semantics, deterministic event ordering, no conflicting writes |
| 5 Durable workflows | Checkpoints, versioned ten-step DSL, lease/fencing, idempotency/outbox, replay/reconciliation | Crash at each boundary, stale workers, duplicate event and partial commit tests |
| 6 Memory and autonomy | Retrieval, goals, scheduler, delegated agents and feedback | Scoped memory tests, schedule DST/missed-run tests, human approval/resume |
| 7 ifinsta integration | SDK, MCP profile, read-only vertical slice, prepare/confirm/verify transaction | Actual ifinsta + Jani + accounts integration with PostgreSQL, authenticated UI/channel flows, no duplicated side effects |
| 8 Certification | Adversarial suites, soak, scale, observability, restore and staged rollout | Signed independent verification, reproducible results, documented unresolved risks |

Every phase must include code, migrations if needed, documentation, tests and evidence; publish a tracker with requirement ID, commit, test command, outcome, artifact, blocker and reviewer. A phase is not complete until every mandatory gate passes. Keep main releasable; use feature flags and reversible migration steps, no destructive source removal before parity.

## 8. Nonfunctional targets and test plan

Proposed targets, not measured claims. First baseline on reproducible 8 vCPU/16 GiB Linux host with a separately provisioned deterministic fake provider and documented response profile; report CPU, RSS, connections, queue depth, p50/p95/p99, throughput, errors, worker starvation and cancellation. Then verify with real provider under permitted limits, separating upstream latency from runtime overhead. Suggested targets: 10,000 concurrent connected streams (including idle/waiting), 1,000 concurrently active simulated turns, p95 local dispatch overhead <= 25 ms without external I/O, p95 cancellation acknowledgement <= 250 ms for queued/async I/O tasks, bounded memory under sustained overload, 24-hour soak without uncontrolled memory growth. Tune or revise targets based on measured baseline and workload; do not claim a production capacity from mock streams. Zero cross-tenant leakage, unauthorized effects, duplicate committed test transactions or silent audit bypass. Recovery must classify every committed checkpoint and uncertain effect; no orphan leases or hidden failures.

At least 2,000 distinct, traceable adversarial scenarios (proposed allocation):
- 350 async scheduling, concurrency, saturation, fairness and cancellation.
- 300 provider/SSE parsing, retry, routing and cost controls.
- 350 identity, scopes, approvals, egress, sandbox and tenant isolation.
- 300 workflow transitions, checkpoints, fencing, recovery and duplicate effects.
- 200 tool schemas, MCP receipts, plugin boundaries and idempotency.
- 200 memory, retrieval, schedules, goals and delegation.
- 200 real integration, compatibility, deployment, backup/restore and rollback scenarios.
- 100 independent verification, audit integrity and false-completion challenges.

Use unit/integration/contract tests, property tests, fuzzing, Loom for narrowly scoped shared-state models, fault injection and load tests. Kill workers at pre/post effect and persistence boundaries, partition networks, revoke grants mid-run, simulate disk full and DB outages, replay forged receipts and failover with partial streams. Run destructive tests only in isolated authorized disposable environments with synthetic data. Track unique cases separately from iterations; generated cases must be executed and assertions inspected. No unverified claim of 2,000 passing cases. CI gates include fmt, clippy, workspace tests, contract compatibility, audit/security tests, independent verifier and evidence publication.

## 9. Operational readiness and rollout

Structured tracing with correlation IDs, metrics, SLO alerts, redacted event streams, per-tenant dashboards, queue/lease/dead-letter diagnostics. Do not export prompts, tokens or private data by default. Define retention, erasure and encryption; test restore and key rotation. Deployment must support standalone local coding mode and separately configured managed service. Health/readiness gates detect dependency failure and refuse unsafe admission. Stage: internal fake provider -> real read-only -> opt-in merchant sandbox -> approved writes -> selected canaries -> default only after sign-off. Rollback disables admission, drains/reconciles Jani runs and restores Python routing without replaying effects. Never use a privileged prototype cloud deployment as evidence of production-grade isolation.

## 10. Definition of done and explicit exclusions

Full async means all production I/O, scheduling, streaming and orchestration are cooperative and cancellable where supported, with bounded isolated unavoidable blocking work and demonstrated concurrency under load. It does not mean every pure function is async. Jani must support standalone operation, not import ifinsta Django or hardcode its tools. Preserve existing authority, evidence and coding workflows. Document every unsupported platform or degraded mode. Independent signed checks must verify the claimed outcome, not merely model output.

This proposal does not implement code, certify performance, enable unattended financial commits, assume full distributed exactly-once effects or declare the existing cloud prototype safe for production. The technology choices, phase gates and capacity targets are proposed design decisions subject to review and measurement.
