# Engineering intelligence and autonomous execution programme

Status: implementation started; no production certification. Jani's existing
[product programme](PRODUCT_EXECUTION_PROGRAM.md), [project contract](PROJECT_CONTRACT.md)
and [release acceptance](RELEASE_ACCEPTANCE.md) remain authoritative. This
programme adds engineering capabilities, not a second authority boundary.

## Goals and constraints

Understand unfamiliar codebases, implement changes, execute and inspect software,
repair failures, deploy only when authorized, and independently verify outcomes.
The Rust broker remains the sole model-facing authority; capabilities may narrow
but cannot widen work contracts, policy, data egress, settings, budget, sandbox or
approval limits. Keep legacy CLI and model wire names stable. Unknown or unavailable
operations fail closed. Use `jani deliver` host acceptance rather than model
self-attestation. No synthetic, mock or local-only check substitutes for an
applicable real target-environment test.

## Implementation gates

| Phase | Deliverable | Acceptance gate |
| --- | --- | --- |
| 0 | Typed adapter foundation, operation registry, resource/effect metadata, bounded observation | A real adapter is discoverable, allowed/denied by existing authority and produces an auditable observation; compatibility, negative and target tests pass |
| 1 | Tree-sitter, LSP, symbol/dependency graphs, structural retrieval | Resolve references and impact across representative repositories, then implement and independently test a change |
| 2 | Process/runtime supervisor, logs, health, debugger and Edge integration | Diagnose and repair injected runtime failures using real observations |
| 3 | Browser sessions, DOM/AX inspection, screenshots, visual verification | Independently exercise web user journeys and compare rendered UI |
| 4 | Governed Docker, SSH, RunPod and remote execution | Provision a scoped workload, execute, verify, collect evidence and release resources |
| 5 | Android SDK, ADB/emulator, instrumentation and UI-skill integration | Build, install, exercise and verify a real Android feature |
| 6 | GitHub, CI repair, staged deployment and rollback | Deliver a change through CI and independently verify the authorized release |
| 7 | Database and security adapters | Repair controlled data and security defects with negative authorization tests |
| 8 | Integrated orchestration, recovery, evaluation and continuous improvement | Complete representative cross-capability tasks against hidden independent checks |

Do not advance a phase's delivery status before the required gates pass. Record
unavailable environments, outstanding faults and evidence explicitly. RunPod
verification is required when applicable and available. Maintain main through
scoped commits; do not rewrite history or weaken existing tests.

## Phase 0 implementation

The native package now exposes a versioned operation catalogue for its twelve
existing families. The catalogue is queried at runtime by the model through
`native_tool` (workspace capabilities), the native CLI, and the web API. It is
advisory; a discoverable operation is not an invocation grant.

`workspace fingerprint PATH` is the first compiled engineering adapter.
Its descriptor supplies canonical repository-file scope and read effect,
typed input/output schemas, evidence type, read budget, cooperative deadline
and cancellation semantics. Model, CLI and web invocations of the new adapter use the same
existing broker; it retains its existing ToolResult envelope and policy,
contract, settings, egress, budget and audit gates. File reads are bounded to
1 MiB, reject protected/ambiguous paths and symlinks, and produce only a digest
and byte count. No source or external system is modified. A digest is an
observation, not a proof of functional completion.

The registry is not a loader for untrusted runtime code. Later adapters must
use the existing signed plugin/MCP routes or a reviewed compiled extension.
Legacy native operations retain their implementation and have not been
converted to the new typed adapter interface. The initial environment is a
local worktree; remote environments, process cancellation and durable remote
effect reconciliation are explicitly later gates. A cooperative deadline
does not preempt a blocked OS call. Existing workspace path checks are not
atomic against hostile filesystem races.

Source: [capability registry](../backend/native/src/capability.rs),
[adapter interface](../backend/native/src/engineering.rs),
[broker](../backend/server/src/broker.rs) and [CLI bridge](../backend/server/src/native.rs).

Verification: execute the workspace tests, format and lint gates, documentation
checks and real Linux/RunPod qualification. The recorded qualification result
must identify the tested revision or exact tree, not simply state that tests
passed.

## Phase 1 — first implementation increment

Tree-sitter syntax observation and incremental AST-backed index metadata are
implemented for the ten grammar variants documented in [native tools](NATIVE_TOOLS.md).
The scope is deliberately restricted to syntax and heuristic impact candidates.
An opt-in one-shot Rust LSP client is included for use through the separately
authorized command path. Persistent multi-language LSP, SCIP compiler-indexer graphs and semantic
retrieval were subsequently implemented; see the qualification increment
below. Independent live-agent qualification remains outstanding.

The repeatable Linux qualification script is
[tools/verify_engineering_p1.py](../tools/verify_engineering_p1.py). It uses a
real rust-analyzer process, disposable Cargo fixture, explicit command-broker
approval and independent Cargo tests. The existing Rust delivery integration
test exercises the syntax adapter with a scripted model and host acceptance.
Neither is evidence of autonomous live-model reasoning. The unconfined
command-broker smoke test is restricted to a disposable qualification
environment and does not qualify production sandbox isolation.

## Phase 1 — code-intelligence completion increment

The three previously outstanding capability families now have implemented
and qualified baseline paths:

- Persistent multi-language LSP sessions: Rust, Python, TypeScript/JavaScript;
  command batches and opt-in local MCP lifecycle with document refresh/reset.
- Compiler-indexer graph: SCIP definition/reference identities, dependency and
  reverse transitive graphs, paginated edges, source digest snapshot checks;
  real Rust, TypeScript and Python indexers; existing Cargo resolver graph.
- Semantic retrieval: governed local corpus association plus local neural
  embeddings and native digest-validated dense ranking.

See [Native tools](NATIVE_TOOLS.md) for operator setup, exact commands and
bounds. Local MCP is deliberately restricted to an operator-trusted
workspace; it is not a per-file confinement boundary. SCIP coverage depends
on the indexer and build configuration. Neural inference is an operator
installed helper with separately provisioned weights. Live-model autonomous
unfamiliar-repository acceptance, production isolation, broader language
servers and OS qualification are not inferred from fixture success.

## Phases 2 and 3 — runtime and browser implementation

See [local runtime and browser engineering](ENGINEERING_RUNTIME_BROWSER.md)
for the opt-in Linux MCP service and exact operator configuration.
The runtime path supervises named services with a separate liveness
watchdog, bounded logs, local health and real GDB launch/backtrace, and
consumes the existing exact-scope Edge summary/inspector contract.
The browser path uses persistent Chromium contexts, governed navigation
and interactions, DOM/ARIA observation, screenshots and digest-pinned
visual comparisons. Explicit local MCP configuration now reaches delivery
without enabling default local MCP for unattended delivery.

A combined disposable fixture exercised the actual broker and a scripted
diagnosis/repair, then independent host acceptance over real HTTP and
Chromium at desktop and mobile widths. This establishes an end-to-end
baseline for both phase gates, not broad autonomous live-model acceptance,
production containment or a new native Edge collector qualification.
Phase 4 has not begun.

### P2/P3 follow-up — live qualification

Persistent GDB/MI breakpoint and stepping operations, explicit local MCP
vision output, optional Linux kernel isolation, and repeatable live-model
acceptance are implemented. Real Edge native collection and direct
inspector consumption passed. Live WebOps-hosted Qwen3 8B repaired the
disposable service/browser fixture and independent acceptance passed;
Qwen3-VL 8B read a screenshot-only randomized code. Landlock ABI 4
filesystem/TCP-port confinement was exercised with actual non-root
runtime/browser children. Full namespace confinement was blocked by
RunPod host policy and remains unqualified; no automatic fallback or
production certification. Phase 4 has not begun.

## Phase 4 — WebOps infrastructure integration increment

See [Governed WebOps integration](ENGINEERING_WEBOPS.md). The owner-scoped
WebOps MCP bridge adds reviewed CPU-model discovery, estimated budget
reservations, preflight, provisioning, status/logs, inference probe,
lifecycle control and durable uncertain-effect reconciliation. Application
requests remain review-gated; cancellation is supported. A separate
operator-side route launcher selects an approved authenticated chat
gateway before a session, without cross-provider replay.

The real RunPod CPU fixture deployed pinned SmolLM2, performed inference,
stopped the process and independently verified shutdown. A separate
gateway protocol test used actual WebOps authentication and a scripted
upstream. This is a verified WebOps lifecycle increment, not completion
of the full Phase 4 gate: native cloud provision/release, Docker/SSH,
production budget/confinement, GPU lifecycle and actual release rollback
remain outstanding.

## Phase 4 — remote execution qualification increment

See [Governed remote execution](ENGINEERING_REMOTE_EXECUTION.md).
RunPod REST v2 and operator-pinned SSH/Docker bridges, verified bounded
artifact transfer, durable create/job/release reconciliation, separate
expiry reaping and the WebOps GPU development bridge are implemented.
Actual A40 provisioning, remote job and artifact verification, WebOps
Qwen3 1.7B authenticated live inference and process shutdown, and exact
cloud termination with independent absence observation passed. Actual
SSH non-root execution and host-key refusal passed. The RunPod
qualification used the connected provider via a fixture-only operator
relay; direct credential-bearing REST transport is not live-qualified.

The original scoped cloud workload acceptance lifecycle is satisfied.
Positive nested Docker execution remains blocked by the host's mount
namespace policy; only its fail-closed path was exercised. Production
hard spending caps/TTL and credential isolation remain unqualified.
Application promotion/rollback remain Phase 6 gates, and cross-provider
mid-session migration remains unimplemented. Do not label the complete
Phase 4 as fully qualified until the remaining Docker execution gate
is exercised on a suitable host.

## Phases 5–8 — independent qualification increments

See [P5–P8 engineering increments](ENGINEERING_P5_P8.md).
P5 native Android build, repair and instrumentation acceptance passed;
a clean visual frame remains unqualified. P6 real CI observations and
local static artifact promotion/rollback passed; executable release and
final green cross-platform CI remain open. P7 scoped SQLite repair,
source configuration correction and OSV lookup passed; other engines
and broad security coverage remain open. P8 adds a three-case engineering
suite, stricter independent acceptance and durable progress receipts.
A live Qwen3 8B evaluation solved 0/3; autonomous model qualification
did not pass. The increments do not depend on P4 or on each other.

## P5–P8 qualification follow-up

See [P5–P8 follow-up](ENGINEERING_P58_FOLLOWUP.md). Real executable
activation and failed-candidate rollback passed with actual GitHub CI
observations on RunPod. PostgreSQL and MariaDB repairs passed with five
negative checks per engine. An independent KVM-hosted Android visual
and semantics workflow and three additional engineering evaluation cases
are implemented. Reference acceptance passed; new live DeepSeek results
and positive hosted Android device qualification remain outstanding.

## P8 certification mechanism

See [P8 certification](P8_CERTIFICATION.md). All 18 public reference
cases validate. The operator-reviewed held-out gate requires 200 distinct
registered cases, 90% overall clean pass@1 and 80% per category, with
separate evidence for production safety. No live DeepSeek score or
held-out certification is claimed.
