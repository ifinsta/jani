# Proposal 06 implementation tracker — asynchronous runtime

Status: partial implementation; not production certified.
Source baseline: d7ad8274381c71dfc47fb9dbfa31456f7edb3603 (proposal 06).
Verification: Linux, Runpod CPU environment (4 vCPU / 16 GiB), Rust 1.95.0 pinned toolchain.

## Increment 01 — asynchronous transport and ingress

- Actual OpenAI-compatible and Anthropic provider transport now uses async Reqwest, incremental bounded SSE decoding, cooperative retry timers and cancellation while waiting for headers or chunks. The synchronous CLI facade uses one shared Tokio runtime; async transport functions are directly awaitable inside the server crate. Existing gateway still owns egress checks, usage accounting and output inspection. Authority expiry after admission suppresses output but permits the bounded response to finish for accounting; new requests/retries require current authority.
- Existing governed MCP call transport uses async HTTP, bounded response collection, no redirects, no automatic retries, and retains signed delegation, receipt verification and the durable uncertain-effect fence. It is still the governed CLI path, not a model-facing general MCP registry.
- Local web workspace accepts TCP/Unix connections via Tokio, uses supervised connection tasks, an admission semaphore and a bounded session mailbox. Reads/writes and drain have deadlines; blocking existing routes and the one legacy session worker are isolated from executor I/O. SIGINT stops admission and cooperatively cancels the active session, then drains workers. It does not promise instantaneous termination or rollback of already-running blocking effects.
- Configure local workspace connection limit with JANI_UI_MAX_CONNECTIONS (integer 1..256; default 32). Invalid values fail startup. This is not a multi-tenant capacity guarantee.
- Integration-test fixture directories now use an atomic reservation plus process-local counter, preventing timestamp collisions under parallel testing.

## Increment 01 reproducible verification

| Gate | Observed result |
| --- | --- |
| cargo test --locked --workspace --all-targets | 626 passed; 0 failed; 1 ignored; 28 test binaries |
| cargo clippy --locked --workspace --all-targets -- -D warnings | passed |
| cargo fmt --all -- --check | passed |
| cargo run --locked -p jani-check | passed |
| python3 tools/doccheck.py | passed |
| cargo run --locked -p jani-claims -- strict | register synchronized and passed |

The ignored test is the existing sidecar_bwrap_brokers_requests_inside_the_network_boundary test, which requires a functioning Linux Bubblewrap backend. The full-suite first run exposed a pre-existing timestamp-only temporary-directory collision in the deliver integration suite; the atomic fixture fix was applied and the full suite rerun successfully.

New regression tests cover cancellation before response headers, two concurrent model requests on a single executor thread, byte-fragmented Unicode and multiline SSE data, slow workspace clients with overload/recovery, and clean SIGINT shutdown. Existing tests cover authority-expiry accounting and redaction, signed MCP fencing, existing CLI and workflow queue semantics. These are controlled fixtures, not a live provider or production ifinsta certification.

## Phase gates — remaining work

| Proposal phase | Status | Remaining gate |
| --- | --- | --- |
| 0 Baseline | Partial | reproducible capacity/latency baseline and complete blocking-path inventory |
| 1 Async foundation | Partial | managed multi-session admission, cancellation/deadline propagation throughout broker and storage |
| 2 Provider engine | Partial | configurable provider catalogue, health routing, cross-provider governed fallback, live-provider smoke and load tests |
| 3 Broker/tools | Partial | model-facing dynamic governed MCP capability discovery, async broker and plugin handlers |
| 4 Orchestration | Partial | native async turn loop implemented; general-purpose session contracts, plans and context assembly remain |
| 5 Durable workflows | Pending | general ten-step DSL, durable async scheduling, outbox, distributed fencing and reconciliation |
| 6 Memory/autonomy | Pending | pluggable scoped retrieval, goals, scheduling and delegation |
| 7 ifinsta integration | Blocked for live verification | private ifinsta checkout unavailable to the test pod; verified service-to-service integration and authoritative source receipt required |
| 8 Certification | Pending | proposed 2,000 distinct adversarial cases, soak/load, multi-host recovery and production sign-off |

No phase is marked complete solely because the existing suite passes. Existing synchronous broker, SQLite/file persistence, local consent and other transports remain migration work. No production deployment, live merchant mutation, full async runtime claim, 10,000-stream benchmark or 2,000-case certification is asserted.

## Increment 02 — asynchronous agent orchestration and session ownership

Baseline: 4dde4fd5dab60373d8743712a4ef7b7a38980353.

The server now uses one asynchronous agent turn loop for streaming and non-streaming execution. The governed model gateway directly awaits the existing asynchronous provider transport and preserves egress authorization, output redaction, authority checks, and durable usage accounting. CLI/TUI callers retain a synchronous compatibility boundary. The local workspace uses a bounded Tokio mailbox and supervised session actor, rather than a dedicated session thread.

Existing broker effects remain serialized. SQLite, journal writes, consent, and other blocking operations are temporarily scoped with Tokio block_in_place on the multithread runtime; they are not native asynchronous storage or tools. No detached protected effects are introduced. This is an intermediate migration, not certification of scalable multi-tenant asynchronous execution.

Mandatory initial and intermediate checkpoint/step persistence now fails closed. Task epoch checks are repeated at execution boundaries; step inserts atomically require the matching tenant, task and generation. Tests exercise loss of ownership before inference and during inference, including refusal to dispatch a returned write call. These checks do not claim atomic distributed fencing of external effects or revocation of output already streamed.

The workspace test sends an actual HTTP request to a controlled stalled provider, cancels it while the provider has not responded, confirms that a second concurrent turn is rejected, and verifies the next admitted turn excludes the cancelled context. Existing slow-client overload test now waits for confirmed admission of the second incomplete request rather than assuming that TCP connection establishment means an application permit was obtained.

Phase 1 and phase 4 advance to partial implementation. Remaining work includes asynchronous effect adapters and durable state workers, multi-session admission and fairness, task deadlines and cost reconciliation, provider routing, dynamic MCP tools, general workflows, memory/autonomy, and actual ifinsta integration. The private ifinsta checkout remains unavailable to the verification pod from the prior attempt; no live integration is claimed.

Increment 02 final verification (Linux, pinned Rust 1.95.0, 4 vCPU / 16 GiB):

- `cargo test --locked --workspace --all-targets`: 629 passed, 0 failed, 1 ignored across 28 test binaries (256 server unit tests and 22 web integration tests included).
- Workspace Clippy with `-D warnings`, formatting, architecture/contract checks, documentation validation, and strict documentation claims: passed.
- The earlier full-suite attempts exposed test-fixture admission timing and cloud intake temporary-directory collision defects. The overload fixture now waits for actual admission; the shared store test allocator atomically reserves private directories with a process-local sequence and retries collisions. The final suite was rerun after both fixes.
- The existing Bubblewrap-dependent test remains ignored. No live commercial provider, multi-tenant load, or real ifinsta deployment was verified.

## Increment 03 — bounded asynchronous storage and effect admission

Baseline: cf9e069250dd86fc1f4c2c579c60bf863f1cfdc8.

- Agent checkpoint persistence, epoch reads and step records now use an asynchronous task-store adapter with owned data, a bounded blocking-worker pool and an awaited result. Existing SQLite remains the authoritative local store; this is not a native async database driver. Storage permits remain owned by the worker even if the waiter is dropped. A synchronous connection guard is used only inside the legacy broker's scoped blocking section.
- Configure the storage pool using `JANI_STORAGE_WORKERS` (1–128, default 16). The separate tool admission pool uses `JANI_TOOL_WORKERS` (1–128, default 8). Both reject invalid configuration on initialization. Tool admission awaits capacity without blocking the executor, preserves semaphore ordering, and checks cancellation and authority expiry while waiting and on admission.
- Effect claims now require the matching tenant, task and current epoch in the same SQLite transaction. Finalization requires the same effect owner and current task epoch, an in-flight claim, and exactly one updated row. Legacy intake reconciliation is limited to its historical sessionless records. A lost owner cannot finalize an old claim; the next owner sees the unresolved claim and must reconcile rather than automatically repeat it.
- The broker checks ownership before effect execution and before disclosing completed/cached results. Failed effect-finalization or post-effect audit persistence does not return a successful result. External effects may already have happened; the result explicitly requires reconciliation. Existing pre-effect authorization and journal gates remain.
- Actual tool bodies still execute in a scoped blocking section, and effects within a turn remain serialized. No claim is made that an ownership check and a remote external effect are an atomic distributed transaction. Blocking consent and journal I/O, native async tool adapters, distributed task leases, multi-session fairness, provider health routing, dynamic MCP discovery, the general workflow DSL, and actual ifinsta integration remain outstanding. The bounded pools are not yet a production-scale scheduler.

Verification: Runpod Linux CPU environment (4 vCPU / 8 GiB), pinned Rust 1.95.0. Full locked workspace/all-target tests: 631 passed, 0 failed, 1 ignored across 28 test binaries; 258 server unit tests and 22 web integration tests included. Workspace Clippy (`-D warnings`), formatting, architectural contracts, documentation validation and strict documentation claims all passed. The existing Bubblewrap-dependent test remains ignored. New regressions exercise worker permits surviving an aborted waiter, tool admission cancellation/expiry without leaked permits, and stale or foreign effect claim/finalization refusal (including unresolved claims across ownership changes). No live provider, merchant deployment, production-scale load or 2,000-case certification was performed.
