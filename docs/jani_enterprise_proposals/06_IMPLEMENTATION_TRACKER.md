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

## Increment 04 — governed provider routing and capacity

Baseline: 5349a41ff2f12459126cec64f7c143de25ffd40f.

The existing trusted model settings profiles are the source of provider configurations. The new runtime provider registry shares bounded admission capacity and health across turns within a process, keyed by endpoint authority and a non-exported credential digest. It is limited to 256 entries. The per-endpoint/credential concurrency limit defaults to 8 and is configured by JANI_PROVIDER_CONCURRENCY (1–128). Admission checks cancellation and authority while waiting. Health tracks successful and failed model invocations, rate-limit responses, last observed duration, active capacity and cooldown. The local authenticated workspace overview exposes the initially configured provider's aggregate health; it does not expose credentials or claim fleet-wide telemetry.

Automatic failover is opt-in through the operator environment. Example (illustrative profile and price values, not provider quotes):

```sh
export JANI_PROVIDER_CONCURRENCY=8
export JANI_PROVIDER_FALLBACKS='[{"profile":"backup","region":"YOUR_CONFIGURED_REGION","provider_class":"YOUR_CONFIGURED_CLASS","usd_per_1k_input":0.001,"usd_per_1k_output":0.002}]'
```

The named backup profile must already exist in trusted model settings, have configured credentials, use a distinct endpoint/credential capacity group, match the primary region, provider class and wire protocol, and not declare a greater output token limit. Its declared rates must be finite, nonnegative and no higher than the task ledger's configured accounting rates. Operators must verify these metadata and pricing assumptions against their provider agreements; Jani does not discover or attest actual regions or billing rates. The fallback list is ordered, capped at eight and rejected on invalid metadata or configuration. Each actual provider request rechecks egress authorization and refreshes durable task budget usage before dispatch. A denied fallback stops rather than routing around the policy.

When enabled, managed routing makes a single transport attempt per route. Only an actual HTTP 429 response permits failover to the next configured route. A rate-limited capacity group enters a 30-second local cooldown; subsequent requests skip it during that interval. Ambiguous transport errors, server errors, malformed output, and interrupted streams are not automatically replayed in managed mode. No alternate route is selected after a response has begun. Existing single-provider retry behavior remains unchanged when fallback is not enabled. Successful response token usage remains accounted through the existing ledger, with output inspection and authority checks retained. Missing usage, unknown charges after cancellation/error, provider-specific actual billing reconciliation, proactive capability discovery/probes, latency-optimized selection, distributed concurrency and health, durable route provenance, and full tenant-scoped managed observability remain outstanding. Configured output-token metadata comparison is not a new OpenAI protocol output-cap enforcement mechanism. This increment does not certify live external providers or end-to-end ifinsta integration.

Verification: Linux Runpod CPU pod (4 vCPU / 8 GiB), pinned Rust toolchain. Final locked workspace/all-target suite: 637 passed, 0 failed, 1 ignored across 28 test binaries (264 server unit tests included). Clippy with `-D warnings`, formatting, architecture/contract checks, documentation validation and strict claims check passed. Six new regressions exercise bounded admission/cancellation and cooldown, actual HTTP 429 routing and subsequent cooldown skip, independent egress authorization, price ceiling denial, no failover on ambiguous HTTP 503, and streaming fallback without duplicate previews. The pre-existing Bubblewrap-dependent test remains ignored. Tests used controlled local HTTP fixtures, not live commercial providers.

## Increment 05 — scoped signed MCP capability catalogue

Baseline: f29d4404b2ab14984a21be11bc1b710363d40c63.

- Added reusable `jani_mcp::discover` and the `jani mcp discover` CLI command. Discovery derives capabilities dynamically from verified signed contracts and task-specific delegations, not an ifinsta-specific list or an untrusted model response.
- Catalogue entries contain operation, source tool, read/prepare mode, narrowed input schema, exact permitted resources, classification ceilings and contract version digest. Filters intersect required roles, entitlements, delegated operations and resources with local policy, source classification floor and current human identity. User-commit operations are never exposed; object-level enum schemas are conservatively omitted. A catalogue is a candidate list, not an execution grant.
- The CLI verifies signing domains, revocation, identity, task, purpose, expiry, kill state and organizational policy before release; discovery is offline and records a mandatory audit event. Actual MCP invocation evaluates the same identity-aware policy, validates full arguments and checks authority again at transport boundaries.
- Optional `--mcp-contract-digest` and `--mcp-delegation-digest` pin verified signed objects across discovery and invocation, rejecting changed versions rather than silently rebinding. Existing unpinned CLI calls remain compatible.
- This is signed-contract discovery, not live remote MCP tools/list negotiation, a general multi-server registry or model-facing tool dispatch. Source-side permissions and signed receipts still govern actual execution. Asynchronous native handlers, dynamic model-facing tool registration, parallel independent execution, capability ranking and workflows remain pending. No production source integration was performed.

Verification: Linux Runpod CPU pod (4 vCPU / 8 GiB). Full locked workspace/all-target suite: 639 passed, 0 failed, 1 ignored across 28 test binaries. Clippy with warnings denied, formatting, architecture/contract checks, documentation validation and strict claims check passed. Two new library tests and expanded real CLI fixture cover scoped discovery, user-only commit exclusion, entitlement/resource filtering, signature tampering, expiry, foreign tenants, revocation, and contract/delegation pin mismatches including a newly signed changed delegation. The existing Bubblewrap-dependent test remains ignored. No live source-server discovery or model dispatch was verified.

## Increment 06 — remote availability intersection for governed MCP

Baseline: 7247c860a94284ec799b9876f0646668a1febb02.

Added `jani mcp discover-live` to the existing constrained, stateless HTTPS MCP interoperability profile. The command first runs the offline signed catalogue checks. If no capability is permitted, it returns an empty catalogue without opening the token file or contacting the server. Otherwise it requires organizational permission for `mcp.tools.list` on `mcp:<server-id>:catalogue`, a private owned bearer-token file, live verified authority, and a durable audit intent before network access. The source endpoint comes solely from the verified signed contract.

The same asynchronous no-proxy/no-redirect/no-retry RPC transport handles tools/list and tools/call. Discovery supports bounded JSON and SSE responses, a maximum of eight pages and 512 remote names, 1 MiB per response, 1,024-byte cursors and a 30-second overall timeout. Authority is checked before and after pages and periodically during transport. Duplicate names, repeated/invalid cursors, conflicting SSE response IDs and changed signed schemas are rejected. Remote listing content can remove but never add a candidate, broaden its resources, change its schema or supply executable descriptions/instructions. The returned catalogue keeps the original signed version and delegation digests. It is a live availability observation, not a signed result receipt or invocation authorization.

The source server must independently enforce authentication, delegation and its own current access policy on tools/list and tools/call. This implementation does not add full stateful MCP initialize/session negotiation, OAuth acquisition, cross-server federation, or automatic model-facing registration and dispatch. Existing separately authorized tools/call remains available; no claim that offline invocation requires a fresh live list is made. The production command still requires HTTPS; private transport unit tests use loopback HTTP fixtures to test actual JSON/SSE exchange, not external TLS deployment. No live ifinsta source was exercised.

Verification: Linux Runpod CPU pod (4 vCPU / 8 GiB). Final locked workspace/all-target suite: 643 passed, 0 failed, 1 ignored across 28 test binaries (268 server unit tests included). Workspace Clippy with warnings denied, formatting, architecture/contracts, documentation validation and strict claims passed. Four added transport tests exercise paginated JSON/SSE intersection, ignored remote instructions, schema drift, duplicate names, cursor loops, oversized cursors, page limits and stale authority. Expanded CLI fixture checks missing bearer credentials, revoked signing keys and zero-network behavior when only human-commit operations are delegated. The initial Clippy conditional warning was corrected and the full suite rerun. The Bubblewrap-dependent test remains ignored. No live production HTTPS source or automatic model dispatch was verified.

## Increment 07A — restricted public read-only MCP gateway

Baseline: 3c76baf7ce0f2dacfc3058a95cb99f929c8da5f9.

Added `jani_mcp::discover_public_read_agent` and explicit operator-facing `jani mcp discover-agent`, `discover-agent-live` and `call-agent` commands. The profile requires signed PUBLIC request and response ceilings, read mode, current delegation and identity, organizational policy and an explicitly PUBLIC source classification floor. Live discovery intersects the permitted catalogue with remote availability using the existing bounded transport; an empty catalogue never sends credentials. Invocation independently checks both signed object version pins, exact arguments, policy, classification and response attestation before disclosure. Existing general MCP commands retain their semantics. This profile is not a model sandbox or proof of prior live availability. Do not expose general CLI or shell access to the model.

Verification: Runpod Linux CPU (4 vCPU / 8 GiB), pinned Rust. Locked workspace/all-target suite: 645 passed, 0 failed, 1 ignored across 28 test binaries. Two new library tests and expanded CLI fixtures cover signed public discovery, prepare/commit exclusion, one-direction nonpublic ceilings, policy denial, expiry/tampering, absent version pins, nonpublic source floors, positive signed-policy discovery and credential requirements before transport. The existing Bubblewrap-dependent test remains ignored. No external HTTPS source or autonomous model dispatch was verified. Task-fenced asynchronous model-facing registration/dispatch, local tool isolation and production source verification remain outstanding.

## Increment 07B — opt-in model-facing public MCP execution

Baseline: b26d7fc47295666630dd04476021e6ece33f5f26.

Added the explicit `jani run --mcp-agent-only` profile for fresh local-mode runs with signed human identity, organization policy, MCP contract and delegation, and an explicit task. No local filesystem, shell or plugin tools are registered. The live signed public catalogue is transformed into at most 64 deterministic contract-bound model function definitions with scoped schemas and public-classification checks. Unknown names and out-of-scope arguments are rejected without local broker fallback. Each call uses in-memory arguments, pins both signed digests and retains gateway authorization, receipt verification and replay fencing. Discovery and calls reserve durable tool budget and use bounded admission. Cooperative asynchronous network dispatch checks task epoch, cancellation, authority and deadline at boundaries and periodically during transport. Catalogue expiry is checked during the reasoning loop. Existing operator CLI and ordinary agent behavior remain available.

Verification: Linux Runpod CPU (2 vCPU / 4 GiB), pinned Rust, debug symbols disabled to constrain resource use. Locked workspace/all-target suite: 646 passed, 0 failed, 1 ignored across 28 test binaries. Added registry regression for nonpublic, offline, expired and forged entries, invalid resource/schema and a fenced invocation; expanded real CLI fixture exercises a hostile scripted provider returning a local file-write call when the catalogue is empty, with denial and no file created. Existing Bubblewrap-dependent test remains ignored. The positive live external HTTPS model-to-source call has not been verified. Calls remain sequential, policy/file/journal I/O remains synchronous, and restricted-session resume/crash recovery and enterprise work-contract integration are outstanding. Do not infer production certification or expose general CLI to the model.

## Increment 07C.1 — bounded parallel MCP reads and recovery fences

Baseline: d0ad22a2ec750b636e759487892cf667500bbdae.

Implemented batches of at most 32 uniquely identified model tool calls. The durable budget ledger reserves each entire batch atomically. Valid public reads run in waves of at most four distinct exact resources under the existing global admission semaphore; identical resources are serialized. Result order follows model call order even if transport replies arrive out of order. Invalid or unregistered operations are denied without local broker fallback. The existing signed gateway, receipt verification and invocation replay fence still apply. Task epoch, cancellation, deadline and authority are checked at scheduling and transport boundaries. Batch admission and completion counts/digests are persisted without raw arguments in step evidence.

Added an atomic restricted-session marker and initial checkpoint in SQLite. Ordinary fresh runs and ordinary resume cannot reopen a marked task; recognizable legacy 07B restricted checkpoints are also refused. Uncertain calls require reconciliation, not automatic replay or mode downgrade. This is a restart safety fence, not autonomous restricted-session recovery. Semantic dependency graphs, asynchronous policy/file/journal operations, authorized workflow resumption, enterprise work contracts, multiple-source federation and positive production HTTPS integration remain outstanding.

Verification: Linux Runpod CPU (2 vCPU / 4 GiB), pinned Rust, debug symbols disabled. Final locked workspace/all-target suite with two test threads: 651 passed, 0 failed, 1 ignored across 28 test binaries. Five additional tests cover parallel wave overlap/order, actual loopback HTTP overlap with reverse-order RPC replies, malformed/oversized batches, atomic budget persistence and restart mode fencing. The HTTP fixture exercises transport, not a production signed TLS source. Initial full suite failed the existing update-watcher outage test; that test passed in isolation and the complete rerun passed. An unused-mut lint in the new transport fixture was corrected. Existing Bubblewrap-dependent test remains ignored. Formatting and Clippy with warnings denied passed.

## Increment 07C.2 — bounded dependency-aware public read execution

Baseline: d2e8d1030b5c61386f49850de0825287d632b3b7.

Added local model-facing `mcp_read_plan` orchestration only for a nonempty verified live public catalogue. Each plan contains 1–32 uniquely identified fixed-argument registered read nodes and explicit dependency IDs. The full graph is structurally and schema validated before atomic per-node budget admission; unknown tools, recursive plans, cycles (including disconnected components), malformed dependencies, duplicate IDs and mixed plan/ordinary batches fail closed. The scheduler repeatedly selects ready nodes in bounded waves of up to four distinct exact resources. Dependencies must verify successfully before descendants execute. Denied/uncertain prerequisites cause transitive skips; unrelated branches continue. The same governance gateway, global admission, epoch/authority/deadline checks, receipt verification and replay fencing apply. Results retain input order; oversized verified payloads are omitted with digests. Persisted batch evidence includes counts and node-index statuses without raw arguments or result payloads.

Verification: Linux Runpod CPU (2 vCPU / 4 GiB), pinned Rust. Final locked workspace/all-target run with two test threads: 656 passed, zero failed, one ignored (28 test binaries). Five new graph tests include 1,000 generated acyclic cases and 1,000 corresponding cyclic cases, independent overlap, failure propagation, same-resource serialization, authority-loss guards, malformed graphs and the real registry dispatch path denying an unconfigured gateway. The initial workspace run timed out in an existing standalone release watcher test; that test passed in the full rerun. A test-only cloned-reference lint was corrected; final Clippy passed with warnings denied. The final test-only lint correction is separately checked by the focused graph suite. Existing Bubblewrap-dependent test remains ignored.

Scope: explicit DAGs with static arguments only, bounded waves rather than a work-conserving distributed scheduler; no arbitrary result interpolation, cross-server graph execution or positive production TLS verification. Fully asynchronous policy/storage, autonomous crash recovery/resumption, enterprise work-contract integration and multi-source federation remain outstanding.

## Increment 07C.3 — bounded asynchronous MCP policy/storage boundaries

Baseline: 4b5d35dd29cdb9a03c823e7b8291e9db7896688a.

Split gateway execution into synchronous preparation on a bounded worker, cooperative async transport, and synchronous verification/finalization on a bounded worker. The shared storage lane (`JANI_STORAGE_WORKERS`, 1–128, default 16) now handles signed identity/contract/policy loading, credential file reads, authorization, replay reservation, audit writes, authority/kill checks and receipt/ledger finalization. No invocation database connection crosses a network await. Recheck task epoch, cancellation, deadline and authority at admission, after worker completion, between discovery pages and while waiting for transport, and before returning verified output. Cancelled waiters cannot undo durable reservation or release the worker's permit before the underlying work exits. Ordinary operator CLI remains a synchronous compatibility entry point. Model budget refresh/usage and MCP batch reservations also execute on the bounded worker lane, reopening independent budget lock handles and reloading under lock.

Verification: Linux Runpod CPU (2 vCPU / 4 GiB). Locked workspace/all-target suite with two test threads: 660 passed, zero failed, one ignored (28 test binaries). Four additional tests cover single-thread executor responsiveness, current-thread MCP admission/denial, cancellation before worker admission, and contention among eight independent budget reservation jobs with a two-call cap. Existing cancellation/permit-retention test now runs on a current-thread runtime. Existing Bubblewrap-dependent test remains ignored. Formatting, Clippy with warnings denied and existing MCP fixtures passed.

Scope: this completes the MCP blocking-I/O boundary migration and model budget I/O migration; it does not make SQLite or filesystem operations natively asynchronous or certify the whole agent runtime as fully nonblocking. General agent run-journal boundaries, initial session setup, and the ordinary coding-tool broker still use synchronous compatibility paths. Restricted recovery/resumption, enterprise work-contract integration, multiple-source federation and positive production TLS integration remain outstanding.

## Increment 07C.4A — restricted-session safe checkpoint recovery

Baseline: 39e42cce4145b8e11d12f1bc4311ec0c4df38199.

Added SQLite recovery states (safe, pending, blocked), atomic complete conversation checkpoints, and a restricted-only resume claim that increments the task epoch. The recovery binding covers the verified identity scope and expiry, signed policy content, contract/delegation digests, trust and revocation configuration, mode, agent and purpose. Every actual MCP discovery/invocation checks the session binding. A batch is marked pending before dispatch; only a complete verified batch with a complete conversation can restore a safe boundary. Denied/uncertain outcomes permanently block resume; legacy checkpoints cannot be upgraded implicitly. Ordinary resume is still forbidden. `jani mcp recovery-status --task TASK` inspects scoped metadata without invoking the model; `jani resume --task TASK --mcp-agent-only` revalidates the original authorization and discovers capabilities again. The existing budget and invocation ledgers survive restart; no uncertain source invocation is automatically repeated.

Verification: Linux Runpod CPU (2 vCPU / 4 GiB), pinned Rust. Final locked workspace/all-target run, two test threads, without overlapping suites: 662 passed, zero failed, one ignored across 28 test binaries. Two new store tests cover durable verified history, stale epochs, scope/binding changes, unfinished and blocked batches, legacy sessions and kill fencing. Extended real CLI integration fixture forcibly terminates the process during model inference, inspects recovery status, rejects ordinary resume and altered signed policy, restores the original conversation, and refuses subsequent resume of the completed task. Existing Bubblewrap test remains ignored. Earlier overlapping workspace runs encountered timeouts in the existing release watcher and acceptance cancellation tests; both passed in isolation and the final clean workspace run passed. Clippy with warnings denied passed.

Scope: recovery from complete safe boundaries, with explicit operator/supervisor restart. No per-node partial graph resumption, automatic process relaunch, remote outcome reconciliation, renewed authority migration or production HTTPS source certification. Those remain separate gates; do not infer autonomous crash recovery of arbitrary in-flight operations from this increment.

## Increment 07C.4B.1 — bounded local autonomous restart supervisor

Baseline: bd1d3ce483a09b2ab58e2cdd9fda89b80ba94520.

Opt-in Linux foreground supervision of restricted run/resume launches only the current executable without a shell. Private task-scoped supervisor and worker locks exclude overlapping local CLI workers. Parent-death signaling terminates the live child if the supervisor dies. Selected fatal crash signals qualify for restart; ordinary failures and intentional termination signals do not. Signed authority and original binding are rechecked; durable restart reservations require the exact crashed epoch and a complete safe checkpoint. Replacement workers claim the expected epoch. Three lifetime reservations per task and bounded backoff prevent endless retries. Recovery-status exposes counters and advisory availability. Pending and blocked batches remain fenced.

Verification: Runpod Linux CPU, 2 vCPU / 4 GiB. Final locked workspace/all-target suite: 665 passed, zero failed, one ignored across 28 test binaries. Three new unit/store tests cover fatal signals, exclusive locks and durable epoch-bound restart admission. Extended real CLI fixture kills a supervised worker during inference, verifies automatic replacement and restored context, and separately kills the supervisor to verify worker termination. Existing Bubblewrap test remains ignored.

Remaining: partial graph resumption, remote outcome reconciliation, supervisor self-restart, distributed leadership and production TLS verification. Unknown provider charges after interrupted inference are not recovered. No claim of arbitrary in-flight recovery.

## Increment 07C.4B.2 — durable dependency-graph node recovery

Baseline: 67933784ef991278669fdb8b392dd914c70d56d9.

Restricted read plans now persist the exact public plan, digest and complete pre-call conversation together with the pending marker, after full graph-budget reservation. An epoch/digest/index-fenced node journal commits each start before invocation and each verified/denied/skipped outcome individually. An atomic restricted recovery claim increments the epoch and converts interrupted started nodes to uncertain. The scheduler reuses bounded verified historical results without transport, refuses uncertain replay, skips failed prerequisites transitively and runs only never-started eligible nodes under the original signed authority and freshly discovered catalogue. No second reservation for the stored graph; rediscovery still consumes its normal budget. Final graph outcomes and matching conversation are committed atomically. Generic checkpoints cannot overwrite an active graph. Recovery-status exposes ordered node states. A partial recovered graph pauses with observed evidence rather than asking the model to replan uncertain operations. Pending ordinary batches and previously blocked tasks remain fenced.

Verification: Linux Runpod CPU, locked workspace/all-target suite with two test threads: 667 passed, zero failed, one ignored across 28 test binaries. Two new tests exercise SQLite reopen and epoch takeover after interrupted scheduler execution, preservation of a verified node, uncertain nodes and transitive dependency skips, continuation of only an eligible never-started node, rejection of stale/duplicate/invalid transitions, and atomic finalization after all nodes finish. Existing CLI supervisor and MCP fixtures passed in the full suite. Clippy with warnings denied passed. Existing Bubblewrap test remains ignored. The new interruption test cancels the scheduler future against actual durable storage using a synthetic invocation closure; it is not a positive signed production HTTPS or a process-kill test during a real remote graph invocation.

Scope: explicit bounded public read graphs under unchanged signed authority. No remote outcome reconciliation, remote exactly-once guarantee, arbitrary ordinary batch recovery, authority renewal, or distributed supervision. Oversized verified payloads retain the existing digest-only representation. A gateway completion not durably recorded by the node journal is conservatively uncertain. Enterprise work-contract integration, multiple-source federation, and live production source acceptance remain outstanding.

## Increment 07C.5A — operator-pinned enterprise MCP work contracts

Baseline: 5d3fe8de19dd94f3faf6ec307906305b8700b59b.

Restricted enterprise run/resume now accepts a typed work contract only with an explicit operator-supplied canonical digest. Exact tenant, human principal, task, workspace, purpose, public-only read scope and bounded budgets are required. Work capability ceilings intersect signed source contracts, delegations and organization policy at discovery and invocation. Approval-required decisions remain denied. The work digest is included in recovery binding, and the pin is checked again at live gateway boundaries. Existing policy/contract budget intersection remains in force.

Added mcp_verified_read acceptance checks and atomic retention of signed public responses plus authorized request context in the invocation ledger. The verifier reconstructs the authorized call, checks current authority and revocation, verifies historical signed payload/receipt binding, and rejects unsafe recovery states. A final model response cannot complete a task unless all declared machine checks pass; missing evidence pauses the task and withholds the claimed completion. Local work-verify command produces structured results without source or model network access and exits nonzero on incomplete acceptance. Operator documentation and a typed example are included.

Verification: Runpod Linux CPU, 2 vCPU / 4 GiB. Locked workspace/all-target suite with two test threads: 668 passed, zero failed, one ignored across 28 test binaries. New signed evidence fixture proves positive acceptance, incomplete evidence rejection, tampered payload rejection and revoked receipt denial. Extended real CLI fixture proves work-pin mismatch, unsupported commit capability rejection, approval-required policy filtering, false completion pause, independent failed acceptance and changed-contract resume denial. Clippy initially flagged a boolean expression; equivalent simplification applied, Clippy warnings denied passed, focused evidence and CLI fixtures rerun successfully. The existing Bubblewrap-dependent test remains ignored.

Scope: the work contract is a pinned operator restriction, not a separately signed assignment. Positive evidence fixture seeds cryptographically signed synthetic responses into actual durable ledger; positive real HTTPS execution remains unverified. Acceptance covers specified reads, not arbitrary business outcomes or independently manager-signed completion. Manager approval acquisition/consumption, signed assignment dispatch, and distributed supervision are not yet integrated with this profile. Existing ordinary dispatch and approvals remain unchanged. Those are separate remaining 07C.5 gates.

## Increment 07C.5B.1 — manager-signed MCP assignment admission and revocation

Baseline: f58b413494ed535fe4d2afff2e94bb1ddaeb7987.

Added an opt-in detached Ed25519 manager authorization envelope for enterprise restricted read assignments, with separate signing domain and trust roots. The envelope binds tenant, initiating human, task, canonical workspace, purpose, agent, typed work-contract digest, signed policy digest, signed MCP contract and delegation digests, exact initial prompt digest, manager label, nonce and bounded expiry. The maximum 900-second assignment lifetime is further constrained by identity, policy and delegation expiries. Manager keys cannot reuse the other configured authority or verifier key material. The signed assignment is an additional ceiling, not a source permission or approval override.

Admission consumes a tenant-scoped nonce atomically with the restricted task marker and pins the entire assignment digest in recovery binding. Omitting/replacing the grant or supplying a different resume prompt is denied. Model authority is narrowed by assignment expiry; source/model boundaries recheck binding and durable revocation. Signed revocation from the original manager key is applied locally by `jani mcp assignment-revoke`, including before admission or after grant expiry. Identical repeats are idempotent; unrelated admitted and existing unassigned tasks cannot be revoked through substituted grants. Revoked tasks are fenced from admission, resumption, restart, graph/batch transitions and final completion. Existing C5A acceptance checks remain in force; approval-required operations remain denied.

Verification: Linux Runpod CPU (2 vCPU / 4 GiB). Locked workspace/all-target regression run: 670 passed, zero failed, one ignored across 28 binaries. New core and store tests exercise signed context, prompt, lifetime, revocation binding, durable nonce and task fences. Extended CLI fixture checks signature tampering, prompt mismatch, trust key reuse, revoked signer, omission of assignment, altered continuation prompt, false completion prevention and durable revocation. Following the full run, added an unrelated-unassigned-task revocation guard and actual in-flight model revocation fixture; targeted MCP CLI and store tests rerun successfully. The model result was withheld and the task did not complete. Clippy initially flagged a collapsible condition; simplified and full workspace Clippy with warnings denied passed. Existing Bubblewrap-dependent test remains ignored.

Scope: local protected state and operator-provisioned manager roots, opt-in signed CLI admission. Manager label is not an independently verified identity assertion. No manager approval acquisition/consumption, event-driven signed assignment dispatch, independent manager completion certificate, grant renewal or distributed revocation. Remote effects and model charges incurred before revocation cannot be undone; positive live signed HTTPS remains unverified. The next C5B gate is explicit approval and independent completion certification, not a claim of production readiness.


## Increment 07C.5B.2A — independent completion certification

Baseline: fa0e993d83440a63f39b2869206c382a38dbf622.

Manager-signed assignments now require independently provisioned verifier roots, pinned in the recovery binding and separated from manager, identity, policy and source trust domains. Passing source acceptance freezes the redacted candidate at awaiting_certification, rather than completing it or returning a model success claim. Ordinary checkpoint/resume paths cannot overwrite the frozen candidate or complete an assigned task. The certification-context command independently revalidates signed receipt evidence and exposes an exact context binding task, tenant, assignment, authority binding, epoch, checkpoint and receipt/acceptance digests. An external verifier signs that context in a separate Ed25519 domain. The certify command repeats evidence verification, checks signer separation, lifetime and revocation, and atomically stores the certificate and marks the task completed. Identical replay is idempotent within valid authority, replacement is denied.

Verification: Runpod Linux CPU, 2 vCPU / 4 GiB, full locked workspace/all-target suite 670 passed, zero failed, one ignored across 28 binaries. Expanded the existing signed receipt fixture to exercise positive certification, frozen candidate, changed digests/epoch/scope, self-certification and manager signature denials, revoked verifier, repeated certificate and rejection of replacement. After the full suite, strengthened the fixture to exercise the actual MCP command handler with a signed identity; targeted test passed. Full Clippy with warnings denied passed. Existing Bubblewrap test remains ignored.

Scope: independent certification of retained source-signed synthetic receipt evidence with actual local ledger and MCP command handler, not a positive live HTTPS graph execution. Existing manager-assigned tasks without the new verifier binding require reconciliation, not implicit migration. The verifier label is backed by a trusted signing key, not a separate verified human assertion. Approval-required source execution and approval consumption remain denied/unimplemented, and event-driven dispatch remains pending. No claim of arbitrary business outcome correctness or production readiness.

## Increment 07C.5B.2B — exact manager read approval consumption

Baseline: 816ba19225167f45799516ca0fc616689ed2e5f2.

Added domain-separated manager-signed public read approvals bound to the exact assignment, tenant, task, action, resource, request and arguments digests, and policy approval class. Only RequireApproval for an otherwise authorized public read qualifies; explicit denial and non-read operations remain fenced. Offline approval-context and bounded signed approval files support operator pre-authorization. The invocation ledger consumes the tenant-scoped nonce and reserves the logical invocation atomically before transport. Expiry is checked through response release; uncertain execution never refunds approvals. Historical acceptance independently re-verifies the retained approval and includes its digest in completion evidence.

Verification: Runpod Linux CPU, 2 vCPU / 4 GiB. Final locked workspace/all-target suite 672 passed, zero failed, one ignored across 28 binaries. New core test verifies each of the eight context fields, lifetime, signature and revoked signer. New store test races eight writers for one nonce; exactly one succeeds, with no orphan reservation on rejected writes. Expanded signed receipt fixture exercises offline context, discovery filtering, real gateway preparation without transport, missing/forged/expired/altered approvals, replay denial, historical acceptance without the file, and independent certification. First full run was interrupted because a connection-opening failure stranded the test barrier; initialized fixture database and made all threads reach the barrier before unwrapping connection results. Corrected focused test and full rerun passed. Full Clippy with warnings denied passed after removal of a test-only unnecessary clone.

Scope: pre-authorized read-only operations with protected local state. No interactive approval acquisition/inbox, arbitrary write approvals, distributed consumption, or positive live signed HTTPS source execution. One Bubblewrap-dependent test remains ignored. Event-driven enterprise dispatch remains a separate gate.
