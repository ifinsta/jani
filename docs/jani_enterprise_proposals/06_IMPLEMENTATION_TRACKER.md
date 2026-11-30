# Proposal 06 implementation tracker — asynchronous transport and ingress

Status: partial implementation; not production certified.
Source baseline: d7ad8274381c71dfc47fb9dbfa31456f7edb3603 (proposal 06).
Verification: Linux, Runpod CPU environment (4 vCPU / 16 GiB), Rust 1.95.0 pinned toolchain.

## Delivered in this change

- Actual OpenAI-compatible and Anthropic provider transport now uses async Reqwest, incremental bounded SSE decoding, cooperative retry timers and cancellation while waiting for headers or chunks. The synchronous CLI facade uses one shared Tokio runtime; async transport functions are directly awaitable inside the server crate. Existing gateway still owns egress checks, usage accounting and output inspection. Authority expiry after admission suppresses output but permits the bounded response to finish for accounting; new requests/retries require current authority.
- Existing governed MCP call transport uses async HTTP, bounded response collection, no redirects, no automatic retries, and retains signed delegation, receipt verification and the durable uncertain-effect fence. It is still the governed CLI path, not a model-facing general MCP registry.
- Local web workspace accepts TCP/Unix connections via Tokio, uses supervised connection tasks, an admission semaphore and a bounded session mailbox. Reads/writes and drain have deadlines; blocking existing routes and the one legacy session worker are isolated from executor I/O. SIGINT stops admission and cooperatively cancels the active session, then drains workers. It does not promise instantaneous termination or rollback of already-running blocking effects.
- Configure local workspace connection limit with JANI_UI_MAX_CONNECTIONS (integer 1..256; default 32). Invalid values fail startup. This is not a multi-tenant capacity guarantee.
- Integration-test fixture directories now use an atomic reservation plus process-local counter, preventing timestamp collisions under parallel testing.

## Reproducible verification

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
| 1 Async foundation | Partial | supervised managed agent execution, cancellation/deadline propagation throughout agent, broker and storage |
| 2 Provider engine | Partial | configurable provider catalogue, health routing, cross-provider governed fallback, live-provider smoke and load tests |
| 3 Broker/tools | Partial | model-facing dynamic governed MCP capability discovery, async broker and plugin handlers |
| 4 Orchestration | Pending | channel-neutral managed async agent loop, plans and context assembly |
| 5 Durable workflows | Pending | general ten-step DSL, durable async scheduling, outbox, distributed fencing and reconciliation |
| 6 Memory/autonomy | Pending | pluggable scoped retrieval, goals, scheduling and delegation |
| 7 ifinsta integration | Blocked for live verification | private ifinsta checkout unavailable to the test pod; verified service-to-service integration and authoritative source receipt required |
| 8 Certification | Pending | proposed 2,000 distinct adversarial cases, soak/load, multi-host recovery and production sign-off |

No phase is marked complete solely because the existing suite passes. Existing synchronous session/broker, SQLite/file persistence, local consent and other transports remain migration work. No production deployment, live merchant mutation, full async runtime claim, 10,000-stream benchmark or 2,000-case certification is asserted.
