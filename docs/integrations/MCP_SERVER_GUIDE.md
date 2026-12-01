---
id: JANI-INT-001
title: "MCP source-server integration"
status: implemented-partial
owner: backend/server
version: 1.0.0
last-reviewed: 2026-10-25
source:
  - backend/server/src/mcp.rs
tests: []
---

# MCP source-server integration

## Interoperability profile
- Jani currently supports a constrained HTTPS MCP tools/call exchange using signed governance contracts, delegations and receipts. The signed-contract catalogue supports offline discovery and a bounded remote tools/list availability intersection. It is not a general stateful MCP or credential-management client.
## Discover and pin capabilities

Use `jani mcp discover` with the same trusted identity, task, purpose, signed contract, delegation and trust-root options used by `jani mcp authorize`. The catalogue does not require a bearer token or an argument file and performs no network calls. It excludes user-only commit operations and filters candidate resources through the delegation and organizational policy. The returned input schema restricts the resource to the discovered exact scope. It does not authorize future requests.

For subsequent authorize, call or validate-response commands, pass the returned contractDigest and delegationDigest as `--mcp-contract-digest` and `--mcp-delegation-digest` respectively to reject a changed signed contract or grant. On a mismatch, rediscover and re-evaluate the intended operation rather than automatically rebinding. Full argument validation, source-side access checks, response attestation and human-only commit restrictions remain mandatory.

## Live availability discovery

Use `jani mcp discover-live` with the same signed identity, contract, delegation, policy and trust-root options as offline discovery, plus `--mcp-token-file`. For signed organizational policies, permit the read action `mcp.tools.list` on `mcp:<server-id>:catalogue`; individual operations still require their own permissions. A missing local candidate set causes no network request. The server must support the existing stateless HTTPS profile with JSON-RPC tools/list, including cursor pagination where needed, and independently filter its response under the bearer token and signed delegation.

Jani intersects the remote names with locally permitted signed operations and requires exact signed input schema equality for candidates. Unknown names and remote descriptions never become capabilities. Duplicate names, schema drift, repeated cursors, malformed response and exceeded limits fail closed. Limits: eight pages, 512 names, 1 MiB per response, 1,024-byte cursors, 30-second overall deadline. A successful listing is advisory availability, not execution authority. The client does not negotiate stateful MCP sessions. Model-facing discovery is opt-in through the restricted agent profile below.

## Restricted agent gateway profile

Use `jani mcp discover-agent` or `jani mcp discover-agent-live` to restrict discovery to operations whose signed request and response ceilings are both PUBLIC and whose mode is read. An explicitly public organizational source floor is also required. No prepare, user commit or nonpublic operation is exposed by this profile. Use `jani mcp call-agent OP RESOURCE` with the same trusted task identity and policy, exact arguments, token, and both catalogue digests. Invocation independently revalidates the signed inputs and policy, checks public arguments and releases only verified public responses. Version pins do not attest remote availability; the live catalogue is advisory.

These commands also remain available as operator-facing building blocks. Do not expose the unrestricted MCP CLI to a model.

## Restricted model-facing execution (07B)

Use `jani run PROMPT --mcp-agent-only` with an explicit task, verified human identity, signed organizational policy, MCP contract and delegation, independent trust roots, receipt key, and a private owned bearer-token file when the signed public catalogue is nonempty. This profile is local-mode, not an enterprise work-contract profile. Explicit restricted resume from proven safe checkpoints is supported as described below. Do not combine it with local write/exec flags. Existing model-provider configuration and egress policy still apply.

At turn admission Jani reserves a tool-call budget slot for discovery and intersects signed public read-only capabilities with the live source listing. It registers up to 64 functions using deterministic contract-bound names and narrowed signed schemas. The model receives no ordinary local tools; even a fabricated local tool name is denied rather than sent to the local broker. Each requested batch reserves its entire tool budget atomically, validates registered schemas and exact resources, and dispatches in-memory arguments through the pinned gateway with cooperative asynchronous network I/O. Task epoch, cancellation, authority and deadline are checked at boundaries and while waiting on network transport. A failed or uncertain invocation is not automatically replayed; the existing invocation ledger fences duplicate requests. Signed receipt and public-classification verification remain mandatory.

## Bounded parallel reads (07C.1)

A model reply may request at most 32 calls with unique call IDs. Jani reserves the full batch budget before dispatch; a rejected budget or malformed batch admits no source calls. Valid public read calls are scheduled in waves of up to four different exact resources, also subject to the existing global tool-admission limit. Calls for the same resource are serialized in reply order. Dependencies on another call's output must be expressed in subsequent model turns; explicit fixed-argument dependencies can be declared through the graph tool below. The scheduler does not infer semantic dependencies or resource aliases. Results are delivered in original model-call order, not completion order. Invalid arguments and unknown tool names are denied without a local broker fallback. Epoch, cancellation, deadline and authority checks fence wave admission, in-flight transport and result publication.

The task store records batch admission and completion digests and counts without retaining raw batch arguments in those step records. An atomic restricted-session marker prevents ordinary fresh runs and ordinary resume from reopening the same task with coding tools, including recognizable legacy 07B checkpoints. Interrupted or uncertain tasks require reconciliation: the invocation ledger still denies automatic replay. This mode fence still prevents ordinary resume; the restricted recovery path below may claim a proven safe boundary. Do not retry an uncertain invocation under a new task to bypass reconciliation.

## Explicit dependency graphs (07C.2)

When a live signed public catalogue is nonempty, the model also receives the local orchestration function `mcp_read_plan`. It is not a source-server capability or additional authority. Its only argument is `nodes`, a list of 1–32 objects containing `id`, `tool`, `arguments` and `dependsOn`. Tool names must be registered signed read names; arguments are fixed and must satisfy the narrowed schema. The plan must be the sole tool call in its model reply. Example with symbolic registered names (replace them with actual discovered names):

```json
{"nodes":[{"id":"summary","tool":"mcp_REGISTERED_READ","arguments":{"resource":"news:summary"},"dependsOn":["headlines"]},{"id":"headlines","tool":"mcp_REGISTERED_READ","arguments":{"resource":"news:headlines"},"dependsOn":[]}]}
```

The graph is structurally and schema validated in full before source-call budget reservation or dispatch. Cycles (including disconnected cycles), unknown or repeated dependencies, invalid or duplicate IDs, unregistered tools, recursive plans, unknown fields and mixed plan/ordinary batches are refused. All nodes are charged up front, including nodes subsequently skipped. Each actual call still independently verifies identity, policy, classification, delegation and signed receipt. The scheduler repeatedly selects eligible nodes in original list order, runs up to four distinct resources together and waits for each wave; dependencies may refer to nodes listed later. Nodes with any denied or uncertain prerequisite are skipped transitively, while unrelated branches may finish. Results retain original node order, with overall success only when all nodes are verified. A verified result exceeding 1,000 serialized bytes is explicitly omitted with a digest, rather than truncated. Batch evidence records reserved/verified/skipped/denied counts and node-index statuses without raw arguments or result payloads.

The graph does not infer dependencies, interpolate prior results into arguments, permit arbitrary code, or schedule across multiple source servers. Output-dependent calls must be issued in a subsequent reasoning turn.

## Asynchronous I/O boundaries (07C.3)

The MCP gateway separates blocking preparation, cooperative HTTP transport and blocking finalization. Identity and signed-policy loading, credential files, signature and classification checks, audit writes, invocation reservation and receipt/ledger finalization execute in the shared bounded storage worker lane (`JANI_STORAGE_WORKERS`, default 16, range 1–128). No invocation database connection is retained across network awaits. Task epoch and kill-switch checks are asynchronous at the gateway boundary, with expiry and cancellation rechecks before dispatch and before releasing results. Discovery checks authority between pages and during transport. A dropped or cancelled waiter cannot reverse durable reservations; uncertain requests remain fenced rather than retried. Worker permits remain occupied until blocking work actually exits.

MCP batch reservations and model budget refresh/usage accounting also use the bounded worker lane with independently reopened budget lock handles. This is cooperative asynchronous orchestration around synchronous durable storage and policy implementations, not a claim that every operating-system or database call is natively nonblocking. Ordinary coding-tool broker execution, general agent run-journal boundaries and initial synchronous session setup remain legacy paths. Cross-server federation and positive production HTTPS model-to-source interoperability remain outstanding. Enterprise read-only work-contract support is described below.

## Restricted checkpoint recovery (07C.4A)

With the same explicit task, repository, state directory, signed identity, signed policy, signed MCP contract and delegation, trust roots, revocation configuration and purpose as the original run, inspect recovery state with `jani mcp recovery-status --task TASK [OPTIONS]`. The status is local and read-only with respect to task progress (it audits access); it returns task status, epoch, recovery state and a recoverable boolean, never saved conversation content. Then use `jani resume --task TASK --mcp-agent-only [OPTIONS]` when the boundary is safe or a durable graph is recoverable. The existing model configuration is still required. Do not use ordinary resume or change the task identifier.

Before model inference the restricted session commits a complete redacted conversation and a safe recovery marker. Before a source batch begins it atomically changes the marker to pending under the current epoch. Only after every operation in the batch has a verified outcome and the complete assistant/tool conversation is durably checkpointed together with the marker can it become safe again. Denied or uncertain outcomes permanently block automatic resume of that task; a crash while an ordinary batch is pending requires reconciliation even if some calls actually succeeded; checkpointed graphs have the narrower recovery path below. Legacy tasks without this recovery record cannot resume. A clean claim atomically increments the task epoch to fence stale workers. Same-scope signed authority is revalidated and a fresh live catalogue obtained before model inference; already persisted history is historical evidence, not a new source receipt or proof of current external state. Budgets and the separate invocation replay ledger survive restart. Completed or killed tasks cannot resume. A status result is advisory, not a lease; the actual claim rechecks state atomically.

This milestone recovers complete safe checkpoints after process termination. The original 07C.4A scope did not include the later supervisor and node-level recovery described below. It does not reconcile ambiguous source outcomes, renew expired grants, or establish remote exactly-once execution. A supervisor may explicitly restart a safe task under the same authority. Never retry an uncertain batch under a new task to bypass reconciliation.

## Local crash supervisor (07C.4B.1)

On Linux, append `--mcp-supervise` as the final flag to an explicitly authorized `jani run PROMPT --task TASK --mcp-agent-only [OPTIONS]` or `jani resume --task TASK --mcp-agent-only [OPTIONS]` invocation. Use the command as the first argument and the run prompt immediately after it. Fixed run IDs and additional positional arguments are not supported in this mode. The foreground supervisor launches only the current Jani executable, without a shell, and checks original restricted authorization on each launch. Private task-scoped locks exclude overlapping local supervisors and restricted CLI workers. A Linux parent-death signal terminates the worker when its supervisor dies.

Only selected fatal signals (SIGILL, SIGABRT, SIGBUS, SIGFPE, SIGKILL, SIGSEGV) qualify for restart. Ordinary failures, SIGINT and SIGTERM are not retried. To deliberately stop the task, terminate the supervisor or use tenant kill control instead of killing only the worker with SIGKILL. After a crash, restart reservation atomically checks the exact crashed epoch, original authority binding and a complete safe checkpoint or eligible durable graph. The replacement child must claim that prior epoch. Three lifetime restart reservations per task and 100/200/400 ms backoff bound retries. Reservations survive supervisor restarts; failed launches do not restore spent reservations. Recovery-status exposes restartAttempts, restartLimit and advisory supervisorRestartAvailable. A successful child exit stops supervision, including a normal pause or handoff; check task status separately.

This is local process supervision, not distributed leadership. It does not reconcile uncertain calls, renew authority, restart its own process or guarantee remote exactly-once delivery. Pending ordinary batches and blocked tasks remain nonrecoverable. Interrupted inference may incur external provider charges before usage is reported; the cap bounds retries but cannot recover unknown charges.

## Durable graph-node recovery (07C.4B.2)

For a restricted `mcp_read_plan`, after budget reservation and before dispatch Jani atomically persists the exact public plan, its digest, a complete pre-call conversation, and a pending recovery marker. Plan arguments and metadata must pass public classification and secret-redaction checks. One active graph per task, up to 32 nodes. Node transitions are fenced by task epoch, plan digest and index: ready, started, finished (verified/denied/skipped), or uncertain. Each start is committed before invocation; each terminal outcome is committed individually, not just at the end of a wave. Results retain the existing bounded public-result representation. The graph checkpoint is bounded to 512 KiB.

On a restricted resume or eligible supervised restart, the atomic claim converts started nodes into uncertain nodes and increments the epoch. The fresh live catalogue and original signed authority must still authorize the stored plan. Verified historical results are reused without transport, uncertain nodes never execute again in this graph, and only never-started nodes with verified prerequisites run. Uncertain dependencies are skipped transitively. Even if the gateway completed a call just before a crash, a missing node outcome is conservatively uncertain. The original graph budget is not charged again; fresh discovery still consumes its normal budget and all deadline/authority checks apply. If discovery fails or the grant expired, recovery fails closed. Recovery status exposes ordered node states, not arguments or payloads.

A graph's terminal outcomes and matching complete conversation must be finalized together. A generic checkpoint cannot overwrite an active graph. If every node is verified, reasoning may continue. If a recovered graph contains denied, skipped or uncertain nodes, Jani pauses with observed results and does not ask the model for another plan. The task remains blocked for further resume. A new durable graph cannot be admitted after an earlier unresolved batch. There is no automatic resolution of ambiguous remote calls, no recovery across changed grants, and no claim of remote exactly-once execution. Previously retained invocation fences still apply independently. These semantics are for explicit read plans, not arbitrary batches or write operations.

## Enterprise work-contract acceptance (07C.5A)

Restricted enterprise sessions can be started with `jani run PROMPT --mode enterprise --task TASK --contract FILE --mcp-work-contract-digest SHA256 --mcp-agent-only [OPTIONS]` (or `jani resume` with the same options, and optional Linux supervisor flag last). The existing signed identity, organization policy, MCP governance contract and delegation, trusted source receipt keys, model settings and private bearer credential are required. The digest must be supplied by the trusted operator, computed as SHA-256 of RFC 8785 canonical serialization of the parsed, typed `WorkContract` including its defaulted fields (the same `jani_core::crypto::canonical_serialize` used by the existing verifier). It is not the raw file hash. The work contract is an operator-pinned additional restriction, not an independently signed assignment or a grant.

Use the exact tenant, initiating human, task, canonical absolute workspace and purpose. Data classification must be PUBLIC; local write paths, execution, approval IDs, wildcard scopes, prose-only acceptance, and command-based checks are unsupported. Declare a positive deadline and a tool-call budget of 1–128; the effective limits are the stricter of organization policy and work contract. At most 128 exact action/resource capabilities and 32 explicit acceptance checks are supported. A capability is `mcp.OPERATION:mcp:SERVER:RESOURCE`; catalogue transport additionally requires `mcp.tools.list:mcp:SERVER:catalogue`. Each source operation must be a signed public read within the delegation. The same ceiling applies at discovery and actual invocation. Approval-required decisions never become permits. Manager approval and event-driven dispatch integration are not part of this increment.

Example: [mcp-work-contract.example.json](../schemas/mcp-work-contract.example.json). Each `mcp_verified_read` acceptance check has a unique id, exact `pattern` (action) and `path` (full MCP resource); no argv, limit or timeout. On a proposed final response, Jani re-verifies the source-signed PUBLIC receipts and payload digests, request/delegation bindings, current trust and policy against the retained invocation evidence. The invocation ledger commits evidence and its verified transition in one transaction. Up to 128 bounded responses (1 MiB each) are retained in the protected local state directory, with only signed result payload and receipt, not bearer credentials or unsigned outer transport fields. The work digest is included in the recovery binding. Changed work contracts cannot resume a prior task, and unsafe/blocked recovery state prevents acceptance.

Inspect independently without a model or source network request: `jani mcp work-verify --mode enterprise --task TASK --contract FILE --mcp-work-contract-digest SHA256 [OPTIONS]`. Supply the same signed authority, trust and state configuration. The command prints structured check results, matching request digests and task status; a failed acceptance exits nonzero. A model claim alone cannot complete a task. Incomplete acceptance pauses the task and withholds the proposed success response. A verified historical read is evidence of that operation, not a promise that remote state remains unchanged or that free-form business requirements were satisfied. The evidence is independently cryptographically checkable but still relies on the trusted local ledger for admission time and work binding; it is not a separate manager-signed completion certificate. Current authority must still be valid.

## Server implementer checklist
1. Expose a fixed tools/call operation approved in the signed governance contract, with closed input schema and explicit read or prepare mode.
2. Independently verify bearer token issuer/audience/scopes, current source principal rights, field/row filters and exact resource binding.
3. Verify the signed Jani task delegation and intersect it with current source authorization; metadata alone is never sufficient.
4. Return a source-signed receipt binding payload hash, request hash, tenant, user, task, resource, classification, filtering and expiry.
5. Implement human-only commit on a separate authenticated endpoint; bind approved patch digest, optimistic row versions, TTL and nonce.
## Error handling
- Deny missing governance receipts, unexpected redirect, unsupported method or version and ambiguous outcome. Do not automatically repeat prepare after transport failure.
## Verification
- Create a test server with forged roles, stale receipts, partial HTTP/SSE response and mismatched digests; show fail-closed behavior.

## Review and compatibility
Changes to protocol, manifests, identity or model tools require compatibility and fail-closed negative tests. Do not infer production readiness from a proposal.
