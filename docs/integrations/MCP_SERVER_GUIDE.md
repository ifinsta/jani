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

Use `jani run PROMPT --mcp-agent-only` with an explicit task, verified human identity, signed organizational policy, MCP contract and delegation, independent trust roots, receipt key, and a private owned bearer-token file when the signed public catalogue is nonempty. This initial profile is a local-mode fresh run, not an enterprise work-contract or resume profile. Do not combine it with local write/exec flags. Existing model-provider configuration and egress policy still apply.

At turn admission Jani reserves a tool-call budget slot for discovery and intersects signed public read-only capabilities with the live source listing. It registers up to 64 functions using deterministic contract-bound names and narrowed signed schemas. The model receives no ordinary local tools; even a fabricated local tool name is denied rather than sent to the local broker. Each requested batch reserves its entire tool budget atomically, validates registered schemas and exact resources, and dispatches in-memory arguments through the pinned gateway with cooperative asynchronous network I/O. Task epoch, cancellation, authority and deadline are checked at boundaries and while waiting on network transport. A failed or uncertain invocation is not automatically replayed; the existing invocation ledger fences duplicate requests. Signed receipt and public-classification verification remain mandatory.

## Bounded parallel reads (07C.1)

A model reply may request at most 32 calls with unique call IDs. Jani reserves the full batch budget before dispatch; a rejected budget or malformed batch admits no source calls. Valid public read calls are scheduled in waves of up to four different exact resources, also subject to the existing global tool-admission limit. Calls for the same resource are serialized in reply order. Dependencies on another call's output must be expressed in subsequent model turns; explicit fixed-argument dependencies can be declared through the graph tool below. The scheduler does not infer semantic dependencies or resource aliases. Results are delivered in original model-call order, not completion order. Invalid arguments and unknown tool names are denied without a local broker fallback. Epoch, cancellation, deadline and authority checks fence wave admission, in-flight transport and result publication.

The task store records batch admission and completion digests and counts without retaining raw batch arguments in those step records. An atomic restricted-session marker prevents ordinary fresh runs and ordinary resume from reopening the same task with coding tools, including recognizable legacy 07B checkpoints. Interrupted or uncertain tasks require reconciliation: the invocation ledger still denies automatic replay. This is a recovery safety fence, not automatic restricted-session resumption. Do not retry an uncertain invocation under a new task to bypass reconciliation.

## Explicit dependency graphs (07C.2)

When a live signed public catalogue is nonempty, the model also receives the local orchestration function `mcp_read_plan`. It is not a source-server capability or additional authority. Its only argument is `nodes`, a list of 1–32 objects containing `id`, `tool`, `arguments` and `dependsOn`. Tool names must be registered signed read names; arguments are fixed and must satisfy the narrowed schema. The plan must be the sole tool call in its model reply. Example with symbolic registered names (replace them with actual discovered names):

```json
{"nodes":[{"id":"summary","tool":"mcp_REGISTERED_READ","arguments":{"resource":"news:summary"},"dependsOn":["headlines"]},{"id":"headlines","tool":"mcp_REGISTERED_READ","arguments":{"resource":"news:headlines"},"dependsOn":[]}]}
```

The graph is structurally and schema validated in full before source-call budget reservation or dispatch. Cycles (including disconnected cycles), unknown or repeated dependencies, invalid or duplicate IDs, unregistered tools, recursive plans, unknown fields and mixed plan/ordinary batches are refused. All nodes are charged up front, including nodes subsequently skipped. Each actual call still independently verifies identity, policy, classification, delegation and signed receipt. The scheduler repeatedly selects eligible nodes in original list order, runs up to four distinct resources together and waits for each wave; dependencies may refer to nodes listed later. Nodes with any denied or uncertain prerequisite are skipped transitively, while unrelated branches may finish. Results retain original node order, with overall success only when all nodes are verified. A verified result exceeding 1,000 serialized bytes is explicitly omitted with a digest, rather than truncated. Batch evidence records reserved/verified/skipped/denied counts and node-index statuses without raw arguments or result payloads.

The graph does not infer dependencies, interpolate prior results into arguments, permit arbitrary code, or schedule across multiple source servers. Output-dependent calls must be issued in a subsequent reasoning turn. ## Asynchronous I/O boundaries (07C.3)

The MCP gateway separates blocking preparation, cooperative HTTP transport and blocking finalization. Identity and signed-policy loading, credential files, signature and classification checks, audit writes, invocation reservation and receipt/ledger finalization execute in the shared bounded storage worker lane (`JANI_STORAGE_WORKERS`, default 16, range 1–128). No invocation database connection is retained across network awaits. Task epoch and kill-switch checks are asynchronous at the gateway boundary, with expiry and cancellation rechecks before dispatch and before releasing results. Discovery checks authority between pages and during transport. A dropped or cancelled waiter cannot reverse durable reservations; uncertain requests remain fenced rather than retried. Worker permits remain occupied until blocking work actually exits.

MCP batch reservations and model budget refresh/usage accounting also use the bounded worker lane with independently reopened budget lock handles. This is cooperative asynchronous orchestration around synchronous durable storage and policy implementations, not a claim that every operating-system or database call is natively nonblocking. Ordinary coding-tool broker execution, general agent run-journal boundaries and initial synchronous session setup remain legacy paths. Cross-server federation, enterprise work-contract integration, positive production HTTPS model-to-source interoperability and authorized crash recovery/resumption remain unverified or unimplemented.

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
