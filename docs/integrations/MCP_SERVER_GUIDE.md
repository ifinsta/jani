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

Jani intersects the remote names with locally permitted signed operations and requires exact signed input schema equality for candidates. Unknown names and remote descriptions never become capabilities. Duplicate names, schema drift, repeated cursors, malformed response and exceeded limits fail closed. Limits: eight pages, 512 names, 1 MiB per response, 1,024-byte cursors, 30-second overall deadline. A successful listing is advisory availability, not execution authority. The client does not yet negotiate stateful MCP sessions or automatically expose remote tools to the model.

## Restricted agent gateway profile

Use `jani mcp discover-agent` or `jani mcp discover-agent-live` to restrict discovery to operations whose signed request and response ceilings are both PUBLIC and whose mode is read. An explicitly public organizational source floor is also required. No prepare, user commit or nonpublic operation is exposed by this profile. Use `jani mcp call-agent OP RESOURCE` with the same trusted task identity and policy, exact arguments, token, and both catalogue digests. Invocation independently revalidates the signed inputs and policy, checks public arguments and releases only verified public responses. Version pins do not attest remote availability; the live catalogue is advisory.

These commands are operator-facing building blocks, not an autonomous model dispatch loop. Do not grant a model shell access or expose the unrestricted MCP CLI to it. The model-facing registry, task-fenced asynchronous in-memory dispatch, and external HTTPS verification remain separate acceptance gates.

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
