# Jani MCP Governance Contract (JMGC) v1

Status: **implemented first trust-boundary slice in PR #4; compilation/CI pending**. This contract is not a general-purpose MCP client or proof of regulatory compliance. Local, ungoverned use of MCP servers the operator configures is a separate path, described in the [command-line reference](CLI_REFERENCE.md#mcp-servers); enterprise and signed MCP runs refuse it.

## Non-negotiable authorization rules

1. Every protected request must identify a **verified initiating human**. The human has a signed Jani IdentityAssertion verified using `--identity-key`.
2. A separately signed, short-lived task delegation binds **server ID, audience, initiator, tenant, agent, task, purpose, roles, entitlements, exact resources, permitted operations and maximum data classification**. Its server ID and audience must exactly match the independently verified contract. A model/tool/server cannot self-issue rights. The issuing service must actually evaluate the initiating user's rights.
3. An independently signed MCP governance contract declares each operation, its concrete MCP tool name, required role(s), all required entitlements, execution mode, a closed JSON input schema and request/response sensitivity limits. Missing contract or incomplete declaration is refused.
4. The effective right is the intersection of the initiator's verified authorization, task delegation, Jani's independent organizational policy, the operation contract, the precise resource, classification and the source-system's independently enforced authorization.
5. **`user_commit` is uncallable through Jani.** `read` and `prepare` may be requested only with valid authority. The source application must conduct a separate, freshly authenticated user submission bound to exact record versions and proposed payloads. Merely invoking `prepare` does not constitute a user commit.
6. Every MCP result must carry `result._meta["com.ifinsta.jani/governance"]`: a **source-signed** receipt binding the actual payload digest, request digest, initiator, tenant, agent, task, action, resource, role, required permissions, classification, applied filtering flag and short expiry. Missing, modified, unsupported or untrusted evidence blocks disclosure.
7. The source MCP server must still validate its own **OAuth access token** (issuer, audience, scopes, validity, revocation) and recheck permissions and row/field filters against its authoritative records. **It must not trust request metadata or a self-declared role.** Signed delegations provide a separate authorization assertion that the source must independently verify.
8. No Hivewire coordinator, mandatory message bus or external agent runtime is required.

## Code layout

```text
backend/
  core/         signed identity + policy, classification and audit
  mcp/          signed contract / delegation / response attestation verifier
  server/       guarded MCP CLI + pinned HTTPS 2026-07-28 tools/call transport
  store/        existing attention / Mirror persistence (not MCP authorization state)
contract/mcp/   contract, delegation and receipt JSON schemas
tools/          architectural conformance checks
```

## CLI (initial safe integration)

```bash
jani mcp verify \
  --mcp-contract mcp-contract.json \
  --mcp-delegation task-grant.json \
  --mcp-contract-key contract:HEX_PUBLIC_KEY \
  --mcp-delegation-key authorization:HEX_PUBLIC_KEY \
  --identity initiator-identity.json --identity-key identity:HEX_PUBLIC_KEY \
  --tenant tenant-1 --principal user-1 --task task-1 \
  --purpose SOFTWARE_DEV --mcp-agent jani

jani mcp authorize organization.news.read organization:news \
  --mcp-contract mcp-contract.json --mcp-delegation task-grant.json \
  --mcp-arguments news-query.json \
  --mcp-contract-key contract:HEX_PUBLIC_KEY \
  --mcp-delegation-key authorization:HEX_PUBLIC_KEY \
  --identity initiator-identity.json --identity-key identity:HEX_PUBLIC_KEY \
  --tenant tenant-1 --principal user-1 --task task-1 --purpose SOFTWARE_DEV

# Valid signed, audience-bound OAuth token in a secure local file.
# The source MCP server MUST independently verify it and enforce scopes.
jani mcp call organization.news.read organization:news \
  --mcp-contract mcp-contract.json --mcp-delegation task-grant.json \
  --mcp-arguments news-query.json --mcp-token-file /secure/mcp-token \
  --mcp-contract-key contract:HEX_PUBLIC_KEY \
  --mcp-delegation-key authorization:HEX_PUBLIC_KEY \
  --mcp-receipt-key mcp-server:HEX_PUBLIC_KEY \
  --identity initiator-identity.json --identity-key identity:HEX_PUBLIC_KEY \
  --tenant tenant-1 --principal user-1 --task task-1 --purpose SOFTWARE_DEV

# Offline verification and governed disclosure test with a saved JSON-RPC result:
jani mcp validate-response organization.news.read organization:news \
  --mcp-response response.json \
  --mcp-contract mcp-contract.json --mcp-delegation task-grant.json \
  --mcp-arguments news-query.json \
  --mcp-contract-key contract:HEX_PUBLIC_KEY \
  --mcp-delegation-key authorization:HEX_PUBLIC_KEY \
  --mcp-receipt-key mcp-server:HEX_PUBLIC_KEY \
  --identity initiator-identity.json --identity-key identity:HEX_PUBLIC_KEY \
  --tenant tenant-1 --principal user-1 --task task-1 --purpose SOFTWARE_DEV
```

The arguments JSON **must** contain a `resource` property whose value exactly equals the requested resource. Arbitrary wildcard resource grants are disallowed. The authorization kernel enforces both the operation's and delegation's request-classification ceilings, always rejects `SECRET`, and includes the effective request classification in the authorized request digest. The CLI derives that classification from its configured data policy and independently rejects detected secrets before authorization.

## MCP transport profile and compatibility boundary

The first network path supports a tightly constrained subset of **MCP 2026-07-28 Streamable HTTP**: one `tools/call` request per HTTPS POST with mandatory modern `_meta`, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and no redirects or automatic retries. Bounded JSON and request-scoped SSE responses are accepted. The extension carries the complete **signed delegation** plus signed contract/request digests in `params._meta`. Transport metadata alone conveys **no permissions**. Unsupported MCP versions/methods, unsigned responses and arbitrary source endpoints fail closed.

The first gateway does **not** implement OAuth login, refresh-token management, protected-resource metadata discovery, token introspection, all MCP lifecycle methods, `tools/list` discovery, negotiated extensions, custom header annotation processing, or the broader set of MCP client capabilities. It accepts a provided OAuth bearer token stored in a restricted file. Organizations should connect an external trusted OAuth credential broker for production and must configure the MCP server to validate audience, issuer, token binding, expiry and scopes. A token is *never* forwarded to a different destination, and Jani does not follow redirects.

**The MCP source must actually implement JMGC** by verifying the signed delegation at request time and signing the result receipt. An ordinary MCP server that omits role/entitlement proof, required resource filters or output classifications is deliberately not usable through this strict gateway.

## Prepared remediation and human-only commit

An organization can declare:

```json
{
  "records.remediation.prepare": {
    "tool": "remediation_prepare",
    "mode": "prepare",
    "requiredRoles": ["verifier"],
    "requiredEntitlements": ["records.propose"],
    "inputSchema": {
      "type": "object",
      "properties": {"resource": {"type": "string"}},
      "required": ["resource"],
      "additionalProperties": false
    },
    "maxRequestClassification": "RESTRICTED",
    "maxResponseClassification": "RESTRICTED"
  },
  "records.update": {
    "tool": "records_update",
    "mode": "user_commit",
    "requiredRoles": ["record-editor"],
    "requiredEntitlements": ["records.update"],
    "inputSchema": {
      "type": "object",
      "properties": {"resource": {"type": "string"}},
      "required": ["resource"],
      "additionalProperties": false
    },
    "maxRequestClassification": "RESTRICTED",
    "maxResponseClassification": "RESTRICTED"
  }
}
```

Even if a trusted issuer signs a grant containing `records.update`, Jani refuses its agent invocation. The source application must expose a **separate user-authenticated commit path**; an agent must never replay the initiating user's credential into that commit path. The source must independently bind the submitted patch to a prior proposal digest, row version(s), expiry and a one-time nonce, and must re-evaluate permissions on commit. Those source-side controls are an integration obligation, **not implemented by Jani's CLI**.

## Error semantics

- `CONTRACT_MISSING`, `CONTRACT_SIGNATURE_MISSING`, `CONTRACT_SIGNATURE_INVALID`, `CONTRACT_UNSUPPORTED_OPERATION`: no trustworthy declared authority
- `AUTH_CONTEXT_MISSING`, `DELEGATION_BINDING_MISMATCH`, `DELEGATION_SERVER_BINDING_MISMATCH`, `DELEGATION_EXPIRED_OR_INVALID`: missing, outdated or misdirected initiator/task authority
- `ENTITLEMENT_PROOF_MISSING`, `PERMISSION_DENIED`, `DELEGATION_SCOPE_DENIED`: insufficient signed role/permission/resource authority
- `USER_COMMIT_REQUIRED`: agent attempted the initiating-user-only final action
- `DATA_CLASSIFICATION_DENIED`, `DATA_CLASSIFICATION_MISMATCH_OR_SECRET`: payload or disclosure exceeds the task's data ceiling
- `CONTRACT_RESPONSE_VIOLATION`: unsigned, unfiltered, inconsistent, altered or untrusted response
- `MCP_HTTP_REQUEST_FAILED_OR_UNCERTAIN`: outcome uncertain; **do not blindly retry preparations**; reconcile at the source first

## Current security and reliability limitations

- Cryptographic identity and delegation are required even in local-unmanaged mode; enterprise additionally requires signed organizational policy rules for `mcp.<operation>` with resource `mcp:<server-id>:<exact-resource>`.
- **Trust roots are currently supplied using CLI flags, not pinned to an immutable administrator-controlled store.** A malicious local operator could supply their own public keys. Regulated deployments must lock trusted issuers through a managed host/credential broker and independently enforce source-system OAuth, user subject, scopes, revocation and row-level authorization.
- The agent binding is currently a signed **logical agent identifier**. A distinct attested process identity, issuer trust partitioning, authorization revocation lookup, certificate pinning and task-owner lease fencing need a later hardening phase.
- Jani verifies the issuer-provided role/entitlement **assertion**, not the organization's live HR/permission database. The trusted issuer must guarantee that it is current. Grants expire within one hour; hard revocation requires an authorization-service check not yet implemented.
- The operation's `prepare` mode is certified by a trusted contract, but only the source can guarantee that its tool is truly non-mutating. Certified server conformance and integration security testing are still required.
- Signed output classifications are checked against Jani's basic detectors. The classifier does **not** recognize every sensitive business secret, and full provenance-aware taint tracking remains a separate requirement.
- The network path and source-signed receipt protocol require a cooperating MCP provider. They have not been tested against a live third-party production MCP.
- This slice does not yet offer MCP tools directly inside the LLM-managed tool palette: **only the governed Jani MCP CLI entry point may invoke them**. This avoids routing unverified sensitive results back into the model until source-to-model classification inheritance is implemented.
- There is no autonomous record commit, payment release or privilege promotion.

## Experimental IRONCLAD dispatch and banking conformance

The single-host `jani_store::dispatch` state machine separates scoped manager
proposal, supervisor approval, operator admission/submission, reviewer decision,
and auditor access. A trusted host must authenticate caller identities, configure
memberships and issuer keys, independently obtain the expected assignment
context, and invoke the native assignment verifier inside its transactional
admission callback. The admitted lease is shortened to the verified signature's
expiry. Nonces are consumed atomically with admission; stale and revoked
assignments cannot submit results. A running revoked task becomes uncertain,
not automatically reofferable. Review requires a different scoped principal and
separate evidence digest, but the trusted host must verify the evidence itself.

The store is a local library, not a network authorization service or an OS
isolation boundary. Workers must not access its database or bootstrap APIs.
Role names supplied by a worker are not authentication. Administrative
membership revocation is rechecked before admission and submission. There is
no cross-node consensus, external-effect atomicity, process termination, or
production bank commit capability in this slice.

The MCP verifier also rejects disclosure after delegation expiry, response
receipts extending beyond delegation expiry, and changed authorization context
digests. The synthetic source fixture verifies exact tenant/record scope and
signs responses; the real CLI is exercised offline under a narrowly scoped
signed enterprise policy. No live HTTPS or OAuth source conformance is implied.

Run the 20-family, 2,000-case parameterized adversarial matrix (100 fixture
contexts per family) and lifecycle tests with:

```bash
cargo test --locked -p jani --test ironclad_dispatch -- --nocapture
```

Set `IRONCLAD_MATRIX_REPORT` to a trusted output path to retain individual
expected and actual decisions. The matrix is not 2,000 unique autonomous
coding assignments, and does not measure live model reasoning.

## Recommended required validation

```bash
cargo fmt --all -- --check
cargo run -p jani-check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p jani
```

Add an authenticated test MCP server that verifies its tokens and signed grants and issues signed results; fault-inject missing roles, revoked rights, forged entitlements, wrong tenant, replayed receipts, mismatched payload digests, malicious server output, partial HTTP responses, and attempts to bypass user-only commit. Cross-host and banking operation must remain disabled until these security gates pass.

## Independent review-clearance verification

Jani now has `jani_mcp::review::verify`, an Ed25519 public-key verifier for `jani.review-clearance/v1`. It binds a **different** reviewer from the author, tenant/task, full base and head Git commit SHAs, policy, multi-repository catalog, source review, isolated test and regression evidence SHA-256 digests, nonce and expiry. The verifier refuses expired, self-issued, modified, wrong-key or incomplete receipts.

The offline CLI entrypoint is `jani mcp review-verify` and requires verified human identity, an explicit task, organization policy permission, trusted reviewer public keys (`--mcp-receipt-key REVIEWER_ID:PUBLIC_KEY_HEX`), expected-context JSON supplied via `--mcp-arguments`, and the signed receipt JSON via `--mcp-response`. The expected-context object contains `tenant`, `taskId`, `author`, `baseCommit`, `headCommit`, `policySha256`, `catalogSha256`, `reviewSha256`, `runtimeSha256`, and `regressionSha256`. All values must be derived independently from the retained run, not copied blindly from an untrusted agent's receipt.

Signing is **never** performed by the Jani engine: private keys remain in an external KMS/HSM or other protected human approval boundary. A valid signature proves signer and bytes, not that the signed observations are truthful. The repeatable `jani mcp review-verify` command audits verification and never consumes a nonce. A separate `jani mcp review-accept` command additionally demands a control-level organization policy permit and atomically stores the accepted tenant/task/nonce in the protected local Jani state directory. Reuse of the nonce is refused, including concurrent attempts. This local per-host register is not a shared linearizable anti-replay authority for multi-node deployments; multi-node deployments must supply that separately. Neither operation commits business records or code, and retained evidence must still be checked independently.



## Phase 8 hardening candidate (2026-11-30)

The native governed CLI now requires closed, typed input schemas recursively,
including array items and nested objects. Malformed bounds and enums,
ambiguous tool aliases, unbounded delegation lists, and control characters in
resource identifiers are refused. The human-only commit prohibition remains.

The CLI checks configured revocation IDs/fingerprints for contract, delegation
and result receipt signers, and refuses reused public keys across the three
MCP trust domains. These are locally configured revocations, not a live
authorization service. Delegation expiry, verified initiating identity expiry and the local kill
switch are checked immediately before
transport and before disclosure. No change is made to the public v1 signed
envelope shape.

Network calls now reserve an exact logical request in a native SQLite ledger
under `state_dir/mcp-invocations`, with FULL-synchronous transactions. The
fence binds tenant, task, server, audience, operation, resource and canonical
arguments. Renewing a grant or changing an agent label alone cannot remove
the fence. Both successful and uncertain requests remain fenced; there is no
automatic retry, reset or deletion API. This deliberately also restricts
repeated identical reads in the same task. A new task is a new authorization
context, not a guarantee that a source-side effect is unique. An offline
authorization or saved-response verification is not network execution.

The network client disables implicit proxy configuration and HTTP retries.
Credential reads use one bounded file handle; on Unix the token must be
owned by the invoking UID, private, and singly linked. Windows network
credential loading is refused until ACL verification is implemented. The
operator must protect parent directories, state and configuration from
agents; this local ledger does not resist a hostile administrator who can
replace those files. Do not remove a reservation to retry an uncertain
effect. Reconcile with the source and independently authorize the next
action. Remote exactly-once execution and crash recovery are not claimed.

Remaining gates include immutable administrator-controlled trust roots,
per-agent attested runtime identity, real-time membership and grant
revocation, signed one-use invocation grants, source-side fencing,
live MCP/OAuth conformance, provenance-aware result handling and independent
runtime verification. Direct MCP access in the model's tool palette
remains disabled: signed results are data, not instructions or authority.
The managed cloud profile still cannot launch workers.


## Phase 9: independent clearance hardening

The clearance author, signing reviewer and accepting authenticated human must
be distinct identifiers for review acceptance. The CLI checks configured key
revocations, identity/clearance expiry and the local kill switch. The nonce
reservation is durably synchronized on Unix before returning acceptance.
The expected context and public trust roots must be independently provisioned
by the host; CLI flags alone are not an immutable trust boundary.

A verified clearance is a signed claim, not evidence that Jani independently
ran the tests. The result explicitly reports artifactEvidenceVerified=false
and outcomeVerified=false. The clearance path does not commit, publish,
or mutate a native dispatch assignment. Independent artifact validation,
immutable acceptance baselines, and an authority-backed dispatch acceptance
transaction remain release gates.
