# 08 — Reliable enterprise completion and release qualification

Status: PROPOSED; no implementation or certification is asserted by this document.
Source baseline: `529277549153f537cee7e1e5a0527ce92ea052ac` (main, 2026-12-01).
Supersedes no existing security boundary. Complements [07 — Enterprise consolidation](07_ENTERPRISE_CONSOLIDATION.md).

## Outcome

Complete the remaining E-series and make an enterprise mission traceable from an authenticated request through policy, budget, assignment, queue, agent execution, evidence and independent certification. Preserve existing local-mode operation and the fixed-scope management profile. Build in Rust, reuse existing packages, no duplicate execution engine, no hardcoded tenant/provider/region, no simulated production records or fallback privileges.

A mission is not a task. Current [mission registry](../../backend/store/src/dispatch/missions.rs) stores immutable contract-digest references, whereas [MCP work scope](../../backend/server/src/mcp_work.rs) validates an exact task ID, principal, tenant, workspace, purpose and canonical work-contract digest. Reusing a task-bound contract as a template would violate this binding. The current [signed MCP assignment](../../backend/core/src/mcp_assignment.rs) also pins work, policy, MCP and delegation digests and the prompt digest; the existing maximum grant TTL is 900 seconds. Preserve those constraints and version any new signed schemas rather than weakening old verification.

## Architecture and invariants

Accounts/SIWI authenticates the person and owns federation/directory lifecycle. Authority is the intended external entitlement/governance decision service; do not claim an integrated production control plane before its real interface exists and is qualified. Jani owns mission definitions, per-run contract construction, local enforcement, execution, evidence and acceptance. Hivewire can coordinate agents under Jani's grants; Edge supplies validated observations, never permissions. Provider and operator infrastructure must supply placement and residency evidence.

Authoritative path: fresh identity -> exact tenant/department membership -> published mission revision -> parameter validation -> per-run immutable WorkContract -> policy and entitlement decision -> hierarchical budget reservation -> independent manager approval / signed assignment -> durable dispatch -> fenced execution and checkpoints -> verified source receipts -> independent completion certificate -> audit and settlement.

Invariants:
- No trust in UI tenant, email, claimed role, group, provider geography, agent or caller-supplied success.
- Missing authority, stale identity, revoked key/member, ambiguous effect, unknown classification or unavailable mandatory gate fails closed. No automatic privilege escalation.
- All scope-changing authorizations bind the full request context and expiry. No wildcard expansion. Every consequential effect rechecks the applicable revocation and lease fence.
- Published templates cannot execute directly. Per-run digests cannot be reused for another task, actor, tenant or revision.
- At-least-once delivery with idempotency and reconciliation; never promise exactly-once effects across external systems that do not support them.
- Store audit and outbox records in the transaction with the authoritative change; independent verification is required for completion.
- No runtime signing key for enterprise authority or audit attestation; external signer/KMS or operator offline issuer. Separate key purposes and trust domains.
- Database, file and network access enforce scope server-side, with no silent local fallback for enterprise operation.

## R0 — Recover the verification baseline (E1, prerequisite)

- [ ] Reproduce and diagnose the existing GitHub Actions pre-job failure; capture workflow validation annotations and distinguish workflow syntax, runner policy, billing and private dependency errors. Do not disable the failing gate to get green CI.
- [ ] Pin exact Jani, SIWI, Accounts and other dependency commits; use read-only repository-scoped credentials for private checkout, never log them. Keep build and release credentials separate.
- [ ] Run pinned Linux and Windows workspace suites, cloud check and unit tests, doccheck, architecture/claims checker, rustfmt, Clippy, browser security and state backup drills; exercise the previously ignored isolation tests on an appropriate host.
- [ ] Establish immutable test evidence: commit, lockfile digest, image digest, dependency SHAs, command, exit status, per-case results, duration, limitations. Keep raw logs redacted, and distinguish fixture tests from real service tests.
- [ ] Record existing local and restricted MCP behaviour as golden regression tests.
Exit: CI actually schedules jobs; required gates green, skipped gates explicitly block the affected release profile. Baseline prior result 680 workspace passes / 1 ignored, 34 cloud passes / 1 ignored, 2 issuer and 4 preview tests is historical, not a new certification.

## R1 — Governed mission execution vertical slice (E3; highest functional priority)

### R1a. Template and contract materialization

- [ ] Add an explicit versioned MissionTemplate schema (schema version, tenant/department, mission ID, owner, revision, parameter schema, exact allowed operations/resources, purpose, classifications, finite budgets, acceptance checks and dependency digests). Reuse existing registry lifecycle and canonical serialization; strict size, depth and field validation.
- [ ] Persist immutable canonical template bytes and digest. Existing digest-only references remain non-executable; require deliberate migration/review, not an implicit conversion. Use foreign keys/uniqueness, transactionally bind owner and revision; no mutable in-place publication.
- [ ] Validate template against the current supported restricted MCP profile (public, read-only, exact capabilities, independent source acceptance). Unsupported writes, execution, secrets, wildcard grants, or uncontrolled prompt/parameter interpolation refused.
- [ ] Deterministically materialize a distinct WorkContract from reviewed template and typed parameters, authenticated subject and server-assigned task/workspace. Compute canonical template, input and per-run contract digests. Parameters may narrow scope but cannot expand it. No secrets in mission bytes or receipts.
- [ ] Introduce a versioned signed mission-run binding or versioned grant extension covering tenant, department, mission revision/digest, task, initiator, parameters, contract/policy/MCP/delegation digests, manager, nonce and expiration. Bind it to the existing grant context. Do not change v1 semantics or accept missing binding in the new managed profile.
Exit: two invocations of one published template produce distinct task-bound contracts; mutated inputs, scope, revision, signatures or digest are refused.

### R1b. Admission, dispatch and revocation

- [ ] Separate command path from management read model. Add a narrowly scoped request endpoint; never re-enable legacy worker proxy in managed router. Derive subject and scope from verified SIWI session and server configuration. Require step-up where applicable, exact Origin, bounded JSON, schema validation, rate limits and server-side authorization.
- [ ] New admission transaction binds request idempotency key and canonical request digest, rechecks enabled membership, owner/reviewer, current publication and entitlement, reserves budget and persists task + outbox atomically when in the same store. Across stores, use recoverable pending states and a transactional outbox/consumer; do not claim atomic distributed commit. Duplicate request returns same task; same key/different body denied.
- [ ] Independent manager approval binds exact materialized request, then external signer issues short-lived grant. User input, browser role or agent cannot mint grants. Revalidate before enqueue/claim and effect. A stale revision, withdrawn approval or expired grant blocks new effects. Retirement denies new admissions and stops future effects of active runs under an explicit documented policy; uncertain in-flight effects enter reconciliation.
- [ ] Reuse [dispatch](../../backend/store/src/dispatch.rs), [session intents](../../backend/store/src/dispatch/session_intent.rs), [MCP dispatch queue](../../backend/store/src/tasks/mcp_dispatch.rs), existing task/graph checkpoints, worker and verifier. Use task-specific lease epoch, monotonic fencing and idempotency key at external boundary. Keep durable job recovery bounded by original authority; renewed grants require fresh approval and exact context.
- [ ] First pilot: one controlled read-only source -> two independent sources -> independently verified result. No customer-facing messages, financial transactions, filesystem writes or production secrets at this stage.
Exit: accepted mission automatically progresses through existing scheduler; process kill/restart resumes safely, rejected or revoked tasks never reach tools, expired or uncertain effects do not replay.

### R1c. Independent completion

- [ ] Use existing signed completion and verified source receipt paths; extend versioned certificate to bind mission-run digest, exact acceptance checks, run/task, policy and assignment, evidence digests and verifier identity.
- [ ] Verifier recomputes predicates against authoritative receipts, checks completeness, provenance, freshness and separation from executor. Model self-report, screenshots, empty acceptance lists, stale receipt or mere HTTP 200 cannot pass.
- [ ] Finalize certified/failed/reconciliation-required states transactionally. Persist result and settle reservations idempotently; no success when certification is absent. User-visible receipt includes verification reason and next permitted action.
Exit: negative control agent claims success without correct evidence -> rejected; authentic result -> independently verifiable certificate; tamper, replay, wrong task, wrong mission revision -> rejected.

## R2 — Enterprise identity and policy (E2/E4)

- [ ] Verify current Accounts/SIWI OIDC contracts and issuer/audience/subject mapping; use provider-independent local subject, never email or upstream group string as authority. Preserve issuer/RP binding; prove step-up, session revocation and outage behaviour.
- [ ] Implement external directory lifecycle in the owning identity service (SCIM provisioning, group mappings, optional SAML through a verified broker where required), with explicit tenant installation, allowlisted issuer, authenticated service principal, deterministic external ID mapping, replay/deduplication, conflict handling and monotonic revisions/tombstones.
- [ ] Deliver signed, scoped directory changes to Jani via a durable inbox; apply membership changes and revocation transactionally. Reconcile snapshots/deltas; reject stale, foreign, forged, missing or ambiguous group mapping. Keep administrative break-glass distinct and audited. No self-enrollment from an email domain.
- [ ] Qualify real Authority service and SDK contract: authenticated request, tenant/domain/action/resource, subject and assurance, policy revision, expiry, decision ID, signed/verifiable response and revocation. Fail closed on unavailable mandatory service; do not disguise prototype as production integration. Local development authority remains separately configured.
- [ ] Resolve signed tenant/domain policy deterministically from trusted context. Explicit inheritance and deny precedence, policy digest pinned to each run, monotonic revision activation, independent review and rollback as new signed revision. Re-evaluate mandatory revocation before effects. No request-selected policy path.
Exit: two organisations with overlapping names/subjects and distinct permissions; onboarding, step-up, offboarding, expiry, key rotation, outage and policy rollback exercised against actual services.

## R3 — Hierarchical budgets and accounting (E5)

- [ ] Extend existing per-task ledger with durable organisation/department/person/mission/run budgets. Use integer units (tokens, micro-currency, calls, time), currency and price version, not floating-point money comparisons. Explicit limits and billing periods.
- [ ] Atomic shared quota reservation across every ancestor; one reservation per effect/idempotency key. Settlement consumes actual usage and releases unused balance exactly once; uncertain charge stays reserved until verified reconciliation. Reject negative, overflow, expired or duplicate mismatched claims.
- [ ] Reconcile provider invoices independently of estimates; identify variance and late charges, preserve lineage and corrections without rewriting history. Reports enforce exact scope. Use existing Authority accounting interface only when qualified.
Exit: simultaneous quota boundary test with independent processes shows no overspend in the supported shared ledger; duplicate settlement and timeout recovery preserve balance; invoice reconciliation explains all variance within approved tolerance.

## R4 — Distributed execution and recovery (E6)

- [ ] Qualify existing Edge/Hivewire interfaces with versioned contracts; Jani owns execution authorization and assignment fencing. Telemetry never grants authority. Agent-to-agent delegation can only narrow scope and has a finite depth/TTL.
- [ ] Move shared authoritative lease/admission state to one transactionally consistent coordinator (proposed PostgreSQL adapter for multi-host mode; retain SQLite for single-host mode). Evaluate migration and concurrency before adoption. Do not mount SQLite on a shared filesystem as a distributed lock.
- [ ] Lease compare-and-swap, monotonically increasing fencing tokens, worker identity, capacity, tenant fairness, bounded queues/backpressure, explicit job classes, heartbeat expiry and durable dead-letter/reconciliation. Require fencing at effects; where a provider cannot enforce it, use idempotency and quarantine ambiguous attempts.
- [ ] Fault injection: crash before/after dequeue, before/after remote effect, before/after receipt, database failover, partition, stale heartbeat, node loss, split brain, queue saturation and lost telemetry. No hidden fallback to unauthorised worker.
Exit: two or more independent worker hosts under load; no duplicate committed effects for supported idempotent tools, no old-epoch writes, no foreign placement, bounded queue latency/fairness, recovery evidence and no blind retry.

## R5 — Audit, legal hold, retention and residency (E7)

- [ ] Standardize versioned audit envelope (tenant, department, mission/task/run, actor, action, decision, policy/assignment digest, correlation, sequence, outcome, evidence digest and timestamp). Commit outbox with change; authenticated ingestion deduplicates, records gaps and enforces monotonic source sequence.
- [ ] Consolidate dispatch history, mission transitions and verified runtime journals; index minimal metadata only, explicit scoped cursor/filter, export manifest with source ranges/gaps, chain heads and content digests. External signing/anchor must attest authenticated source provenance; existing offline page attestation explicitly does not establish provenance/completeness.
- [ ] WORM/immutable archive with separate operator and signer trust; independent reader verification, key rotation/revocation, archive tamper detection and restore. Never conflate a mutable index with evidence source.
- [ ] Tenant/data-class retention policy, versioned and signed; legal hold precedence over purge; atomic hold/purge coordination, tombstones, cryptographic erasure where applicable, replica/backup lifecycle and auditable deletion receipts. Legal-hold authorization separated from purge operator.
- [ ] Region allowlist and attested placement at admission and effect, including workers, model providers, tools, replicas, queues, logs and backups. Verify actual deployment/provider contracts and placement evidence; configured labels alone cannot prove residency. Unknown location denies regulated data. No region failover outside approved set.
Exit: verified search and export of two scoped organisations, missing/tampered evidence rejected, hold wins deletion race, restore does not resurrect erased data, independently checked allowed/denied region test.

## R6 — Full frontend, operations and release (E8)

- [ ] Inventory actual user journeys (operator, reviewer, manager, auditor, authorised platform administrator): login/onboarding, mission draft/review/publish/retire, run request and approval, progress/cancellation/reconciliation, result/certificate, policy, budgets, fleet, audit/filter/export and governance.
- [ ] Wire each to authoritative endpoints with real loading, empty, denied, error, expired session and reconciliation states. Never fabricate records or claim success before confirmed commit. Server enforces permissions even if browser calls endpoints directly. Refresh on scope/revision change, abort stale requests, clear sensitive state on logout/revocation; CSP, CSRF, XSS, keyboard/accessibility and mobile/desktop checks.
- [ ] Pilot restricted read-only mission in one test organisation, then two isolated organisations, then real limited-scope pilot with approved provider credentials. Run load/soak, backup/restore, failure injection and independent security review. General writes and irreversible effects are separate gated release profiles, not implied by read-only success.
- [ ] Canary release using feature flags default off for managed execution; kill switch, admission halt/drain, reconciliation, schema-compatible rollback; retain durable evidence and never undo external effects by rolling back software.
Exit: every journey has trace, persisted state, negative case and independent verifier; approved operational SLOs, capacity envelope, incident runbook, rollback and DR drill. No production-ready claim until all applicable gates pass.

## Adversarial qualification matrix (proposed targets; not executed)

| Category | Unique cases target | Required coverage |
|---|---:|---|
| Mission schema/materialization/version binding | 350 | Boundary inputs, canonicalization, digest substitution, stale revision, owner/reviewer |
| Identity/directory/policy | 400 | Replay, token/scope mismatch, offboard race, deny override, outage, rollback |
| Admission/queue/external effects | 400 | Concurrency, idempotency, lease fencing, crash windows, cancellation, uncertain effect |
| Budget/accounting | 250 | Overspend, integer overflow, duplicate/late settlement, currency/pricing, invoice variance |
| Independent verification | 250 | False completion, wrong source/task, missing/tampered receipt, expiry and replay |
| Audit/retention/residency | 250 | Cross-scope queries, gaps, archive tamper, hold/purge race, forbidden placement |
| Browser journeys and API boundaries | 100 | Direct-call bypass, CSRF, XSS, logout, real role actions and failures |
| Total | 2000 | Separate from the existing historical 2000-case matrix |

Generate cases as distinct inputs/faults with explicit precondition, action, expected outcome, observed result and evidence path; do not count repeated trivial assertions or unexecuted generated records as passes. At least one positive end-to-end and one adversarial negative-control journey per capability. Run actual concurrency across connections/processes; run distributed cases across hosts. CI tier: fast deterministic tests on every change, integration on exact candidate, destructive/soak qualification with approved isolated infrastructure before release. Keep production data out of fixtures.

Proposed initial release targets (owner must approve against actual workload and hardware): zero observed cross-tenant data disclosures, unauthorized effects, stale-epoch commits, false certification or budget breaches; 100% critical cases passed, no skipped mandatory gate; 24-hour controlled soak; RPO zero for acknowledged durable authority/lease records under the tested replication profile, RTO <= 15 minutes in a measured recovery drill; admission p95 <= 500ms excluding interactive approval/external model time at agreed load. Record actual capacity, not assumed millions of users. Tune targets transparently rather than silently relaxing them.

## Completion governance and delivery order

R0 -> R1a -> R1b -> R1c, with R2 identity/policy dependency work in parallel; do not expose managed execution beyond controlled pilot until R2 and R3 are qualified. R3 -> R4 -> R5 -> R6. Audit instrumentation begins in R1 rather than being postponed to R5. Each increment is a small atomic main-branch commit after tests, forward-only compatible migrations, explicit rollback and updated evidence. Review risky changes independently before enabling feature flags. Stop QA pods at the end of each session; obtain approval for material cost expansion or production rollout.

Tracker state vocabulary: NOT_STARTED / IMPLEMENTED_UNVERIFIED / LOCAL_VERIFIED / INTEGRATION_VERIFIED / RELEASE_CERTIFIED / BLOCKED. No percentage-complete claims without a defined denominator. Each row includes exact revision, test command, oracle, evidence, owner, dependencies, failure reasons and next action. A different agent or deterministic verifier must inspect code and evidence; the implementing agent cannot independently certify itself. No closure from prose alone.

First increment: R0 diagnosis plus R1a strict template schema, deterministic materialization and negative controls. Stop at a passing evidence gate; never wire unrestricted execution just to make the interface look finished.
