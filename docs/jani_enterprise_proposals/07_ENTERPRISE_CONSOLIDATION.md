# 07 — Enterprise consolidation

Reviewed source baseline: `f70b206f815d9653b75e14d943cedd487c721c16` (main, 2026-12-01).
Status: source-reviewed capability inventory and roadmap, not production certification.

| Capability | Existing implementation | Remaining enterprise gate |
|---|---|---|
| People and groups | [Signed identity](../../backend/core/src/identity.rs), [membership and offboarding](../../backend/store/src/dispatch.rs), [fixed-scope management](../../cloud/src/organisation.rs) | External IdP federation/SCIM via Accounts/SIWI; trusted groups; live management integration |
| Mission catalogue | [Contracts](../../backend/core/src/contract.rs), [dispatch store](../../backend/store/src/dispatch.rs), [MCP work](../../backend/server/src/mcp_work.rs) | Immutable reusable mission revisions, ownership, review, publication and entitlement-controlled invocation |
| Organisation/domain policy | [Signed policy engine](../../backend/core/src/policy.rs), [data enforcement](../../backend/core/src/data.rs) | Runtime scope selection, inheritance, revision pinning and revocation across deployments |
| Usage/cost | [Tenant-scoped task ledger](../../backend/core/src/budget.rs) | Atomic shared budgets, attribution, reconciliation, chargeback |
| Fleet/queue | [Durable task store](../../backend/store/src/tasks.rs), [monitoring](../../backend/monitoring/src/store.rs), [Edge integration](../EDGE_OBSERVABILITY.md) | Cross-host scheduling and fencing, fairness, operational capacity and SLOs |
| Audit | [Journal](../../backend/core/src/journal.rs), [dispatch audit](../../backend/store/src/dispatch.rs) | Scoped cross-workspace search, signed export, legal holds and immutable archival |
| Residency/retention | [Data controls](../../backend/core/src/data.rs), [telemetry purge](../../backend/monitoring/src/store.rs) | Verified geography, tenant retention, backup lifecycle and erasure evidence |

The legacy hosted workspace and fixed-scope read-only management preview are separate profiles. Do not relax this boundary to wire a screen. The enterprise HTML is a fictional design, not a deployed application. Earlier controlled test results and limits are in [the implementation tracker](06_IMPLEMENTATION_TRACKER.md).

## Responsibility boundaries (proposed; verify contracts first)

Accounts/SIWI owns identity federation and directory lifecycle; Authority owns external entitlements and governance; Jani owns mission semantics, reasoning, local enforcement, execution, evidence and certification. Edge supplies validated operational observations; Hivewire coordinates agents where integration is verified. Infrastructure placement belongs to the operator/scheduler. Integrations must never widen signed contracts, bypass approvals, grant execution through telemetry or silently fall back. Preserve local deployments.

## Delivery gates

| Phase | State | Deliverable | Exit evidence |
|---|---|---|---|
| E1 | Source change; verification pending | Reconcile capability claims and mark preview fictional | Static regression guard and browser smoke on exact revision |
| E2 | Pending | Accounts/SIWI and Authority integration, trusted membership/group lifecycle and live read-only people UI | Real issuer login, provision/offboard/revoke, foreign tenant denial, replay/outage denial; no execution in management profile |
| E3 | Pending | Versioned mission registry reusing contracts and assignment execution | Create/review/publish/retire, independent approval, immutable version pinned to run, unauthorized/stale revision denied, independently certified result |
| E4 | Pending | Tenant/domain policy resolution and revision lifecycle | Concurrent tenant isolation, downgrade, stale grant, rollback and outage tests; no permissive default |
| E5 | Pending | Hierarchical budget reservation/settlement and cost reports | Concurrent shared quotas, idempotent settlement, unknown charge reconciliation, tenant isolation; invoice reconciliation |
| E6 | Pending | Edge/Hivewire integration and distributed fleet admission/recovery | Multiple hosts, host loss, split-brain fencing, starvation bounds, telemetry loss/recovery; no blind retries |
| E7 | Pending | Unified audit, export, residency and retention | Scoped search, signed export integrity, deletion versus legal hold, restore and independently verified region |
| E8 | Pending | Live enterprise UI and integrated rollout | Every journey wired to authoritative API, no synthetic production data, adversarial authorization, realistic load, recovery and independent release gate |

## Implementation rules

- Separate reusable mission definitions, approved assignments, execution leases and certified completion.
- Default deny on missing identity, authority, policy, quota or tenant binding. Never trust a UI role switch or request-provided tenant.
- Keep credentials and sensitive audit payloads out of previews, telemetry and model context.
- Every phase records exact commit, commands, outcomes, unresolved failures and deployment scope. Historical tests do not certify new changes.
- No production readiness claim without independent verification of real multi-organisation journeys and failure cases.

## Increment E2/E7/E8 — scoped read-only management

Source implementation: live signed-in dashboard backed by existing organisation and assignment endpoints; manager-only active membership listing and auditor-only dispatch-event metadata with bounded keyset pagination. Store queries recheck exact scope and role in the same transaction. The management profile continues to refuse every legacy execution and mutation route. The browser uses same-origin reads, verifies response scope, renders text without HTML interpolation, and clears displayed data if an API read fails.

This is not an IdP/SCIM integration, group administration, global audit search, legal hold, export or production certification. The other delivery gates remain open. New scoped store and real cloud browser regression tests are included but must be executed before certification.

## Increment E3 — local mission reference registry

A scoped immutable revision registry now stores exact contract digests, requires a current manager owner and an independent current reviewer, retires the previous revision transactionally, and excludes publications with revoked owners/reviewers. The cloud profile can list published references with exact membership checks. There is no execution path from the registry. The Rust methods are not yet wired to an authorised mission administration workflow, nor is contract signature verification or per-group invocation entitlement established by publication. Source-only; regression execution remains pending.

## Targeted verification

Runpod Linux CPU pod (2 vCPU, 4 GiB), isolated workspace with the exact jani-store source and the repository's Cargo.lock as the starting point; the workspace was reduced to jani-store, so this was not the full pinned workspace build. The pod image supplied Rust 1.100.1. The initial run found a faulty test fixture: the nominal foreign reviewer reused the same issuer, RP and subject as a locally enrolled reviewer. Corrected to a distinct subject and reran the complete store suite after rustfmt: 38 passed, zero failed, zero ignored. The new directory, audit and mission lifecycle tests passed. Cloud Rust source was formatted but not compiled or exercised with SIWI/Accounts in this run. The main GitHub workflow has a pre-existing no-jobs failure. No full-workspace, cloud browser, or multi-organisation production certification is claimed.

## Mission administration increment

Scoped live management now supports draft, independent publication and retirement of exact mission contract references through the existing SIWI sensitive-session extractor, exact origin checks, bounded JSON requests and transactionally rechecked membership roles. The original owner cannot be silently replaced by another manager. Mission lifecycle history is recorded in the same SQLite transaction as each state transition, including supersession, and exposed only to scoped auditors. The registry continues to be non-executable: contract-signature verification and governed invocation remain separate gates. Existing historical publications are not retroactively assigned fabricated audit events. Cloud compilation, live issuer browser tests, Authority integration and the global audit/residency controls remain unverified.

## Scoped audit filtering and export

The dispatch audit page now supports exact task/action filtering and fresh bounded JSON page exports. Every read rechecks active auditor membership in the same transaction as the scoped query; no raw contract, receipt or credential is exported. The export explicitly records its filter, scope and unsigned status. It is not a complete cross-workspace audit archive, signed evidence pack, retention service or legal-hold implementation.

## Verification of the mission administration and audit increment

Runpod Linux CPU (2 vCPU / 4 GiB), Rust 1.100.1, exact storage sources with a reduced jani-store workspace: all 38 storage tests passed, zero failed, zero ignored, after both mission administration and audit search updates. Expanded tests exercise owner takeover refusal, independent reviewer, revoked roles, mission history isolation, exact audit filters and injection-shaped invalid identifiers. Rust formatting applied to changed Rust files; dashboard JavaScript parsed. Cloud compilation and SIWI browser execution remain outstanding. The local role model remains authoritative for this profile; the external Authority repository describes its network control plane and signed decision tokens as not implemented. Accounts has upstream Google/Microsoft OIDC support; arbitrary enterprise federation and SCIM were not verified or implemented here.
