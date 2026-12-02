# 09 — Enterprise controls in the dispatch store and policy kernel

Status: **implemented and locally tested; partly connected to the managed `cloud/` gateway (see "Connection status"); not independently verified; not production ready.**
Scope: the seven rows that the Organisation page listed as "Not built". Each has a tested library implementation. Five are reachable over HTTP in the managed gateway (`cloud/`, Phase 7b); none is wired into `jani-server`, and no external identity provider, authority service, scheduler or provider invoice was involved.

Per [08](08_RELIABLE_ENTERPRISE_COMPLETION.md) the implementing agent cannot certify its own work: every row below is `IMPLEMENTED_UNVERIFIED` until a different verifier reruns the evidence.

## How to read this

"Built" means: the logic exists, is covered by unit tests in `jani-store` or `jani-core`, and fails closed on the cases listed. "Not connected" means the part a person or an organisation would actually touch (an endpoint, a screen, a server code path) does not exist yet. The Organisation page in `backend/server/src/ui/index.html` says the same thing.

All store modules live under `backend/store/src/dispatch/` and share the single-writer SQLite store in `dispatch.rs`. Every mutating call runs in one IMMEDIATE transaction that rechecks the caller's role, and every append-only table is protected by database triggers that the tests attack directly.

## 1. People and groups — `groups.rs`, `scim.rs`

Built:
- Groups, group members and *bindings* ("members of this group hold role R in department D"). Reconciliation writes ordinary `member` rows, so every existing role check keeps reading one table.
- A group never changes an existing membership. A different existing role, or a disabled member, is reported as a conflict and left alone. Only rows a group created are disabled when the last group source disappears; directly provisioned members are never disabled by group churn. Responsibility for a shared row transfers between groups.
- Offboarded principals cannot enter a group or be materialised.
- Revocation reuses the same path as `disable`, so queued session intents are cancelled in the same transaction.
- SCIM 2.0 parsing (`scim.rs`): Group create/replace, Group PatchOp (add/remove/replace members, rename), User create and `active` patch, bearer comparison in constant time against a stored SHA-256. Only the IdP subject (`externalId`) and `active` are read from a user: email, userName and role attributes are ignored, and member values must be 64-hex principal references. Bodies, member counts and strings are bounded.
- SCIM deactivation offboards the principal (a permanent tombstone), removes them from every group and revokes every role. `active: true` grants nothing.

Not built: SAML or OIDC sign-in (sign-in is still `ifinsta-auth` only); trusted-group claims inside tokens. Deactivation is permanent by the existing offboarding design, so re-activation needs a deliberate re-enrolment.

## 2. Mission catalogue — `entitlement.rs`, `admission.rs`

Built (on top of the registry and admission that already existed):
- Per-group invocation entitlement. A mission with none is open to the department's operators and supervisors as before; once a manager entitles a group, only its members may request it. Entitlement never grants a role.
- The entitlement check is repeated in `admission_ready`, so removing a person from the group stops an approved run before it starts.
- `drain_outbox`: delivers approved admissions to a caller-supplied enqueue function, at least once, rechecking readiness immediately before each delivery. A refusal is recorded and closed, never retried. If the enqueue function fails the event stays pending and nothing after it is skipped. Every closed event writes an append-only result row.

Not built: running a mission. The enqueue function is a seam; no task store, grant signer or worker is attached, and contract signature verification is unchanged. The registry remains non-executable.

## 3. Policy per organisation and domain — `jani-core::policy_scope`

Built:
- `PolicyBundle` metadata gained an optional `department`. It is skipped when absent, so the signed bytes of existing bundles are unchanged.
- `PolicyCatalog` verifies every bundle with the same checks as a single-file policy (now `check_with_revoked`), indexes by tenant and department, and resolves department → tenant → error. There is no fallback to an unscoped or permissive policy.
- A department bundle must narrow its tenant bundle across defaults, denied actions, rules, data limits, budgets, pricing and outage settings (`narrows`). The check is deliberately conservative: a child rule must match a tenant rule on the same action and resource strings, so a legitimate policy can be refused but a wider one cannot be admitted. Rule order is not compared.
- A revoked revision blocks its scope outright instead of falling back to a broader bundle. `ScopePin` records revision and content digest, and `check_pin` fails on rollback, re-issue under the same label, or a vanished policy.
- `PolicyEngine::for_bundle` builds an engine from a resolved bundle, bound to the deployment tenant.

Not built: runtime scope selection. The server and `Config` still take one `--policy` file; nothing chooses a department per request or reloads the catalogue.

## 4. Usage and cost by team — `usage.rs`

Built:
- Integer micro-dollar accounting, rounded up from floats; NaN, infinity, negatives and huge values refused.
- Limits at organisation, department and person level. A reservation must fit under every level that has a limit and is written in the same IMMEDIATE transaction as the check.
- Reserve, settle and release, idempotent on the caller's key; an overrun beyond the hold is accepted, flagged and counted against later requests; terminal entries cannot change (trigger-enforced).
- Chargeback rollups by department and by person for a time window, restricted to the departments where the viewer is a manager or auditor; the organisation total needs authority over every department.

Not built: price lists, provider-invoice reconciliation, wiring the per-task `BudgetLedger` in `jani-core` to these limits, and any screen on the `jani-server` Organisation page. Amounts are what the caller reports.

## 5. Fleet health and queueing — `fleet.rs`

Built as coordinator logic on one store:
- Host registry with capacity, heartbeats, drain and retire; an epoch per registration; lease renewal by heartbeat.
- Claims, completions and heartbeats are fenced by host epoch, and completions by attempt number, so a host that was failed over cannot finish or re-finish work.
- Fair share between tenants (fewest running first, oldest first), optional per-tenant running caps, bounded global and per-tenant queues.
- Failover: a lost host or an expired lease requeues a job only if it was enqueued `retry_safe` and has attempts left. Anything else becomes `lost_uncertain` and waits for a person.
- Status: capacity, running, queued, oldest wait, jobs over a wait target, mean and maximum recent wait, per-tenant load, needs-review count; append-only incident log.

Not built: any network transport. Hosts do not talk to this store, no coordinator process exists, and nothing was run across real machines, so split-brain behaviour is argued by the fencing rules and exercised only with simulated hosts. No SLO alerting, no Postgres, no cross-store consumer into the task store.

## 6. Central audit search and export — `audit.rs`

Built for the dispatch `event` table:
- Search returns events from every department the caller audits and from none other; naming a department the caller does not audit is refused like no access. Exact filters, a time window and keyset paging; validated inputs.
- Export is a bounded page with a SHA-256 over its content and an append-only export log (who, which range, digest). Pages are marked unsigned; signing stays with the offline `jani-issuer`.
- Legal holds over a tenant, a department or a task. Placing needs an auditor of that scope; releasing needs a *different* auditor of that scope. Holds cannot be edited or deleted.

Not built: the per-person journals, the task store and usage ledger are not searched or exported; there is no signed export from inside the store, no immutable archival, no cross-tenant view, and nothing on the Organisation page.

## 7. Data residency and retention — `residency.rs`, `audit::retention_purge`

Built:
- A region and a retention period per tenant, set only by someone who manages every department of the tenant, with an append-only change log.
- Region enforcement: new offers, mission admissions and queued jobs are refused unless the store has been attested to the tenant's region, and the fleet gives a tenant's jobs only to hosts registered in that region. A tenant with no region is unconstrained, as before.
- Retention: with no period set nothing is deleted. `retention_purge` deletes dispatch events older than the period in bounded batches, skips anything under an active hold, and writes erasure evidence (cutoff, counts and a digest of what class of rows went, never content).

Not built: **verified geography.** A region is a label an operator attests; nothing measures where a machine is. No backup, replica or provider-side lifecycle, no purge of journals, task data or usage entries (the usage ledger is deliberately append-only), and no proof that a copy elsewhere is gone.

## Connection status

Tested in `cloud/` (unit tests per route family, plus HTTP tests through the managed router for SCIM authentication and for session gating and the legacy-route deny list). See `cloud/README.md` Phase 7b for the routes.

| Row | In the managed gateway | Still missing |
|---|---|---|
| People and groups | Manager group and binding admin; SCIM 2.0 endpoint, bearer-only, off unless configured | SAML or OIDC sign-in; a live directory was never connected; the SCIM endpoint itself has no screen |
| Mission catalogue | Entitlement admin, next to the existing mission routes | Admission queue and running anything |
| Policy per organisation and domain | Not connected | Runtime scope selection in the server |
| Usage and cost by team | Chargeback reports by department and person | Nothing reserves against the limits, so reports stay empty; no invoice reconciliation |
| Fleet health and queueing | Deliberately not exposed: it has no actor model and no hosts report to it | Transport, coordinator, hosts |
| Central audit search and export | Search, export, export log, holds, erasure evidence | The purge is an offline operator command, not a schedule; journals not covered |
| Data residency and retention | Org admins read and set region and retention; operator attests the store region offline | Verified geography; enforcement by host choice (no fleet) |

The managed gateway's Organisation dashboard (`cloud/src/organisation_dashboard.html` and `.js`) has tabs for groups, missions, audit and holds, usage and residency and retention, each shown only to the roles the store would allow. See "Screens" below for how far that was checked.

Two behaviours worth knowing. A SCIM group push that still lists a deactivated person is refused whole (409) rather than applied around them. A bound gateway administers only its own department: binding or entitling another department is refused even for a tenant manager.

## Screens

Built on the `ifinsta/ui-skill` kit (compact density, tokens only, no gradients, strict CSP with no inline script or style). Mutations are two-step (arm, then confirm) and report success only when the gateway says `changed: true`; refusals are shown as refusals, with the store's reason in plain words.

| Check | Result |
|---|---|
| ui-skill `check.py` on the dashboard HTML against the full kit CSS | PASS (0 errors) |
| ui-skill `gradient_gate.py` on `cloud/src` | PASS (0 violations) |
| Real Chrome against a mock gateway that sends the real CSP: tabs per role, forms, two-step confirm, refusals, paging, export, step-up, empty usage, no horizontal overflow at 1440 and 390 px in light and dark, no console or CSP errors (57 checks) | PASS, scratch script, not committed |
| Against a real gateway with a real `ifinsta-auth` sign-in | NOT VERIFIED |
| Independent accessibility engine, screen reader, keyboard walk-through by a person | NOT VERIFIED |
| Human sign-off on the design | NOT VERIFIED (an agent cannot give it) |

The mock gateway re-implements the response shapes by hand, so it can drift from the real routes; the Rust tests cover the routes, the browser run covers the page, and nothing yet covers them together.

## Verification run

On the implementing machine, Rust workspace from the repository's lockfile:

| Command | Result |
|---|---|
| `cargo test -p jani-core -p jani-store` | `jani-core` 182 passed (172 before); `jani-store` 102 passed (45 before); 0 failed |
| `cargo test --workspace --all-targets` | 788 passed, 0 failed, 1 ignored (the existing Bubblewrap test) |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo fmt --all -- --check`, `cargo run -p jani-check`, `python tools/doccheck.py`, `python design/enterprise/test_preview.py` | passed |
| `cargo run -p jani-claims -- strict` | passed after `sync`; the only register change was the scanned-document count (106 to 107) |

New tests cover, per module: scoped and foreign-tenant denial, role and independence rules, idempotency and replay, oversize and hostile input, raw-SQL tampering against every append-only table, revocation mid-flight, and the failure cases named above. They were written by the same agent as the code, so the oracle is not independent. The `cloud/` routes were built and tested against a local checkout of `ifinsta/ifinsta-auth` (commit `ab3278f`) with a stubbed identity client: no real sign-in, directory, browser, load, soak, adversarial authorisation or multi-host test was performed, and the `cloud` CI job was not run.

## Gates still open

E2 live federation and a SCIM run against a real directory; E3 execution binding for missions; E4 runtime scope selection and rollout across deployments; E5 invoice reconciliation and per-task ledger integration; E6 real multi-host coordination with a network transport; E7 archival, backup lifecycle and verified geography; E8 live screens and an independent release gate. Nothing in this document certifies any of them.
