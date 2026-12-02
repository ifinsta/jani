# jani-cloud

A prototype that runs Jani as a hosted coding assistant in **one container**,
signing people in with ifinsta (`ifinsta/ifinsta-auth` against `ifinsta/accounts`).

> **Status: prototype.** It has been exercised end to end against a real
> `accounts-server`, but it is not production ready. See
> [what is and is not verified](#what-is-and-is-not-verified).

## How it works

```text
browser ──https──▶ reverse proxy (TLS) ──▶ jani-cloud :8080
                                              │  /auth/ifinsta/*   ifinsta-auth: sign in with ifinsta (BFF, server-side session)
                                              │  /         signed out: sign-in page   signed in: the person's workspace
                                              │  /api/*    signed in only; same-origin enforced
                                              ▼
                              one `jani ui` per person, on a Unix socket in their own
                              directory (no network port), own token
                              own worktree + state + audit journal, own Unix user,
                              inside bubblewrap with its own empty network and quotas
```

- **Login** is `ifinsta-auth`: the standard ifinsta modal (passkey, password, sign-up),
  with popup and full-page fallbacks. Tokens stay on the server.
- **One address.** `/` is the sign-in page when signed out and the workspace
  when signed in, so signing in is just a reload.
- **The workspace token never reaches the browser.** The gateway adds it, drops
  cookies, rewrites `Origin`, and forwards only `/` and `/api/*`.
- **Journal attribution.** Each workspace is started with
  `--principal ifinsta-<24 hex of sha256(sub)>`, so every audit event names a
  stable pseudonym, never an email.
- **Authority is the operator's.** Flags in `JANI_CLOUD_JANI_ARGS` apply to every
  person. The default is read-only. The browser cannot widen it.
- **Idle workspaces stop** (default 30 minutes; a hidden tab does not count as
  activity). Files and journal stay; the next visit starts a fresh process over
  the same directory. Signing out stops it immediately.
- **No workspace outlives the gateway.** Graceful shutdown stops them all, and on
  Linux each child also dies with its parent even if the gateway is SIGKILLed.

## Identity integration boundary

The gateway derives its application principal from the shared `ifinsta_auth_axum::AuthUser`
extractor, including explicit provider email verification. It does not parse ifinsta-auth
cookies or perform a second session lookup. Jani retains its current authorization
checks, workspace keys, and fail-closed approver rules.

**Paired dependency:** use a sibling `ifinsta-auth` checkout (at `../../siwi`) containing the verified-email
API (`email_verified()`). Full paired cloud runtime validation remains outstanding.

ifinsta-auth already provides OIDC discovery, step-up authentication and the
`SensitiveAuthUser` management-principal bridge. That bridge does not grant
roles on its own: the trusted application must resolve live membership by
issuer, client ID and subject and check tenant, department and action. Jani's
[session-bound dispatch authorization design](../docs/IRONCLAD_S010.md) is the
existing path for governed enterprise work. The hosted gateway does not yet
implement that full bridge, organisational federation, SCIM or multi-tenant
workspace isolation.

## Register Jani with accounts

Jani is a new ifinsta service. On the accounts host:

```bash
ACCOUNTS_ISSUER=https://accounts.example.com/oidc accounts-server register-service jani \
  https://jani.example.com --client-id jani-cloud \
  --frame-origin https://jani.example.com --logout-path / --format json
```

The output contains the client secret; keep it secret. `--frame-origin` is what
allows the embedded sign-in modal on your origin. Copy the printed `IFINSTA_*`
values into the environment (`IFINSTA_ISSUER`, `IFINSTA_CLIENT_ID`,
`IFINSTA_CLIENT_SECRET`, `IFINSTA_REDIRECT_URI`,
`IFINSTA_POST_LOGOUT_REDIRECT_URI`; `IFINSTA_UI_ORIGIN` / `ifinsta_accounts_ui_origin`
is discovered from the issuer). Register the exact origin people browse.

## Run it

Layout: `jani/`, `siwi/` (the `ifinsta-auth` repo) side by side (and `accounts/` for the tests).

```bash
cargo build --release --manifest-path jani/Cargo.toml -p jani
cargo build --release --manifest-path jani/cloud/Cargo.toml          # add --features redis for a shared store
cp jani/cloud/.env.example .env && $EDITOR .env
set -a && . ./.env && set +a && ./jani/cloud/target/release/jani-cloud
```

Or build the image (`docker build -f jani/cloud/Dockerfile -t jani-cloud .`) and
adapt `docker-compose.example.yml`. Terminate TLS in front of it.

### Running the image

The image is built in Debian bookworm and runs on Ubuntu 24.04 (258 MB). It runs
as root so the gateway can give each person a Unix user and a cgroup. It holds
**no language toolchains**: build `FROM jani-cloud` and install what your people's
agents need (python, node, compilers).

bubblewrap creates namespaces, which Docker's defaults forbid. Running the image
showed that all of these are needed, and what fails without each:

| Flag | Without it |
|---|---|
| `--security-opt seccomp=unconfined` | `bwrap: Creating new namespace failed` or `pivot_root: Operation not permitted` |
| `--security-opt systempaths=unconfined` | `bwrap: Can't mount proc on /newroot/proc` (Docker masks `/proc`) |
| `--cap-add SYS_ADMIN` | no namespaces or mounts |
| `--cap-add NET_ADMIN` | `bwrap: loopback: Failed RTM_NEWADDR` when the network is isolated |
| `--security-opt apparmor=unconfined` | only on hosts that enforce AppArmor (not exercised here) |

With `SYS_ADMIN` the gateway also remounts the container's read-only cgroup
hierarchies read-write (it logs `remounted a read-only cgroup hierarchy`), which
Docker otherwise leaves read-only, so memory, process and CPU limits apply. This
changes the mount inside the container only. `--privileged` would also work, but
it grants far more than this needs. These flags are broad: **the container
boundary is weaker than a default container.** The per-person isolation (Unix
user, bubblewrap, empty network namespace, cgroup) is what the tests exercise;
treat the container as one layer, and prefer a dedicated VM or node for it.

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `IFINSTA_*` | required | ifinsta-accounts/1 relying-party settings, as above. `IFINSTA_REDIS_URL` + `IFINSTA_STORE_KEYS` select a shared encrypted store. |
| `JANI_CLOUD_BIND` | `127.0.0.1:8080` | Listen address. The image sets `0.0.0.0:8080`. |
| `JANI_CLOUD_DATA` | `./data` | Per-person directories live under `users/`. |
| `JANI_CLOUD_JANI_BIN` | `jani` | The `jani` binary. |
| `JANI_CLOUD_JANI_ARGS` | none | Authority and model flags for every workspace, e.g. `--allow-write --write-path src --api-base … --model …`. |
| `JANI_CLOUD_PASSTHROUGH_ENV` | `JANI_API_KEY,JANI_API_BASE,JANI_MODEL` | Variables copied into each workspace. Nothing else is inherited. |
| `JANI_CLOUD_TEMPLATE` | none | A directory copied into each new worktree. |
| `JANI_CLOUD_SETTINGS` | none | A Jani settings file for every workspace: permission rules (which actions ask first), model profiles. Mounted read-only into each sandbox. Do not put secrets in it: the person's own commands can read it. |
| `JANI_CLOUD_SANDBOX` | `bwrap` | `bwrap` (required, refuses to start without it), `auto`, or `off`. |
| `JANI_CLOUD_UID_BASE` | none | Run each person as their own Unix user starting here. Needs root. |
| `JANI_CLOUD_ALLOW_UNISOLATED` | unset | Set to `1` to run with neither layer. Development only. |
| `JANI_CLOUD_NET` | `auto` | `isolated` (own empty network namespace; outbound only through the allowlist proxy), `shared`, or `auto` (isolated when bubblewrap is used). |
| `JANI_CLOUD_EGRESS_ALLOW` | none | Extra destinations beyond the model provider, as `host:port` or `host:*` (comma separated). The provider from `--api-base` is allowed automatically. |
| `JANI_CLOUD_QUOTAS` | `auto` | `require` refuses to start unless every hard limit can be enforced; `auto` enforces what the host allows and logs the rest; `off`. |
| `JANI_CLOUD_LIMIT_MEMORY_MB` / `_PIDS` / `_CPUS` / `_OPEN_FILES` / `_DISK_MB` | 1024 / 256 / none / 1024 / 2048 | Per person. `0` means no limit. |
| `JANI_CLOUD_DISK_CHECK_SECONDS` | `10` | How often disk use is checked. |
| `JANI_CLOUD_APPROVERS` / `JANI_CLOUD_APPROVERS_FILE` | none | Who may approve other people's held actions: `sub:<ifinsta subject>` or `email:<verified address>`, comma or newline separated. The file is re-read when it changes. |
| `JANI_CLOUD_MAX_ACTIVE` | `8` | Concurrent workspaces. Beyond it, people get a clear 503. |
| `JANI_CLOUD_MAX_WAITING` | `0` | Maximum distinct people on the in-memory FIFO admission queue. Zero disables queueing. |
| `JANI_CLOUD_IDLE_SECONDS` | `1800` | Stop a workspace after this long without a request. |

### Workspace admission queue (optional)

Set `JANI_CLOUD_MAX_WAITING` to a positive number to enable a bounded, per-gateway
FIFO waiting list. A signed-in person whose workspace cannot start receives
HTTP 503 with `Retry-After: 5`, their own queue position, and a retry link on the
workspace page (JSON `workspace_queued` for API clients). Repeated requests by
the same person retain their position. Entries expire after 120 seconds without
a retry; stopping or signing out through the gateway removes the entry.
Existing running workspaces are unaffected. A full waiting list returns the
existing `workspace_unavailable` response.

A queue entry does not start a workspace automatically or save a request body.
A fresh authenticated request from the head of the queue must arrive after a
slot opens; clients must not blindly replay state-changing requests. The queue
is lost on restart, does not cross gateways and does not provide organisation
fairness, fleet scheduling, or a guaranteed wait time. Enable only after running
the cloud unit and end-to-end tests in the intended environment.

The gateway **refuses to start** with no isolation configured, or with a
required layer missing.

## Isolation, honestly

| Layer | What it gives | Needs |
| --- | --- | --- |
| Unix socket | A workspace listens on a socket in its own 0700 directory. There is no TCP port for another process to find, and the gateway adds a per-process token on top. | always |
| Unix user per person (`JANI_CLOUD_UID_BASE`) | Files are mode 0700 and owned by that user; processes cannot signal each other. | root |
| bubblewrap | The system is read-only, only that person's directory is writable at `/work`, other users' files and the host's `/home` do not exist, separate PID/IPC/UTS namespaces. | `bwrap`, user namespaces |
| Own network namespace (default with bubblewrap) | The workspace has only a loopback interface. It cannot reach the host's loopback ports, the gateway, other workspaces, the internal network or the internet. | bubblewrap |
| Egress allowlist proxy | The one way out, over a socket the gateway serves: `CONNECT` and plain `http://` to exactly the destinations allowed (by default the model provider). Everything else gets a 403 and is logged with the workspace. Names that resolve to loopback, private or link-local addresses are refused unless that exact address is allowed. | bubblewrap |
| Resource limits | Memory, processes and CPU through cgroups; open files, largest file and core dumps through rlimits; processes per Unix user. A workspace joins its cgroup and gets its limits between fork and exec, before it drops privileges. | cgroups (v1 tested) |
| Disk quota | The gateway checks each workspace's disk use every few seconds. Over the limit it is stopped and refused until it is back under; the person sees why and can delete their worktree files and start again (the journal is kept). A single file is also capped at the limit. | always |
| Jani's broker | Policy, per-call approvals, budgets, hash-chained audit journal. | always |

**Where each stops.**

- *Network.* With `JANI_CLOUD_NET=shared`, or without bubblewrap, a workspace shares the container's network and can reach anything it can. The gateway logs this at startup. Even when isolated, allowing a destination allows everything the person's own code can send there.
- *Memory and CPU* are hard limits only where cgroups are writable. cgroup v2 is implemented but **untested**; v1 is tested. `JANI_CLOUD_QUOTAS=require` turns "not enforceable" into a refusal to start.
- *Processes per Unix user* (`RLIMIT_NPROC`) only bites with per-person Unix users; the cgroup limit is the one that applies otherwise.
- *Disk* is a soft quota. A person can briefly exceed it between checks; the single-file cap bounds how much.
- No network egress *bandwidth* limit, no per-person request rate limit on the gateway beyond ifinsta-auth's, and no limit on how many people sign in.

## Approvals

Jani's approvals need a *different* person to decide. In the cloud that person is an **approver**.

- **Who is an approver** is an operator decision, because accounts has no roles or groups. List them in `JANI_CLOUD_APPROVERS` / `JANI_CLOUD_APPROVERS_FILE` as `sub:<ifinsta subject>` or `email:<address>`. An `email:` entry only counts when accounts reports the address as **verified**: an unverified address proves nothing about who owns it. To find a subject, have the person sign in and open `/cloud/me`; the file is re-read on change, so no restart is needed.
- **The flow.** The person's assistant asks to do something the settings file says needs approval (for example `Write(./src/**)`). It is held, and their workspace says it is waiting for an approver. An approver opens **Approvals** (a link appears in their header when something is waiting), sees who asked, the action, the place and the risk, and decides with two clicks. The requester then attaches the decision with one button, and the action runs once.
- **Separation of duties is Jani's own.** The decision is made by Jani's approval store, which enforces the role, expiry and the rule that a requester can never approve their own action. An approver who is also the requester is refused with the store's own message.
- **The write is made as the requester's Unix user**, by a helper process, so the gateway never writes into a user-controlled directory with its own privileges. The file stays theirs.
- **Decision audit:** the gateway attempts to record each decision in `data/audit` as a hash-chained record. The approval mutation and audit write are not atomic; audit failure requires reconciliation. `jani audit verify --state-dir data/audit` checks the recorded chain, not missing events.

**What this does not protect against.**

- **Approvers see what is being done and where, not the content.** Jani records a digest of the payload, not the payload.
- **The approval store is a file in the person's own directory.** A person who can run arbitrary commands as their own Unix user can edit it, so approvals are a control on the *assistant and the UI session*, not on a person with a shell. Keep `--allow-exec` off, or accept that.
- Approval decisions and emergency stop require ifinsta-auth same-origin POST, `X-Ifinsta-Auth: 1`, a non-degraded session and ACR2 step-up within 300 seconds. After step-up the approver must explicitly confirm again; no automatic retry. The deployment approver list still provides the separate local role check.
- The approver list is not tied to accounts roles; if accounts gains them, map them here.

## Tests

```bash
cargo test --manifest-path jani/cloud/Cargo.toml                       # unit tests
cd jani/cloud/e2e && npm i && npx playwright install chromium
ACCOUNTS_BIN=…/accounts-server GATEWAY_BIN=…/jani-cloud JANI_BIN=…/jani npm test
```

The end-to-end suite starts a real `accounts-server`, registers Jani with
`register-service`, signs two people in through the actual accounts login (the
modal and the redirect), and checks: sign-in by button and by redirect, no token
in the page or storage, same-origin enforcement, only `/` and `/api/*` forwarded,
journal attribution, two people with separate state and Unix users, sign-out
(local and everywhere) with a dead replayed cookie, idle stop and restart,
capacity limit, and no workspace surviving a stopped or SIGKILLed gateway.
`E2E_SANDBOX=bwrap` runs every workspace inside bubblewrap and checks from
outside what each can see; `E2E_NO_UID=1` drops the per-person Unix users.

## What is and is not verified

Verified here: 28 end-to-end tests, each passing in all three of: Unix users only; bubblewrap only; bubblewrap plus Unix users.

**The built Docker image** (bubblewrap plus Unix users, gateway inside the container, flags above) passes 27 of them; the 28th ("killed") cannot be driven through the harness, which signals the `docker run` client rather than the gateway. Checked by hand instead: `kill -9` of `jani-cloud` inside the container makes `tini` exit, the container stops, and no `jani` process remains. Run it with `e2e/docker/gateway.sh` (see its header; `e2e/docker/Dockerfile.test` adds python and pytest, which the probes run inside the workspace).

- Real sign-in against a real `accounts-server`: embedded modal, popup and redirect.
- Per-person workspaces, state, journal attribution and Unix users.
- bubblewrap: system read-only, only `/work` mounted, no `/home`.
- **Network isolation, from inside the sandbox:** only loopback exists; the gateway's and the provider's host ports are unreachable; the internet is unreachable; the allowlist proxy reaches the model provider and returns 403 for any other host, for both `http://` and `CONNECT`, and for `localhost` by name.
- **Limits, from inside the sandbox:** a workspace over its memory limit is killed (the kernel logs the cgroup OOM kill) and the workspace survives; process, open-file and file-size limits hold; CPU is held below the configured share; the workspace sits in its own cgroup with the configured rlimits; filling the disk stops the workspace, shows why, and reset restores it with the journal kept.
- A **negative control**: the same network probe fails against a deliberately shared network, so a pass means something.
- **Approvals:** held, approved by a second person through the real approver page, attached, executed once; the store records the approver; an unverified email grants nothing; self-approval is refused by the store; CSRF and malformed targets are refused; the audit journal verifies.
- Idle stop and restart, capacity 503, and no workspace outliving the gateway however it ends.

A lesson worth keeping: Jani's per-tool `ok` flag means "the command ran", not "it succeeded". The first version of the network and limit probes trusted it and passed vacuously. The probes now write a JUnit report into the workspace and the test reads that, and the negative control proves it can fail.

Not verified:

- **cgroup v2** (implemented, untested). Only a v1 host was available.
- The container on a host that enforces AppArmor, rootless Docker, and Kubernetes (where `SYS_ADMIN` and `systempaths` are usually refused).
- The compose file itself was not run (its flags were taken from the `docker run` that was).
- TLS and a reverse proxy; the `__Host-` cookie path (tests use loopback HTTP).
- `--features redis`, multi-instance operation, and surviving a restart.
- A live model provider (tests use a scripted one), load, or abuse resistance.
- Back-channel logout end to end (ifinsta-auth's own suite covers it).
- Windows and macOS, and the production accounts deployment.


## Security remediation preview (2026-11-30)

The legacy token-based intake path is retired. `/cloud/intake` is disabled
by default (503). An operator may explicitly enable the **receipt-only**
local inbox with `JANI_CLOUD_INBOX_ENABLED=1` after reviewing and testing
the candidate. This requires separate per-workspace Unix UIDs and a
gateway-owned, private receipt database outside worker mounts. The old
`JANI_CLOUD_INTAKE_TOKEN` is ignored.

- A fresh ifinsta-auth browser session may submit only to its own exact subject,
  with a same-origin POST and `X-Ifinsta-Auth: 1`. Tenant and RP principal are
  resolved server-side. Service-token intake is not supported.
- A successful POST returns a durable SQLite receipt, not a queued
  executable task. Retries with the same source/delivery and exact body
  return the existing receipt; changed bodies conflict. A storage failure
  cannot produce a success acknowledgement. GET returns only the signed-in
  principal's most recent 50 receipts, with no execution grant.
- The inbox is bounded (1,000 receipts per principal, 10,000 total), has
  no automatic retention cleanup and is not an external webhook verifier
  or production processing pipeline. User-supplied provenance is untrusted;
  redaction is best-effort, not a guarantee. Do not use with real sensitive
  records until independent privacy review.
- Approval listings are restricted to the configured deployment tenant and
  no longer expose the original unredacted resource field. The deployment
  approver list remains flat; native department-level RBAC is not yet wired.
- Emergency stop closes workspace admission in memory and persists a
  gateway stop marker. Tracked child termination is checked and incomplete
  stopping is reported. Restart reads the marker and refuses admission
  when it is active or unreadable. A persistence failure keeps the current
  process halted; do not restart until a trusted operator has reconciled
  and persisted containment.
- Emergency stop does not write task state in worker-owned directories
  with gateway privileges. Task reconciliation, descendants outside
  containment, already-issued external effects, approval races and
  distributed worker acknowledgement remain separate release gates.

These changes require native and hosted regression tests, genuine Accounts
passkey journeys, sandbox fault injection, and independent review before
any production claim. No production deployment is approved.


## Phase 6: filesystem containment candidate

Set `JANI_CLOUD_PROFILE=production` to reject shared networking, missing
bubblewrap, shared Unix UIDs, optional cgroup enforcement, missing resource
ceilings, insecure ifinsta-auth cookies and direct command consent. Explicit CPU limits
are required; disk accounting remains a soft quota. The default development
profile is not production authorization. Shell execution remains refused by
the production profile. This startup check is not an independent attestation.

The Linux gateway now reads approval snapshots using pinned file descriptors
and bounded regular-file reads (no symlinks, hardlinks, special files or wrong
owners). It does not open worker-owned task databases or verification receipts
for the approval console. Task context and verification fields are temporarily
null; reintroduce them through an isolated, independently verified reader.

Existing UID-isolated workspaces are never recursively chowned or re-seeded by
the gateway. Workspace reset returns 503 in UID-isolated mode pending a
maintenance helper that runs with the workspace's own identity. The UID
registry reserves the high-water mark before publishing a new mapping and
refuses duplicate or inconsistent allocations. Operators must reserve the UID
range exclusively for Jani at the OS level.

Before upgrading, stop the gateway and workers, take an offline backup, and
verify gateway ownership and permissions for its data root and control
directories. The `uids`, `profiles`, `over-quota` and `audit` directories must
be gateway-owned and mode 0700; `users` and `run` must not be writable by
workspaces. An existing insecure directory or incomplete UID reservation
blocks startup/allocation rather than being silently repaired. Do not
recursively chown worker data to repair it.

Disk accounting uses descriptor-relative inode traversal, limits traversal
to 100,000 entries and 128 levels, and treats unexpected failures as
over-quota. Worker stderr is drained without forwarding it to the privileged
gateway log. The reported workspace socket must match the expected fixed
runtime path.

Remaining gates: privileged helper authority against a hostile local user,
atomic approval/audit persistence, verified process-tree/cgroup teardown,
egress policy enforcement, OS UID reservation, adversarial mount and race
tests, full runtime and independent evidence. No production release is
approved by this change.


## Phase 7: fixed organisation management scope (preview)

Production now requires an explicit `JANI_CLOUD_TENANT` and
`JANI_CLOUD_DEPARTMENT`. In development, setting the department also selects
the managed preview. Use a fresh, private gateway data root per deployment;
it is permanently bound to the exact tenant, department, ifinsta-auth issuer and
client ID. Existing legacy workspaces are not migrated into it. Do not run
older binaries against the new membership database.

Managed mode exposes no workspace proxy, legacy approval, intake, reset or
emergency-stop HTTP route. Apart from ifinsta-auth's authentication protocol it
serves the read routes below and a small, fixed set of manager, auditor and
organisation-admin changes (Phase 7b), plus an optional SCIM endpoint. Signed assignment/dispatch
admission is not yet wired to this router; the execution flag is always false.
One deployment serves one department, not a dynamically selected tenant.

Routes:

- GET /cloud/identity: the authenticated caller's own RP tuple for offline
  onboarding; no role or permission granted.
- GET /cloud/organisation: exact live membership in the configured scope.
- GET /cloud/organisation/tasks: bounded redacted native dispatch summaries
  with membership rechecked inside the read transaction; operators see
  only their own assignments. Optional `after` and `limit` (1–100).
- The ifinsta-auth login/logout routes, health and sign-in assets remain available.

### Phase 7b: organisation controls over HTTP (preview)

These wire the store's group, entitlement, audit, usage and residency modules
into the managed router. Every route derives the actor from the verified
session and the tenant and department from the bound scope; a request cannot
name either, and unknown fields are refused. The store decides authority.
Reads need a live (not degraded) session. Writes also need a fresh sensitive
session for the same subject, the exact origin, `x-ifinsta-auth: 1` and a JSON
body of at most 4 KiB.

| Route | Who the store allows |
|---|---|
| GET `/cloud/organisation/groups` | a manager |
| POST `/cloud/organisation/groupAdmin` (`upsert`, `member`, `bind`, `unbind`) | a manager; bind and unbind only for this gateway's department |
| GET, POST `/cloud/organisation/entitlements` | a manager of this department |
| GET `/cloud/organisation/audit` | an auditor, only for departments they audit |
| POST `/cloud/organisation/auditExport` | an auditor; recorded in the export log (a POST because it writes) |
| GET `/cloud/organisation/auditControls` | exports, holds and erasure evidence, by role |
| POST `/cloud/organisation/holds` (`place`, `release`) | an auditor of the scope; release needs a different person |
| GET `/cloud/organisation/usage` | a manager or auditor, per department they hold that role in |
| GET, POST `/cloud/organisation/settings` | any member reads; an organisation admin sets region and retention |

The Organisation dashboard (served at `/` to a signed-in person; tabs appear per role) is a client of exactly these routes and adds no routes of its own. Amounts are micro-USD. The agent does not yet reserve against these limits, so
usage reports are empty until something calls the store's reservation API.
Regions are labels an operator attests, not verified geography.

**SCIM** is off unless `JANI_CLOUD_SCIM_TOKEN_SHA256` is set to the lowercase
hex SHA-256 of one bearer token (generate with
`printf '%s' "$TOKEN" | sha256sum`); the token itself is never stored. It needs
a managed scope. Routes under `/scim/v2`: `Groups` (POST, GET, PUT, PATCH,
DELETE), `Users` (POST, GET, PUT, PATCH, DELETE) and `ServiceProviderConfig`.
They use the bearer token only; a signed-in browser session does not open them.

- Set each user's SCIM `externalId` to the person's ifinsta subject. The SCIM
  `id` returned for a user is the principal reference for this gateway's exact
  issuer and client, and group `members[].value` must be those references.
- Creating or activating a user grants nothing. Roles come only from group
  bindings or offline enrolment. Deactivation (`active:false` or DELETE) is a
  permanent tombstone for the tenant and revokes every role.
- A group push that still lists a deactivated person is refused with 409
  `GROUP_MEMBER_OFFBOARDED`; remove them from the group in the directory.
- Only `externalId eq "<value>"` filters are supported, others list nothing.
  Bulk, sort, ETags and PATCH paths beyond members, displayName and `active`
  are refused.

Two more offline operator commands, run as root with the gateway stopped:

```sh
printf '%s' '{"region":"eu-west-1"}' | jani-cloud org-admin attest-region
printf '%s' '{"batch":1000}' | jani-cloud org-admin purge
```

`purge` deletes dispatch events older than the tenant's retention period,
skips anything under an active hold, and writes erasure evidence. Nothing runs
it on a schedule. The fleet scheduler is not reachable from this gateway.

An unenrolled, disabled, foreign-tenant or foreign-department principal has
no management access; the gateway does not infer membership from an email,
domain, browser-supplied scope or IdP role. Degraded sessions cannot read
management data. Unknown legacy paths are denied.

Offline administration: stop the gateway and use the same trusted deployment
environment as root. Provide a previously independently verified pairwise RP
subject through stdin. The command takes the instance lock before any
configuration or mutation. Examples (synthetic subjects only):

```sh
printf '%s' '{"subject":"fixture-subject","role":"operator"}' | jani-cloud org-admin enroll
printf '%s' '{"subject":"fixture-subject"}' | jani-cloud org-admin disable
printf '%s' '{"subject":"fixture-subject"}' | jani-cloud org-admin offboard
```

Roles are manager, supervisor, operator, reviewer and auditor.
The SQLite dispatch store is the only membership authority. Offboarding
atomically disables the tenant's memberships, revokes affected unclaimed
session intents and writes a durable tombstone preventing silent reenrollment.
It does not cancel already claimed intents or running work, terminate Accounts
sessions, or automatically synchronize multiple deployment databases.
This preview intentionally has no worker admission. Federation, SCIM,
live revocation delivery, organization-wide coordination across instances,
mission policies, budgets and signed dispatch integration are future gates.
Do not claim production readiness without Rust, browser, independent
containment and review evidence.
