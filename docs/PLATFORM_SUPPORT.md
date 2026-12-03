---
id: JANI-OPS-006
title: "Platform support and confinement"
status: implemented-partial
owner: backend/server
version: 1.1.0
last-reviewed: 2026-12-04
source:
  - backend/server/src/sandbox.rs
  - backend/server/src/sandbox/seatbelt.rs
  - backend/server/src/sandbox/appcontainer.rs
tests:
  - backend/server/tests/sandbox_confinement.rs
---

# Platform support and confinement

## Current platform boundaries
| Platform | `--sandbox` | Capability | Restriction |
| --- | --- | --- | --- |
| Linux | `bwrap`, `auto` | bubblewrap filesystem, network and process confinement | Needs bubblewrap and user namespaces (some distributions restrict them). Isolation-required actions refuse without it |
| macOS | `seatbelt`, `auto` | `sandbox-exec` profile: reads of system, toolchain and worktree; writes to approved scopes and a scratch directory; network off unless opened | No process-tree guarantee: a descendant can leave the process group, though it stays confined. Apple deprecates `sandbox-exec` and documents its profile language only partly |
| Windows | `appcontainer` (explicit only) | A new AppContainer per command: grants on the worktree and approved scopes, no network without `--sandbox-net host` (loopback included), Job Object for the process tree | Not chosen by `auto`. Tools installed for one user are unreadable unless you grant them to `ALL APPLICATION PACKAGES`. Only `.exe` and `.com` programs start directly |
| Windows | `windows-job`, `auto` | Job Object process tree limits | Not filesystem or network isolation; refused for isolation-required profiles |

Seatbelt and AppContainer are used only after a probe shows them refusing a read they should refuse on that host. There is no fallback from a requested sandbox to an unconfined run.

## What each confined command can reach
- Credential files in the worktree (such as `.env` and key files) and Jani's state directory are withheld.
- **Windows:** a rule that denies a container is not honoured, so before the grants Jani makes each credential file stop inheriting access, and restores its access list afterwards. If Jani is killed in between, those files stay non-inheriting; `icacls FILE /inheritance:e` restores them. A tree too large to search for credential files is refused.
- The model credential is not in a child's environment.

## Operator verification
- Run `jani sandbox doctor`, then try the host itself: `jani sandbox run --sandbox auto -- PROGRAM ARGS` (use `appcontainer` on Windows). Platform detection alone is insufficient.
- Confirm worktree read/write mounts, network namespace, process lifetime limits and absence of provider secrets in child environments.
- CI runs [one confinement test](../backend/server/tests/sandbox_confinement.rs) on hosted Linux, macOS and Windows runners. It checks reads, writes, withheld secrets and network refusal. It is not an escape audit, and it does not cover your toolchain or OS version.

## Forbidden descriptions
- Do not call Windows Job Objects a complete container sandbox. Do not claim platform parity, portable seccomp or destination-level network allowlist.
## Release gates
- Independent escape/hostile build tests, process-tree cancellation, platform-specific failure refusal and accurate confinement receipts.

## Maintenance
Review exact source and tests before asserting support for a platform or operation. Missing evidence blocks readiness.
