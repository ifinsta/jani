---
id: JANI-NAT-009
title: "Workspace metadata"
status: implemented-partial
owner: backend/native
version: 1.0.0
last-reviewed: 2026-10-25
source:
  - backend/native/src/repo.rs
  - backend/native/src/capability.rs
  - backend/native/src/lib.rs
tests:
  - backend/server/tests/native_tools.rs
---

# Workspace metadata

## Supported operations
status, snapshot, rollback, capabilities, fingerprint PATH

## Effect and authority
All native operations are task/tenant scoped and audited by the existing Rust policy bridge or model broker; outputs cannot grant additional rights.

## Behavior, caveats and faults
- status compares indexed content hashes against actual repository content and reports drift.
- snapshot records workspace metadata state; it does not create an independently verified source backup or atomic external rollback point.
- capabilities returns advisory versioned operation metadata, not an authorization grant.
- fingerprint observes a bounded relative repository file, returning only a digest and byte count; the same repository-read policy and path protections apply. It does not verify task completion.
- rollback deliberately refuses; source restoration requires a separately governed workspace operation, approval and verified backup.
- Never use a metadata snapshot to overwrite authorized developer edits or undo an irreversible external effect.
- Paths remain subject to protected components, symlink rules and the governing broker when a real file effect is requested.
- Fault cases: concurrent edit, missing file, path traversal, untracked file, stale index, denied rollback and changed policy.

## Acceptance
Exercise each fault against a real disposable Jani process and collect independent observed outcomes. Pure scenario generation never counts as passed testing.
