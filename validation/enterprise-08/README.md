# Proposal 08 — R0/R1a evidence (local, fixture-level)

This folder is the raw evidence for the first increment of
[08_RELIABLE_ENTERPRISE_COMPLETION.md](../../docs/jani_enterprise_proposals/08_RELIABLE_ENTERPRISE_COMPLETION.md).
It is produced by the implementing agent and is **not** an independent
certification. Status per requirement lives in
[08_IMPLEMENTATION_TRACKER.md](../../docs/jani_enterprise_proposals/08_IMPLEMENTATION_TRACKER.md).

## Identity of what was tested

| Item | Value |
| --- | --- |
| Base commit | `45d41c6556c2df70b80b3439d4cb02cea970dbb9` (origin/main at test time) |
| Working tree | base plus **uncommitted** R1a changes; no commit was made |
| `Cargo.lock` sha256 | `7dd75b9be9adea9a7faa565cb96395b50e707576e7f9808fddf01f0c25e4693b` (unchanged from base) |
| Toolchain | rustc/cargo 1.95.0 (pinned), Python 3.13.18 |
| Host | Linux 6.18, 2 vCPU, cloud sandbox; no image digest (not a container build) |
| Dependency SHAs | none external; SIWI, Accounts and Authority were **not** used |
| Date | 2026-12-01 |

## Commands, exit status, duration

`summary.txt` holds the raw lines. Each run used `--locked`.

| Gate | Command | Exit | Result |
| --- | --- | --- | --- |
| fmt | `cargo fmt --all -- --check` | 0 | clean |
| architecture | `cargo run --locked -p jani-check` | 0 | passed |
| doccheck | `python3 tools/doccheck.py` | 0 | passed |
| clippy | `cargo clippy --locked --workspace --all-targets -- -D warnings` | 0 | clean |
| tests | `cargo test --locked --workspace --all-targets` | 0 | 721 passed, 0 failed, 1 ignored, 28 binaries, 182 s |
| claims | `cargo run --locked -p jani-claims -- strict` | **1** | register stale; see below |

Per-case results are in `test-cases.tsv` (722 rows: 721 `ok`, 1 ignored).
Python suites were run with the same per-file invocations CI uses: synthetic 44
(2 skipped), release catalog 7, OpenAI bridge 8, lab runner 10, registry 12,
science 9, protocol v2 12, execution 10, research 10, lineage 12, state backup
16 (1 skipped), banking 5, browser security 1 (headless Chromium), UI
screenshots 3. Running unittest discovery from inside `tools/` instead gave
93 tests and 2 import errors; that is an invocation artefact, not a CI path.

## Known gaps in this evidence

- `jani-claims strict` fails. It also fails on the unmodified upstream commit, so
  the stale register predates this work. It was **not** synced here because a
  sync would assert claims nobody has reviewed. It blocks any release profile.
- The one ignored test (`sidecar_bwrap_brokers_requests_inside_the_network_boundary`)
  needs a working Bubblewrap host. It was not exercised. Isolation is unverified.
- The GitHub Actions pre-job failure was **not** diagnosed: the workflow run
  annotations need repository access this session did not have. Windows suites,
  cloud check/unit tests and multi-host backup drills were not run.
- Every test is a local fixture. None touched SIWI, Accounts, Authority, a
  Postgres coordinator, a real signer/KMS or a live MCP service.
- Logs are cargo output only; no credentials were present or used.

## R1b local slice (single store)

`jani-store` `dispatch::admission` adds request admission, independent approval, withdrawal, a
readiness recheck and a transactional outbox, tested by 3 store tests and by step 5 of the server
end-to-end test. It is the single-store part of R1b only: no HTTP endpoint, no SIWI session, no
external entitlement, no signer and no cross-store consumer exist, so R1b is not complete.

## R1c local slice (core library)

`jani-core::mission_completion` is a versioned certificate and verifier, tested by 5 core tests and by
step 4b of the server end-to-end test. Its evidence digests are inputs, test keys sign it, and nothing
stores it or calls it from the runtime, so R1c is not complete.

## R1a negative-control sweep

`mission-template-sweep.json` is written by the test
`mission_template::tests::mutation_sweep_of_every_leaf_never_aliases_or_widens`.
It mutates every leaf of a canonical template (434 distinct cases, each with
precondition, mutation, expected and observed outcome): 429 refused, 4 accepted
as the same template spelled differently (equal parsed value and digest), 1
accepted as a different template with a different digest. No case produced a
template that aliases another digest or widens the restricted profile.
