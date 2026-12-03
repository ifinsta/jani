# Phase 12 — ifincyber verification checkpoint

**Verdict: BLOCK.** Native tests passed; no independent release clearance exists.

## Scope and provenance

- Source reviewed and initially tested: `b7297262ee7b5597cbf8bbdbfea9b0e25d2722d9` (main).
- Native formatting and lint correction, retested: `0110b971c614f2b8cf663ea3386126946d7f32ac` (tree `d42e628fd8133f089169212045382ef10fbfe234`). Clean checkout. This report is a documentation-only subsequent commit.
- ifincyber skill and assurance source: `3bef2ce5fba0a353cbaa030f9aff6add8a7d0809`. Six assurance, auditor, collector, package-init and assurance-test files were transferred using the authorized GitHub connector; each Git blob hash was checked before execution. No full ifincyber checkout.
- Disposable Runpod Secure Cloud CPU pod (4 vCPU, 8 GB, rust:bookworm; no requested public ports). Rust 1.95.0, Python 3.11.2, OpenSSL 3.0.22. Pod stopped after verification. No production endpoints, real accounts, real financial operations or external service probes.
- Debug artifact on corrected source: SHA-256 `8163c2cac8e44153836f4de4a9df2b13149780aa97497556631c1cba0e62cd9c`. Not a released image, protected-builder attestation or retained artifact.

## Observed test commands and results

| Command / scope | Result |
| --- | --- |
| `cargo check --locked --workspace --all-targets` (initial source) | Passed |
| `cargo test --locked --workspace --all-targets` (initial source) | 618 passed, 0 failed, 1 ignored, 28 result groups |
| `python3 -m unittest discover -s tools -p 'test_lab*.py' -v` (initial source) | 75 passed |
| `PYTHONPATH=src python -m unittest discover -s tests -p 'test_assurance*.py' -v` (ifincyber subset, cryptography 42–46 dependency range) | 20 passed |
| `cargo fmt --all -- --check` and strict Clippy (initial source) | Failed formatting and collapsible_match lint |
| `cargo fmt --all -- --check` and `cargo clippy --locked --workspace --all-targets -- -D warnings` (corrected source) | Passed; no lint suppression |
| `cargo test --locked --workspace --all-targets` (corrected source) | 618 passed, 0 failed, 1 ignored, 28 result groups |

The ignored test is `plugins::tests::sidecar_bwrap_brokers_requests_inside_the_network_boundary`, requiring a working Linux Bubblewrap backend. The cloud gateway is a separate Cargo workspace and requires the private sibling SIWI repository; these native workspace results do not compile or certify that gateway. Accounts/browser, Hivewire live integration and distributed tests are not established by these runs. No full ifincyber suite was run.

Observed log SHA-256 identifiers (raw logs were not retained after the disposable pod was stopped; these are not independently inspectable attestations):

- initial cargo check: `463ee2b94e06be7658b4476e3d5416ea7e7b148281e3527b33e97d105197ac4f`
- initial Rust tests: `7205bf0f803b64586809cdc1ad84237bc9e22bca16cdb869d5b6d3c277f93caf`
- Python Lab tests: `d809fa76174729399b378fdf896c4c6712fa8b5a0cdaac52d27de75c5f5bca25`
- ifincyber assurance tests: `5df98734106fb6266845ccbb96e545985fcad0cd92e0bb0d8e8bc1e14d38cd76`
- corrected strict Clippy: `75b335c379b6f17afe0eaeca53029111001fa4985ca4e0a5db781d8a91dc36ae`
- corrected Rust tests: `92212126258e182d4e21139f041845d6654cd3b4b6d58df391720e5d6edbedf7`

## Adversarial inventory

Earlier symbolic intake and approval case models contain 1,000 distinct rows each, seed 42. The archive digest is `ca183716b1f9aacd554eb916c2d1b3927008327e276702903128fb9b29ea77f8`. The intake and approval file digests were rechecked, matching the original summary. Reported pairwise model coverage is 251/251 and 295/295 respectively. These models target the earlier gateway review revision `23b51fe467a623875d634e177c6dec11460ef8fb`; their semantics must be mapped to the new receipt-only and managed-mode routes before execution. 2,000 generated, 0 executed against the gateway, 0 observed runtime failures (no denominator for a failure rate). No higher-order interaction or mutation adequacy claim. Archive is not checked into this repository.

## Assurance decision

The real ifincyber `assurance.decide` was invoked on the corrected debug artifact digest with no DSSE envelope, trusted signer, independently observed image digest or evidence directory. Observed result:

```json
{"errors":["invalid DSSE envelope"],"promotion_authorized":false,"signer":null,"status":"BLOCK"}
```

This is a missing-evidence negative control, not a signed release review. No synthetic approval bundle was substituted for actual Jani evidence.

## Required remaining evidence and owners

| Property | Verdict | Required evidence / owner |
| --- | --- | --- |
| Native build and regression behavior | Tested within observed local suite | Protected build and retained logs / Jani maintainers |
| Hosted ingress → SIWI → scope → workspace/approval/intake → native authority | UNPROVEN | Pinned SIWI and Accounts integration; route/runtime inventory; browser and adversarial cases / Jani, SIWI, Accounts |
| OS, network, process tree and emergency containment | UNPROVEN | Actual isolated Bubblewrap/cgroup fault tests and worker acknowledgements / Jani infrastructure |
| External MCP/Hivewire authorization and revocation | UNPROVEN | Independently scoped source-side grants, traces, concurrency and reconciliation / Jani and integration maintainers |
| Actual independent outcome verification and recursive candidate evaluation | UNPROVEN | Independently held acceptance baselines, artifact evidence, attested evaluator and isolated live trials / independent reviewers |
| Distributed queue and failover | UNPROVEN | Multi-host fencing, replication and recovery fault evidence / Jani infrastructure |
| Artifact provenance and live public inventory | UNPROVEN | Protected builder SBOM, source/build/image/running digest reconciliation, signed collectors and traces / independent assurance |
| Scoped release clearance | BLOCK | Seven ifincyber evidence files (artifact.bin, sbom.spdx.json, plan.json, results.jsonl, inventory.json, graph.json, mutations.json), pinned policy, protected verifier key, current DSSE envelope and independently reviewed mutation outcomes / ifincyber and release authority |

No deployment authorization, production certification, or independently signed review is claimed. All previous phase findings remain subject to their specific runtime evidence gates.
