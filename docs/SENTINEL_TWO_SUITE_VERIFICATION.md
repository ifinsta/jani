---
id: JANI-QA-001
title: "Sentinel two-suite verification and production acceptance catalogue"
status: superseded
owner: project
version: 1.0.0
last-reviewed: 2026-12-03
source:
  - tools/edge_telemetry_summary.py
tests:
  - tools/test_edge_telemetry_summary.py
  - tools/test_telemetry_retirement.py
---

# Historical Sentinel telemetry documentation

Jani main no longer builds, distributes or supports the independent JSMT/1 probe/gateway. Edge owns operational telemetry, IITF owns trust evidence. The previous full document and test suite remain accessible at the [immutable historical revision](https://github.com/ifinsta/jani/tree/efccf3fe55472171e9e9d4b47e6d79ac9d6d775e/docs/SENTINEL_TWO_SUITE_VERIFICATION.md). Existing deployments must be inventoried, drained, backed up and migrated under separate approval; do not uninstall live services or rewrite retained receipts. The native local reader and operational boundary are documented in [Edge observability](EDGE_OBSERVABILITY.md). The [security and service acceptance gates](SENTINEL_RELEASE_GATES.md) remain mandatory; source retirement is not production certification.
