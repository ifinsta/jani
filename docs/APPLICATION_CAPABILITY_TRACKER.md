# Jani — 120 application capability tracker

> Long-term vision register · Initial baseline: 2026-12-03 · Status: proposed
>
> This document tracks prospective applications of Jani, not claims of current implementation, production readiness or certification.

## Purpose and scope

Track the 120 use cases from the Rust + Go end-state vision until each is independently demonstrated. Jani's Rust execution broker, authority checks, sandboxing, audit and budgets remain the trusted boundary; a proposed Go control plane may coordinate work but cannot widen execution authority. Sentinel, Mirror, Lab, independent verification and provider integrations are enabling capabilities, not assumptions of readiness.

This is a capability register, complementary to [ROADMAP.md](ROADMAP.md), [PRODUCT_EXECUTION_PROGRAM.md](PRODUCT_EXECUTION_PROGRAM.md), [PROJECT_CONTRACT.md](PROJECT_CONTRACT.md), [ARCHITECTURE.md](ARCHITECTURE.md), [RELEASE_ACCEPTANCE.md](RELEASE_ACCEPTANCE.md) and [VALIDATION.md](../VALIDATION.md). If a capability conflicts with the project contract, update the contract through an explicit reviewed decision before implementation.

## Visual overview — proposed end state

These illustrations describe the intended architecture and capability landscape, not current implementation or production certification. The checklist and evidence register remain the source of truth.

![Jani application landscape: 120 applications across twelve domains](images/jani-application-landscape.svg)

### End-state architecture

```mermaid
flowchart TB
    A["Human and enterprise objectives"] --> B["Intelligence: interpret and decompose"]
    B --> C["Go control plane — proposed: schedule, dispatch, lease and recover"]
    C --> D["Rust execution plane: broker, policy, identity, sandbox, budget"]
    D --> E["Local worktree"]
    D --> F["Cloud and Kubernetes"]
    D --> G["GPU and RunPod"]
    D --> H["Authorised edge workers"]
    E --> I["Independent verification"]
    F --> I
    G --> I
    H --> I
    I --> J{"Acceptance and approvals satisfied?"}
    J -->|Yes| K["Verified deliverable and evidence"]
    J -->|No| L["Remediate, escalate or stop"]
    L --> C
    D --> M["Audit journal"]
    M --> I
    N["Sentinel telemetry"] --> C
    I --> O["Mirror and Lab: advisory improvements"]
    O --> P["Separate review and approval"]
```

Go requests work; Rust retains final execution authority. The independent verifier must not simply trust the worker's self-reported results. Mirror and Lab cannot approve or promote their own changes.

### Distributed agent collaboration

```mermaid
flowchart TB
    A["Approved work contract"] --> B["Go coordinator — proposed"]
    B --> C["Rust coding worker"]
    B --> D["Rust test worker"]
    B --> E["Rust security worker"]
    C --> F["Immutable change and artifacts"]
    D --> G["Test receipts"]
    E --> H["Security findings"]
    F --> I["Independent reviewer and verifier"]
    G --> I
    H --> I
    I --> J{"Release gate"}
    J -->|Pass| K["Authorised release"]
    J -->|Fail| L["Blocked or remediation task"]
    L --> B
```

Workers receive separately scoped contracts. Coordination cannot widen permissions or grant release authority.

### Proposed product ecosystem

Illustrative product groupings, not separate repositories, commitments or currently available products. A use case can span multiple groups.

```mermaid
flowchart TB
    J["Jani platform"]
    J --> A["Engineering"]
    J --> B["Infrastructure"]
    J --> C["Trust and operations"]
    J --> D["Data and integration"]
    A --> A1["Jani Code"]
    A --> A2["Jani Factory"]
    A --> A3["Jani Lab"]
    B --> B1["Jani Cloud"]
    B --> B2["Jani Compute"]
    B --> B3["Jani Edge"]
    C --> C1["Jani Sentinel"]
    C --> C2["Jani Verify"]
    C --> C3["Jani Enterprise"]
    C --> C4["Jani Fleet"]
    D --> D1["Jani Data"]
    D --> D2["Jani Connect"]
```

### Capability progression and dependency gates

```mermaid
flowchart LR
    G0["G0: Trusted local execution"] --> G1["G1: Recovery and verification"]
    G1 --> G2["G2: Distributed Go coordination"]
    G2 --> G3["G3: Managed cloud and identity"]
    G3 --> G4["G4: Domain integrations and validation"]
```

Conceptual evolution: intelligent coding agent → autonomous engineering platform → digital operations platform → enterprise intelligence platform → governed digital workforce. These are maturity aspirations, not dates or promises.

### Achievement lifecycle

```mermaid
stateDiagram-v2
    [*] --> UNASSESSED
    UNASSESSED --> PLANNED
    PLANNED --> IN_PROGRESS
    IN_PROGRESS --> IMPLEMENTED
    IMPLEMENTED --> VERIFIED
    VERIFIED --> ACHIEVED
    IN_PROGRESS --> BLOCKED
    IMPLEMENTED --> BLOCKED
    VERIFIED --> BLOCKED
    BLOCKED --> PLANNED
    ACHIEVED --> REGRESSED
    REGRESSED --> IN_PROGRESS
```

Only ACHIEVED counts towards the 120-item completion total. Regressions reopen the checkbox and retain prior evidence.

## Progress baseline

| Domain | Total | Achieved at baseline |
|---|---:|---:|
| Software engineering | 10 | 0 |
| DevOps and cloud infrastructure | 10 | 0 |
| Cybersecurity | 10 | 0 |
| Quality assurance and verification | 10 | 0 |
| Enterprise governance and compliance | 10 | 0 |
| Artificial intelligence and machine learning | 10 | 0 |
| Data engineering and analytics | 10 | 0 |
| Business automation | 10 | 0 |
| Scientific research and development | 10 | 0 |
| Edge computing, IoT and industrial systems | 10 | 0 |
| IT operations and autonomous system maintenance | 10 | 0 |
| System modernisation and ecosystem development | 10 | 0 |
| **Total** | **120** | **0** |

**Baseline:** 120 unassessed; 0 recorded as achieved (0%). This does not mean no supporting functionality exists. Existing implementation must be mapped to evidence before status changes. Update the summary in the same commit as checklist changes. Completion = checked items / 120 × 100%.

## Tracking rules

Use one stable ID per application; never renumber or recycle IDs. Change the inline status as work progresses:

| Status | Meaning |
|---|---|
| UNASSESSED | Existing capability and evidence not yet reviewed |
| PLANNED | Scope, owner, dependencies, acceptance targets and issue recorded |
| IN_PROGRESS | Implementation underway |
| IMPLEMENTED | Implementation exists; independent verification outstanding |
| VERIFIED | Independent acceptance passed in a representative controlled environment; release/operational gates outstanding |
| ACHIEVED | Acceptance, required operational/security gates and approval completed; evidence recorded |
| BLOCKED | Dependency, authority, integration or verification gap prevents progress |
| REGRESSED | Previously achieved capability no longer meets acceptance; reopen checkbox |

Only mark a checkbox when status is ACHIEVED. A demo, AI-generated review, passing unit tests alone, or synthetic evidence alone cannot establish achievement. Use cases may share components but must each have their own acceptance evidence.

For each active item, create or link a GitHub issue titled with its ID. Record owner, dependencies, baseline, measurable acceptance thresholds, target environment, risk/approval boundaries, commit SHA, test run and independent evidence. Use the evidence register below. Do not invent deadlines, owners, thresholds or production claims. Thresholds must be agreed before verification.

## Proposed enabling sequence (not a committed delivery schedule)

| Gate | Enabling capability |
|---|---|
| G0 | Trusted local Rust execution, policy, budgets, audit, fail-closed platform boundaries |
| G1 | Durable recovery, task leases/fencing, versioned cross-language contracts, independent verifier |
| G2 | Proposed Go scheduler, worker registry, task dispatch and multi-agent coordination; no bypass of Rust authority |
| G3 | Managed identity, tenant isolation, secrets, cloud/RunPod/Kubernetes integrations, observability, disaster recovery |
| G4 | Domain adapters, representative acceptance environments, operational safety and qualified review where required |

Prioritise local engineering and verification first, then distributed execution, followed by specialised domain integrations. Gates can overlap when dependencies permit; the existing engineering roadmap remains authoritative.

## Common definition of done

- [ ] Scope, operator authority, risk level, data permissions and acceptance thresholds documented.
- [ ] Implementation and versioned interfaces reviewed; relevant unit, integration, end-to-end and negative tests pass.
- [ ] Independent verifier reproduces the outcome from immutable inputs, recording environment, commit and evidence.
- [ ] Security, tenant isolation, budget limits, cancellation, failure recovery and rollback verified where applicable.
- [ ] Representative deployment verification completed, including RunPod if it is an applicable available target; absence recorded, never substituted by an unsupported claim.
- [ ] Human or qualified approval obtained where required; regulated or safety-critical use cases need domain-specific validation beyond software tests.
- [ ] Evidence linked, documentation updated, and status/checkbox/summary reconciled.

---

## 1. Software engineering

- [ ] **JANI-UC-001 — Autonomous software development** — `UNASSESSED`
  - Acceptance: Deliver a working application from an approved specification; independent acceptance tests pass.
- [ ] **JANI-UC-002 — Feature implementation** — `UNASSESSED`
  - Acceptance: Implement a scoped feature in an existing repository; acceptance and regression tests pass.
- [ ] **JANI-UC-003 — Automated bug fixing** — `UNASSESSED`
  - Acceptance: Reproduce a defect, apply a fix and show the reproducer passes without regressions.
- [ ] **JANI-UC-004 — Code refactoring** — `UNASSESSED`
  - Acceptance: Restructure code while preserving observable behaviour; contract and regression tests pass.
- [ ] **JANI-UC-005 — Technical debt elimination** — `UNASSESSED`
  - Acceptance: Prioritise documented debt, remediate an item and verify the targeted maintainability improvement.
- [ ] **JANI-UC-006 — Automated code review** — `UNASSESSED`
  - Acceptance: Produce actionable findings on a change; validate findings against seeded defects and false-positive criteria.
- [ ] **JANI-UC-007 — API development** — `UNASSESSED`
  - Acceptance: Deliver a versioned API with contract, authentication and integration tests.
- [ ] **JANI-UC-008 — Cross-repository engineering** — `UNASSESSED`
  - Acceptance: Coordinate dependent changes in two or more repositories; integrated builds and rollback plan verified.
- [ ] **JANI-UC-009 — Software documentation** — `UNASSESSED`
  - Acceptance: Generate or update docs from implementation; examples and documented commands verified.
- [ ] **JANI-UC-010 — Legacy code comprehension** — `UNASSESSED`
  - Acceptance: Produce an architecture and dependency map checked against source and runtime evidence.

## 2. DevOps and cloud infrastructure

- [ ] **JANI-UC-011 — CI/CD engineering** — `UNASSESSED`
  - Acceptance: Build or repair a pipeline; demonstrate reproducible build, test and deployment gates.
- [ ] **JANI-UC-012 — Kubernetes management** — `UNASSESSED`
  - Acceptance: Reconcile authorised cluster resources; verify health and least-privilege denial tests.
- [ ] **JANI-UC-013 — Infrastructure as code** — `UNASSESSED`
  - Acceptance: Generate and validate infrastructure definitions; approved plan, apply and teardown verified in a sandbox.
- [ ] **JANI-UC-014 — RunPod orchestration** — `UNASSESSED`
  - Acceptance: Provision an authorised GPU worker, run a workload, collect receipts and release resources within budget.
- [ ] **JANI-UC-015 — Cloud cost optimisation** — `UNASSESSED`
  - Acceptance: Measure baseline cost, validate a proposed saving and preserve agreed service objectives.
- [ ] **JANI-UC-016 — Deployment automation** — `UNASSESSED`
  - Acceptance: Execute a staged release with health gates, approval records and deployment evidence.
- [ ] **JANI-UC-017 — Automated rollback** — `UNASSESSED`
  - Acceptance: Inject a release failure and restore an approved stable version without unsafe data loss.
- [ ] **JANI-UC-018 — Disaster recovery** — `UNASSESSED`
  - Acceptance: Restore from a backup and demonstrate agreed recovery time and recovery point objectives.
- [ ] **JANI-UC-019 — Multi-cloud orchestration** — `UNASSESSED`
  - Acceptance: Dispatch a compatible workload to two authorised providers and verify equivalent outcomes.
- [ ] **JANI-UC-020 — Environment provisioning** — `UNASSESSED`
  - Acceptance: Recreate a development or staging environment from versioned definitions; smoke tests pass.

## 3. Cybersecurity

- [ ] **JANI-UC-021 — Vulnerability remediation** — `UNASSESSED`
  - Acceptance: Confirm a vulnerability in an authorised asset, apply a fix and verify remediation and regressions.
- [ ] **JANI-UC-022 — Defensive security testing** — `UNASSESSED`
  - Acceptance: Run scoped security tests in an authorised environment; document findings, coverage and safe boundaries.
- [ ] **JANI-UC-023 — Security incident response** — `UNASSESSED`
  - Acceptance: Use a simulated incident to demonstrate detection, approved containment and recovery evidence.
- [ ] **JANI-UC-024 — Threat detection** — `UNASSESSED`
  - Acceptance: Detect labelled suspicious telemetry and measure detection quality against agreed criteria.
- [ ] **JANI-UC-025 — Dependency security** — `UNASSESSED`
  - Acceptance: Identify a vulnerable package, validate an upgrade and produce dependency scan evidence.
- [ ] **JANI-UC-026 — Secrets management** — `UNASSESSED`
  - Acceptance: Detect seeded exposed credentials and complete an authorised rotation without leaking secret values.
- [ ] **JANI-UC-027 — Security configuration auditing** — `UNASSESSED`
  - Acceptance: Compare configurations against approved baselines and verify identified deviations.
- [ ] **JANI-UC-028 — Software supply-chain protection** — `UNASSESSED`
  - Acceptance: Validate build provenance, dependency integrity and signatures; reject tampered artifacts.
- [ ] **JANI-UC-029 — Digital forensics** — `UNASSESSED`
  - Acceptance: Collect authorised evidence with integrity hashes, timestamps and documented chain of custody.
- [ ] **JANI-UC-030 — Security policy enforcement** — `UNASSESSED`
  - Acceptance: Demonstrate allowed operations succeed and prohibited actions fail closed with audit records.

## 4. Quality assurance and verification

- [ ] **JANI-UC-031 — Automated test generation** — `UNASSESSED`
  - Acceptance: Generate tests that detect seeded defects and satisfy agreed coverage or mutation criteria.
- [ ] **JANI-UC-032 — Regression testing** — `UNASSESSED`
  - Acceptance: Detect a deliberately reintroduced defect in a reproducible regression suite.
- [ ] **JANI-UC-033 — End-to-end testing** — `UNASSESSED`
  - Acceptance: Exercise critical user journeys in an isolated deployment and retain test artifacts.
- [ ] **JANI-UC-034 — Performance testing** — `UNASSESSED`
  - Acceptance: Measure repeatable latency, throughput and resource usage against agreed thresholds.
- [ ] **JANI-UC-035 — Load testing** — `UNASSESSED`
  - Acceptance: Run controlled demand tests and document saturation points and service-level compliance.
- [ ] **JANI-UC-036 — Chaos engineering** — `UNASSESSED`
  - Acceptance: Inject approved failures in a controlled environment and verify recovery and blast-radius limits.
- [ ] **JANI-UC-037 — Accessibility testing** — `UNASSESSED`
  - Acceptance: Find and remediate representative accessibility issues; verify against the agreed standard and human checks.
- [ ] **JANI-UC-038 — Cross-platform verification** — `UNASSESSED`
  - Acceptance: Run the same acceptance suite across the declared operating system and architecture matrix.
- [ ] **JANI-UC-039 — Independent engineering verification** — `UNASSESSED`
  - Acceptance: A separately authorised verifier reproduces tests from immutable inputs and signs evidence.
- [ ] **JANI-UC-040 — Release certification support** — `UNASSESSED`
  - Acceptance: Produce a complete evidence package and independent approval record; do not claim external certification.

## 5. Enterprise governance and compliance

- [ ] **JANI-UC-041 — Engineering audit trails** — `UNASSESSED`
  - Acceptance: Record attributable engineering actions and detect journal tampering or missing evidence.
- [ ] **JANI-UC-042 — Regulatory compliance support** — `UNASSESSED`
  - Acceptance: Map agreed controls to traceable evidence and obtain qualified review of gaps.
- [ ] **JANI-UC-043 — Change management** — `UNASSESSED`
  - Acceptance: Enforce change approval, separation of duties and rollback evidence for sensitive changes.
- [ ] **JANI-UC-044 — Data sovereignty** — `UNASSESSED`
  - Acceptance: Demonstrate policy-compliant routing and rejection of prohibited data destinations.
- [ ] **JANI-UC-045 — Access governance** — `UNASSESSED`
  - Acceptance: Verify tenant and role boundaries through positive and negative authorisation tests.
- [ ] **JANI-UC-046 — Engineering budget control** — `UNASSESSED`
  - Acceptance: Enforce task spending and resource ceilings; reconcile records against provider usage.
- [ ] **JANI-UC-047 — Risk assessment** — `UNASSESSED`
  - Acceptance: Produce evidence-backed risk assessments for proposed changes and validate escalation rules.
- [ ] **JANI-UC-048 — Enterprise policy enforcement** — `UNASSESSED`
  - Acceptance: Apply versioned organisation policies consistently across workers; reject unauthorised actions.
- [ ] **JANI-UC-049 — Audit preparation** — `UNASSESSED`
  - Acceptance: Export a traceable evidence package with control mappings and missing-evidence disclosures.
- [ ] **JANI-UC-050 — Vendor software assessment** — `UNASSESSED`
  - Acceptance: Assess an approved third-party component against defined security and operational criteria.

## 6. Artificial intelligence and machine learning

- [ ] **JANI-UC-051 — AI model training orchestration** — `UNASSESSED`
  - Acceptance: Schedule reproducible training jobs across authorised GPU resources and record checkpoints and cost.
- [ ] **JANI-UC-052 — Model fine-tuning** — `UNASSESSED`
  - Acceptance: Run a versioned fine-tuning job with approved data and evaluate against a baseline.
- [ ] **JANI-UC-053 — Model evaluation** — `UNASSESSED`
  - Acceptance: Compare models on a held-out evaluation suite with reproducible metrics and limitations.
- [ ] **JANI-UC-054 — AI inference optimisation** — `UNASSESSED`
  - Acceptance: Benchmark serving improvements while preserving agreed quality, reliability and cost constraints.
- [ ] **JANI-UC-055 — Synthetic data generation** — `UNASSESSED`
  - Acceptance: Produce synthetic data with documented provenance, quality and privacy validation.
- [ ] **JANI-UC-056 — AI agent development** — `UNASSESSED`
  - Acceptance: Deliver a specialised agent with scoped tools, acceptance tests and policy-denial tests.
- [ ] **JANI-UC-057 — Multi-model orchestration** — `UNASSESSED`
  - Acceptance: Route tasks by quality, cost and capability constraints; verify fallback and budget behaviour.
- [ ] **JANI-UC-058 — AI safety evaluation** — `UNASSESSED`
  - Acceptance: Run a defined safety evaluation suite and document failures, limitations and remediation.
- [ ] **JANI-UC-059 — Model deployment** — `UNASSESSED`
  - Acceptance: Deploy a versioned model endpoint with health, evaluation, access and rollback gates.
- [ ] **JANI-UC-060 — Controlled self-improvement** — `UNASSESSED`
  - Acceptance: Generate a proposal, independently test it and require external approval before promotion.

## 7. Data engineering and analytics

- [ ] **JANI-UC-061 — Data pipeline engineering** — `UNASSESSED`
  - Acceptance: Deliver a reproducible ETL or ELT pipeline with reconciliation and failure-recovery tests.
- [ ] **JANI-UC-062 — Database optimisation** — `UNASSESSED`
  - Acceptance: Demonstrate query or resource improvements on representative data without correctness regressions.
- [ ] **JANI-UC-063 — Data quality management** — `UNASSESSED`
  - Acceptance: Detect and remediate seeded data defects; report completeness and reconciliation metrics.
- [ ] **JANI-UC-064 — Database migration** — `UNASSESSED`
  - Acceptance: Migrate an approved dataset or schema with reconciliation, compatibility and rollback evidence.
- [ ] **JANI-UC-065 — Data warehouse management** — `UNASSESSED`
  - Acceptance: Deploy or maintain analytical models with freshness, correctness and access tests.
- [ ] **JANI-UC-066 — Real-time data processing** — `UNASSESSED`
  - Acceptance: Process an event stream with agreed latency, ordering and duplicate-handling guarantees.
- [ ] **JANI-UC-067 — Automated reporting** — `UNASSESSED`
  - Acceptance: Generate a scheduled report from verified sources with reproducible calculations and delivery evidence.
- [ ] **JANI-UC-068 — Data lineage tracking** — `UNASSESSED`
  - Acceptance: Trace representative records through source, transformation and output with versioned lineage.
- [ ] **JANI-UC-069 — Privacy engineering** — `UNASSESSED`
  - Acceptance: Detect protected data and verify approved masking, retention and access controls.
- [ ] **JANI-UC-070 — Data anomaly detection** — `UNASSESSED`
  - Acceptance: Identify labelled anomalous data and evaluate detection accuracy and false alerts.

## 8. Business automation

- [ ] **JANI-UC-071 — Business process automation** — `UNASSESSED`
  - Acceptance: Automate an approved workflow with exception handling, audit and human approval gates.
- [ ] **JANI-UC-072 — ERP integration** — `UNASSESSED`
  - Acceptance: Exchange authorised records with an ERP; verify mappings, reconciliation and retry safety.
- [ ] **JANI-UC-073 — Financial reconciliation** — `UNASSESSED`
  - Acceptance: Match test transaction records, surface discrepancies and obtain human sign-off without moving funds.
- [ ] **JANI-UC-074 — Document processing** — `UNASSESSED`
  - Acceptance: Extract and route representative documents with accuracy, privacy and exception-handling tests.
- [ ] **JANI-UC-075 — Customer support automation** — `UNASSESSED`
  - Acceptance: Resolve or escalate representative technical cases with approved access and measured quality.
- [ ] **JANI-UC-076 — Workflow optimisation** — `UNASSESSED`
  - Acceptance: Measure a workflow baseline and demonstrate a validated improvement without removing necessary controls.
- [ ] **JANI-UC-077 — Procurement system integration** — `UNASSESSED`
  - Acceptance: Connect approved procurement and inventory APIs; verify data consistency and approval boundaries.
- [ ] **JANI-UC-078 — Internal tool development** — `UNASSESSED`
  - Acceptance: Deliver an internal application meeting department acceptance, access and usability requirements.
- [ ] **JANI-UC-079 — Digital transformation** — `UNASSESSED`
  - Acceptance: Replace a defined manual process with a tested digital workflow and measured adoption or outcome.
- [ ] **JANI-UC-080 — Autonomous technical project management** — `UNASSESSED`
  - Acceptance: Decompose an approved objective, schedule dependent tasks and independently verify deliverables.

## 9. Scientific research and development

- [ ] **JANI-UC-081 — Computational research** — `UNASSESSED`
  - Acceptance: Execute a versioned computational experiment and reproduce results from recorded inputs.
- [ ] **JANI-UC-082 — Mathematical modelling** — `UNASSESSED`
  - Acceptance: Implement a model and validate results against known analytical or reference cases.
- [ ] **JANI-UC-083 — Engineering simulation** — `UNASSESSED`
  - Acceptance: Run an authorised simulation and verify outputs against a reference or validated benchmark.
- [ ] **JANI-UC-084 — Research reproducibility** — `UNASSESSED`
  - Acceptance: Reproduce a published computational result within agreed tolerances and document deviations.
- [ ] **JANI-UC-085 — Algorithm discovery support** — `UNASSESSED`
  - Acceptance: Compare candidate algorithms against a baseline using reproducible correctness and performance tests.
- [ ] **JANI-UC-086 — Experimental optimisation** — `UNASSESSED`
  - Acceptance: Compare approved experimental settings using a predefined protocol and objective metric.
- [ ] **JANI-UC-087 — High-performance computing** — `UNASSESSED`
  - Acceptance: Distribute a benchmark workload across compute nodes and verify results and resource accounting.
- [ ] **JANI-UC-088 — Research data analysis** — `UNASSESSED`
  - Acceptance: Analyse an approved dataset with traceable methods, uncertainty and reproducible results.
- [ ] **JANI-UC-089 — Scientific software development** — `UNASSESSED`
  - Acceptance: Deliver a research tool with numerical validation, documentation and tests.
- [ ] **JANI-UC-090 — Hypothesis testing** — `UNASSESSED`
  - Acceptance: Execute a prespecified analysis or experiment and report results, uncertainty and limitations.

## 10. Edge computing, IoT and industrial systems

- [ ] **JANI-UC-091 — IoT fleet management** — `UNASSESSED`
  - Acceptance: Register authorised test devices, observe health and verify lifecycle and access controls.
- [ ] **JANI-UC-092 — Edge application deployment** — `UNASSESSED`
  - Acceptance: Deploy a signed workload to approved edge devices and verify health and rollback.
- [ ] **JANI-UC-093 — Firmware engineering** — `UNASSESSED`
  - Acceptance: Build and test firmware on a simulator or authorised test hardware with recovery evidence.
- [ ] **JANI-UC-094 — Industrial telemetry analysis** — `UNASSESSED`
  - Acceptance: Process representative equipment telemetry and validate measurements and alert rules.
- [ ] **JANI-UC-095 — Predictive maintenance** — `UNASSESSED`
  - Acceptance: Evaluate failure predictions on labelled historical or simulated data and report error rates.
- [ ] **JANI-UC-096 — Smart building management** — `UNASSESSED`
  - Acceptance: Validate monitoring and approved optimisation in a simulator or controlled pilot with manual override.
- [ ] **JANI-UC-097 — Telecommunications infrastructure** — `UNASSESSED`
  - Acceptance: Diagnose and remediate an authorised network-service fault in a controlled environment.
- [ ] **JANI-UC-098 — Energy infrastructure monitoring** — `UNASSESSED`
  - Acceptance: Validate energy telemetry ingestion, measurements and alerts without autonomous critical switching.
- [ ] **JANI-UC-099 — Remote equipment diagnostics** — `UNASSESSED`
  - Acceptance: Diagnose a representative remote-device fault using authorised telemetry and verified evidence.
- [ ] **JANI-UC-100 — Robotics software engineering** — `UNASSESSED`
  - Acceptance: Validate robot software in simulation and controlled hardware tests with safety interlocks and human approval.

## 11. IT operations and autonomous system maintenance

- [ ] **JANI-UC-101 — Self-healing applications** — `UNASSESSED`
  - Acceptance: Inject a known service fault and verify preapproved recovery, escalation and audit evidence.
- [ ] **JANI-UC-102 — Server fleet management** — `UNASSESSED`
  - Acceptance: Coordinate authorised maintenance across a test fleet with inventory and health verification.
- [ ] **JANI-UC-103 — Automated patch management** — `UNASSESSED`
  - Acceptance: Validate a patch, stage deployment and demonstrate rollback and compliance evidence.
- [ ] **JANI-UC-104 — Log intelligence** — `UNASSESSED`
  - Acceptance: Correlate representative distributed logs and validate trace or incident linkage.
- [ ] **JANI-UC-105 — Root cause analysis** — `UNASSESSED`
  - Acceptance: Diagnose a seeded failure and substantiate the cause through independent reproduction or evidence.
- [ ] **JANI-UC-106 — Service availability monitoring** — `UNASSESSED`
  - Acceptance: Measure service health and detect injected outages within an agreed detection objective.
- [ ] **JANI-UC-107 — Capacity planning** — `UNASSESSED`
  - Acceptance: Forecast resource requirements and validate forecast error against held-out usage.
- [ ] **JANI-UC-108 — Network troubleshooting** — `UNASSESSED`
  - Acceptance: Diagnose an authorised connectivity fault and verify restored service.
- [ ] **JANI-UC-109 — Configuration drift management** — `UNASSESSED`
  - Acceptance: Detect seeded drift and apply an approved correction with state and rollback verification.
- [ ] **JANI-UC-110 — Autonomous operations centre** — `UNASSESSED`
  - Acceptance: Demonstrate coordinated detection, triage, authorised response and incident closure in a controlled exercise.

## 12. System modernisation and ecosystem development

- [ ] **JANI-UC-111 — Programming language migration** — `UNASSESSED`
  - Acceptance: Migrate a scoped component and verify compatibility, security and performance against the original.
- [ ] **JANI-UC-112 — Monolith decomposition** — `UNASSESSED`
  - Acceptance: Extract an approved component with integration, data consistency and rollback tests.
- [ ] **JANI-UC-113 — API standardisation** — `UNASSESSED`
  - Acceptance: Apply an agreed interface standard across services and pass compatibility checks.
- [ ] **JANI-UC-114 — Shared authentication integration** — `UNASSESSED`
  - Acceptance: Integrate shared identity and validate authentication, authorisation and tenant isolation.
- [ ] **JANI-UC-115 — Design system enforcement** — `UNASSESSED`
  - Acceptance: Apply the approved design system (ifinsta/ui-skill for ifinsta projects); verify representative UI states.
- [ ] **JANI-UC-116 — Framework upgrades** — `UNASSESSED`
  - Acceptance: Upgrade a framework and pass compatibility, security and regression tests.
- [ ] **JANI-UC-117 — Plugin ecosystem management** — `UNASSESSED`
  - Acceptance: Install and verify signed plugins; demonstrate scope enforcement and rejection of invalid plugins.
- [ ] **JANI-UC-118 — Application interoperability** — `UNASSESSED`
  - Acceptance: Exchange authorised data between distinct applications with contract and failure-mode tests.
- [ ] **JANI-UC-119 — Portfolio-wide engineering** — `UNASSESSED`
  - Acceptance: Coordinate a change across multiple approved applications and verify integrated outcomes.
- [ ] **JANI-UC-120 — Autonomous software factory** — `UNASSESSED`
  - Acceptance: Complete specification-to-release flow with independent verification, approvals, deployment and rollback evidence.

---

## Evidence and ownership register

Add one row per active capability or verification attempt; use additional rows for re-verification. The register starts empty because no implementation or operational evidence was independently tested during creation of this tracker.

| ID | Owner / issue | Dependencies / gate | Acceptance thresholds | Commit / release | Environment / test run | Independent evidence / approver | Reviewed date / notes |
|---|---|---|---|---|---|---|---|
| — | — | — | — | — | — | — | — |

## Maintenance and change control

Review the tracker at each phase exit and release. Reassess achieved capabilities after material changes, incidents or failed regression tests. If a capability regresses, change status to REGRESSED, uncheck it, retain prior evidence and update totals. Add new use cases under a separate extension register; retain the original 120-item denominator unless explicitly revised by the project owner.

## Revision history

| Date | Change |
|---|---|
| 2026-12-03 | Initial 120-application vision register, stable IDs, acceptance criteria and evidence tracking. All entries unassessed. |
| 2026-12-03 | Added application landscape SVG and five editable Mermaid illustrations; no capability status or acceptance changes. |
