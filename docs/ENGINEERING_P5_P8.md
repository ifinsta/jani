# Independent engineering increments P5–P8

Status: implemented-partial; qualification scope is recorded per phase. These
increments do not require the P4 remote-execution adapters or one another.
They use existing Jani authorization, delivery and evaluation mechanisms.
The Linux operator-side adapters use Python 3.11+ standard library only;
external SDKs, Git, device services and model providers remain operator
prerequisites. They are not bundled or automatically downloaded.

## Operator configuration

Use an explicit local MCP configuration, an absolute trusted interpreter and
adapter script, and arguments `--config /operator/private/config.json
--trusted-operator`. Set the working directory to the exact approved
workspace. Keep configuration, external resources and evidence directories
outside the model-writable workspace; private evidence/state directories
must be owned by the operator and mode 0700. Review the adapter and its
operator-controlled jobs before approving effects. The adapters are not OS
sandboxes and do not confer authorization beyond the existing broker.
Example configurations and complete invocation commands are in
`tools/verify_engineering_p5.py`, `tools/verify_engineering_p6.py` and
`tools/verify_engineering_p7.py`. These are disposable fixtures, not
production deployment instructions.

## P5: Android engineering

`jani_android.py` accepts version 1, workspace, artifacts, sdk, serial,
package, activity, apk, instrumentation, jobs and uiSkill; optional testApk
and deviceActions. Jobs map approved names to absolute executable argv and a
bounded seconds value. Package identities and relative APK paths are fixed.
The operator supplies a disposable booted emulator, JDK, Android SDK,
Gradle and the approved Android UI skill document. Model calls cannot
choose an arbitrary shell, serial, application or APK. Read-only catalog,
status and ui_guidance are separate from build, install, install_test,
launch, instrument, capture and uninstall. Capture requires the pinned
app window to be focused before and after capture. An instrumentation
observation does not itself certify delivery.

The RunPod API 35 fixture built signed app and test APKs, observed the
expected counter defect, edited the scoped Java source, rebuilt and
passed native instrumentation and independent delivery acceptance.
UI Skill revision bcb853aed17d3466803d5d483021abef9debe6b5 guided the
native fixture; its no-gradient gate passed. Software emulation had no
KVM and showed a system ANR overlay in the captured frame. The original
capture was not clean; the strengthened focus guard rejected the actual
overlay. Clean visual acceptance, accessibility, device-size coverage,
AGP application builds and production Android release remain open.

## P6: CI and release integrity

`jani_release.py` accepts version 1, workspace, repository, state, health
and releases. Each approved release alias pins commit (40 lowercase
hex), runId, workflowId, branch, requiredJobs, artifact (Git-relative
path), sha256. Health is an operator-controlled loopback HTTP
`/release` observer serving the exact active bytes. Use an optional
read-only JANI_GITHUB_READ_TOKEN for GitHub observation; no GitHub
mutation is provided. Catalog, CI status, stage, promote, rollback,
status and reconciliation verify exact commit/run/workflow identities,
all required jobs, source digest and served digest. A persistent intent
and atomic pointer allow reconciliation without declaring an uncertain
effect successful.

Real public GitHub Actions observations denied a failed workflow and
allowed two historical successful commits. A disposable HTTP service
served distinct Git blobs; explicit rollback and automatic rollback
after a bad served digest restored the previous artifact. This is a
static release pointer fixture, not an executable WebOps release or
production rollout. Existing Jani delivery handles branch/PR publication.

Windows CI failures were investigated: platform path separators and a
token ACL test assumption were corrected without relaxing production
Windows ACL refusal. The subsequent run passed the Rust test stage but
failed the backup fixture because Python 3.11.9 lacked required private
directory behavior; Windows CI now selects Python 3.12. Full green
CI for this final change must be observed separately.

## P7: data repair and source security

`jani_data_security.py` accepts version 1, workspace, artifacts, database,
tables, queries, repairs, sourceFiles, lockfiles and optional advisoryLookup.
Tables map identifiers to permitted columns. Queries pin table, where and
columns; repairs pin table, where, set, expectedRows and postWhere.
Only approved parameterized operations are exposed. Repairs run in an
immediate transaction, check before/after counts and roll back on failure;
the SQLite authorizer refuses triggers, views and unexpected operations.
The operator supplies a trusted external SQLite file. Scan approved
source files for bounded credential/configuration and selected AST
indicators without returning secret values. Inventory Cargo and npm
lockfiles in CycloneDX-shaped evidence; this is not complete provenance
or a full SAST/SBOM certification. Optional advisoryLookup explicitly
allows public dependency coordinates to OSV, not source or credentials.

Real SQLite and source configuration repair passed independent delivery;
invalid queries, row-count and duplicate repairs were rejected. An actual
OSV lookup identified advisories for a deliberately vulnerable public
dependency. No production database was altered. PostgreSQL/MySQL and
comprehensive security scanning remain unqualified.

## P8: independent evaluation and evidence

`jani eval validate eval/engineering` validates the three new cases:
atomic-transfer, http-health and release-integrity. The harness requires
visible and hidden checks to pass (when declared) and no delivery error.
Hidden success cannot override a failed or blocked delivery. Completed
case receipts persist independently; an output reservation refuses
reusing an interrupted directory rather than replaying work. Existing
durable work and Mirror/Lab mechanisms remain independent; there is no
new automatic self-modification or cross-provider migration.

On a disposable A40, Qwen3 8B via local Ollama completed three live
evaluation attempts, solving zero. Two passed visible but failed hidden
checks, one failed to finish the agent turn. One command was refused
without operator consent (sandbox off). No test files were touched.
This is a failed model qualification, not a harness failure or a general
model ranking. The live run used the initial scoring/receipt increment;
the final revision also improves error classification, counts MCP calls
and reserves the output directory. All three reference cases validated.
Do not claim autonomous engineering qualification from scripted fixtures
or from evaluation completion alone.
