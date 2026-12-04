# Jani native autonomy tools v1

Jani implements the twelve tools listed below as a single Rust package,
`backend/native`. The CLI `jani native TOOL OPERATION [ARGS] --task TASK`
is mediated by signed identity (enterprise), Jani policy evaluation and its
hash-chain journal. An agent can call the same operations through the
`native_tool` function in Jani's existing tool broker. **No Hivewire dependency.**

| Tool | Operations | Core behavior |
|---|---|---|
| Index | `build`, `search QUERY` | Hash and index safe repository paths and Rust-like symbols; no file bodies persisted |
| Context | `pin PATH`, `assemble QUERY [TOKENS]`, `show` | Assemble references under an estimated metadata token budget, preserve pinned references |
| Planner | `create PLAN.json`, `inspect`, `report NODE EVIDENCE`, `verify NODE --approve` | Validate DAG/acceptance, persist task plan and stage status changes; final verification requires authenticated human CLI |
| Pruner | `preview`, `run` | Remove disposable context metadata only; never remove source, pinned records, audit or approvals |
| Checkpoint | `create`, `inspect`, `resume` | Persist/check plan digest; inspect what may resume, not a hidden LLM continuation |
| Verifier | `select`, `run` | Select likely test files and propose Cargo command; `run` explicitly denies any ungoverned execution |
| Impact | `analyze PATH` | Approximate reverse path/symbol relationships and related tests |
| Scheduler | `next` | Return dependency-ready nodes without authorizing any tool side effects |
| Workspace | `status`, `snapshot`, `rollback`, `capabilities`, `fingerprint PATH` | Compare indexed content hashes to source, persist metadata snapshot; `rollback` fails closed |
| Evidence | `record ID FILE`, `check ID`, `list` | Store immutable source digests and check later changes; no AI self-attestation |
| Optimizer | `review` | Use verified audit history and Mirror heuristics to recommend changes, never auto-apply |
| Simulator | `run [SEED]` | Deterministic, explicitly simulated failure/success on ready plan nodes, no effects |

A deliberately small model-facing `native_tool` function accepts
`{"tool":"index","operation":"search","args":["PolicyEngine"]}`.
It cannot call `planner verify`, `workspace rollback`, or `verifier run`.
All other operations still pass the same signed organizational policy and
work-contract checks as Jani's existing tools. A model request alone
does not grant permission.

## Example

```bash
jani native index build --repo . --task TASK-1
jani native index search PolicyEngine --repo . --task TASK-1
jani native context assemble PolicyEngine 8000 --repo . --task TASK-1
jani native planner create docs/my-task.json --repo . --task TASK-1
jani native scheduler next --repo . --task TASK-1
jani native checkpoint create --repo . --task TASK-1
jani native simulator run 42 --repo . --task TASK-1
jani native verifier select --repo . --task TASK-1
jani native optimizer review --repo . --task TASK-1
```

Plan format:

```json
{
  "nodes": [
    {"id":"inspect","deps":[],"status":"planned","priority":3,
     "acceptance":"Relevant implementation files identified"},
    {"id":"test","deps":["inspect"],"status":"planned","priority":2,
     "acceptance":"Security regression tests pass"}
  ]
}
```

For human verification, the node first requires a recorded evidence reference
and a `planner report NODE EVIDENCE` transition. Then an authenticated human
initiator may use `planner verify NODE --approve`; local unverified
identities cannot perform it. Manual approval is only an **operator
attestation**, not independently verified test evidence.

## Persistence, performance and safety

The metadata store is `.jani/native/native.sqlite3` (SQLite WAL and FULL
synchronous mode) with tenant + task isolation. Indexing is bounded to 15,000
eligible files, each capped at 1 MiB, and avoids recognized protected paths,
symlinks, executable source and secret-file names. Index entries contain paths,
content hashes and extracted symbol names—never source file bodies.

Index build hashes source files; incremental rebuilds skip unchanged
metadata. The first version still enumerates eligible files and rehashes them,
rather than using an OS-level watcher. Search is indexed metadata scanning,
not FTS5/BM25 or a full language-semantic index. Impact analysis uses
path/symbol heuristics, not a complete compiler-generated dependency graph.

Checkpointing persists a plan snapshot but **does not** resume suspended LLM
tokens or execute work after a crash. Scheduler provides a proposal, not
ownership leases. Pruner removes disposable context only. Simulated successes
and suggestions are not accepted as task completion.

Every native operation is audited through Jani's runtime. There is no
automated source editing or network egress from the native package; tools
that require effects must use the pre-existing governed broker. Release
validation must include permission-boundary, process-confinement and
cross-tenant tests.

## Verification

```bash
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
python -m unittest discover -s synthetic/tests -v
python -m synthetic.native_tools generate --output synthetic/generated/native_240k
python -m synthetic.native_tools verify --output synthetic/generated/native_240k
```

See `synthetic/tests/test_native_tools.py` for deterministic generator tests
and `backend/server/tests/native_tools.rs` for actual CLI routing tests.
Synthetic input generation never certifies Jani as production ready.

**Boundaries still to implement before mission-critical autonomy:** source
content classification inherited into index/query results; complete Rust
semantic dependency extraction; signed evidence provider attestations;
durable LLM continuation; lease-backed scheduler; cross-process atomic outbox
for native state and audit; safe patch/rollback via authorized Workspace
broker; and full fault-injection adapters for each named failure hook.

## Engineering capability registry (initial foundation)

`jani native workspace capabilities --task TASK` returns the versioned
advisory catalogue used by the model broker and web native-tool API. The same
registry validates operation names, argument counts, path argument positions,
mutation classification and operator-only restrictions. It is not an authority
grant or proof that any operation is permitted in the current session.

`jani native workspace fingerprint PATH --task TASK` is the first new adapter
operation: it observes a bounded (1 MiB) relative worktree file and returns its
SHA-256 digest and byte count, not file contents or proof of task completion.
It uses the existing repository-read policy action, canonical resource,
settings read permissions, native protected-path checks and journal. The
model, CLI and web API call it through the same `native_tool` broker path;
no new execution authority exists.

Unknown operations and wrong argument counts now fail closed. Previously
ignored surplus arguments are rejected. The existing 12 tool families and
wire names are preserved. The fingerprint adapter publishes typed input/output schemas, a byte bound,
a cooperative deadline/cancellation contract, and classified adapter errors.
Cancellation is checked before and after the bounded observation; it is not
a hard interruption of a blocked filesystem call. The broker retains its
existing ToolResult envelope, budgets, egress checks and audit evidence.
Legacy operations have not yet migrated to the typed adapter interface.
External process/remote adapters and remote effect reconciliation are later
programme phases.

## Phase 1 increment: bounded syntax intelligence

`jani native index syntax PATH [IDENTIFIER]` uses the compiled Tree-sitter
grammars for Rust, Python, JavaScript/JSX, TypeScript, TSX, Go, Java, Kotlin,
C and C++. It uses the same exact repository-file authorization, byte limit,
deadline, cancellation and audit route as the fingerprint adapter. The result
includes a source digest, syntax-error flag and bounded definition, import and
identifier occurrence locations (1-based lines, zero-based UTF-8 byte columns).
It never executes repository code or starts a language server.

The existing index upgrades entries to version 2 on rebuild, stores bounded
structural metadata without source bodies, and reuses unchanged entries.
Supported parsed sources use AST-derived definitions; import hints retain
legacy textual fallbacks. Impact analysis adds identifier-occurrence candidates
and keeps its stale-source refusal. These are syntactic candidates, not
compiler-resolved references; incomplete parses and bounded observations can
miss relevant symbols. The brokered `index candidates IDENTIFIER [CURSOR]` operation returns bounded
cross-file candidates from a page of the visible index, excludes stale entries,
and reports stale/incomplete counts and a continuation cursor. It reads at
most 256 indexed records and 64 MiB of source per call, with a cooperative
five-second scan deadline. Structural metadata is stored separately so legacy
index listing does not load every AST record. It does not discover new unindexed files.
A per-file exact identifier query can retrieve locations
omitted by the broad bounded index.

## Phase 1: persistent language-server management

Install the operator-owned executable from the Jani source checkout with
`cargo install --locked --path backend/native --bin jani-lsp`. Install the
language servers separately on the trusted PATH: rust-analyzer and rust-src,
pyright-langserver, and typescript-language-server with TypeScript. Rust,
Python, TypeScript/TSX and JavaScript/JSX are supported. Other Tree-sitter
languages retain syntax navigation, not compiler LSP resolution.

The original one-shot CLI is compatible. Use `jani-lsp batch JSON_ARRAY` to
reuse up to three servers within one authorized command, with up to 24 queries.
Queries are arrays such as `["definition","src/lib.rs","2","14"]`.
Methods: symbols, definition, references, type-definition, implementation.
Coordinates are zero-based UTF-16. Sessions refresh opened files by digest
and send change/close notifications, bound frame sizes, requests and open
documents, and terminate their children on shutdown. They refuse server
requests to edit files or execute commands. Results can be incomplete.

For persistence across agent turns, use the existing governed local MCP
client. The operator must install the binary outside agent-writable source,
place the configuration outside the worktree and deliberately trust the entire
workspace for language-server processing. Example:

```json
{
  "version": 1,
  "mcpServers": {
    "lsp": {
      "command": "/trusted/bin/jani-lsp",
      "args": ["mcp", "--trusted-workspace"],
      "runInWorktree": true,
      "tools": ["query", "status", "reset"],
      "readOnly": ["query", "status"],
      "timeoutSeconds": 60
    }
  }
}
```

This opt-in MCP service is not automatically enabled. It retains sessions
across authorized MCP calls, refreshes opened documents, and supports explicit
reset after dependency/configuration changes. It ends after 30 minutes, five
minutes idle, 256 tool calls, or disconnect. A new Jani session creates a
new service. It does not share cached servers between tasks or worktrees.
Local MCP processes are not an OS sandbox: language servers may read the
whole workspace or load project configuration. Do not configure this service
for untrusted repositories or restricted per-file read scopes without external
confinement. The local MCP route is not an enterprise/signed gateway
certification. No command allowlist or automatic MCP permission is widened.

## Phase 1: compiler-indexer dependency graph

Use the separately authorized `tools/jani_scip_snapshot.py` helper to
capture an actual SCIP index with a before/after source digest manifest.
The operator supplies explicit source and build-configuration paths, and
trusted installed indexers. Rust uses rust-analyzer SCIP, TypeScript uses
scip-typescript, and Python uses scip-python (with explicit project name
and version). For example, from the target Rust workspace:

```sh
python /trusted/tools/jani_scip_snapshot.py rust --out graph.scip --snapshot graph.json Cargo.toml Cargo.lock src/lib.rs src/pricing.rs
jani native index scip-graph graph.scip src/pricing.rs graph.json
jani native index scip-edges graph.scip 0 graph.json
jani native index scip-symbol graph.scip src/pricing.rs 1 8 graph.json
```

Graph ingestion uses actual SCIP symbol identity, not text matches. It
resolves definition/reference sites, document-scoped local identities, file
dependencies, reverse transitive dependents and reported implementation,
type-definition and reference relationships. The edge listing is paged
(100 edges); the symbol query uses the document's SCIP position encoding.
The existing Cargo package resolver graph remains complementary.
The native broker independently checks the artifact, snapshot and each
source document against work-contract, signed policy and settings read
authority. Source digest mismatch in a supplied snapshot fails closed.
Without a snapshot the result explicitly does not attest source freshness.

The graph is bounded to 24 MiB of SCIP, 4,096 documents, 400,000 occurrences,
150,000 file edges, and a cooperative 15-second deadline. It represents the
authorized indexed source/configuration, not every possible target,
conditional build, dynamically generated call or runtime behavior. External
and unavailable definitions are reported as unresolved counts. Indexer
metadata and digest manifests are untrusted evidence, not signed compiler
attestations. Explicit snapshots are not a proof that an indexer processed
every file or every configuration. Indexers may invoke project machinery;
run them under separately authorized execution containment.

## Phase 1: semantic retrieval

The native `index semantic QUERY [LIMIT] [CURSOR]` engine combines local
TF-IDF weighting, code-identifier tokenization and corpus association
(query -> documents -> related terms). It can rank a related file without
literal query overlap when the corpus provides a semantic bridge. It reads
only the authorized fresh index page, uses up to 512 records and 64 MiB,
and returns source hashes and separate lexical/association scores. No source
bodies or vectors are persisted by this operation. It is corpus-semantic,
not a pretrained neural embedding model; scores are page-local.

For dense neural retrieval, install `tools/requirements-semantic.txt` in
an operator-managed Python environment and provide trusted local
MiniLM-compatible ONNX model.onnx and tokenizer.json files. Model provisioning
is separate; the helper does not download models or call an API.
Use explicit source paths and an authorized command:

```sh
python /trusted/tools/jani_semantic_embed.py --model /trusted/model build --out vectors.json src/auth.py src/billing.py
python /trusted/tools/jani_semantic_embed.py --model /trusted/model query --out question.json "Where can a user sign in?"
jani native index dense vectors.json question.json 10
```

The helper uses CPU ONNX inference, mean pooling and L2 normalization.
Model and tokenizer hashes identify the embedding space. The native dense
ranker verifies normalized vectors, encoder identity, authorized paths and
current source digests, rejects mismatched models and excludes stale files.
It ranks by maximum chunk cosine similarity. Index artifacts are sensitive
derived source data and must be governed accordingly. Limits: 128 explicit
files, eight chunks per file, 256 tokens per chunk, 24 MiB artifact, and
1..40 results. The helper reports truncated source coverage. This is
bounded artifact-based retrieval, not an automatically maintained
repository-wide vector database.

No phase is production-certified by these features; independent live-agent
benchmarking and broader platform/confinement qualification remain open.
