# P5–P8 qualification follow-up

These independent increments extend the baseline recorded in
[engineering increments](ENGINEERING_P5_P8.md). They do not require P4 or
each other. No Rust dependency was added. The SQL server bridge needs
operator-installed Python DB drivers (psycopg2 and PyMySQL); the Android
qualification needs a real SDK/JDK and an accelerated disposable emulator.
All local MCP adapters are trusted operator processes, not sandboxes.

## P5: device evidence

The Android device qualification workflow provisions an API 35 emulator
only on a host with /dev/kvm, pins the UI Skill revision
bcb853aed17d3466803d5d483021abef9debe6b5, checks the no-gradient gate,
builds and installs the existing repaired native fixture and verifies
instrumentation. It exercises a 360 dp compact light layout and a 540 dp
expanded dark layout at 1.5 font scale, verifies an enabled accessible
button label, >=48 dp measured touch bounds, one actual tap, updated
counter, scoped focused window and PNG dimensions. The separate screenshot
and UI hierarchy artifacts are intended for manual render review.
This is not TalkBack/Switch Access, RTL, full visual acceptance or modern
AGP qualification. The RunPod follow-up host has no KVM; positive device
verification is delegated to the independent hosted runner and is not
claimed until the job actually passes. Human approval is never synthesized.

## P6: executable activation

The release adapter accepts an optional operator-owned activation object
with canonical external script path and SHA-256. After durable intent and
pointer update, it invokes the pinned Python activation script with the
fixed state directory. No model-supplied command or argument is admitted.
The independent HTTP observer still must verify the served digest. Failed
activation or health triggers rollback, including activation of the
previous release. Failed rollback retains the intent for reconciliation.
The hook is trusted and must be independently isolated in production;
the adapter cannot contain malicious descendants or guarantee atomic
external service effects.

The disposable executable qualification uses actual public GitHub Actions
success observations for two exact historic commits. The healthy artifact
is the committed update-origin Python service. The candidate intentionally
uses an incompatible committed executable to exercise activation failure.
A private Unix control socket lets the independent supervisor stop and
restart the selected process; HTTP health checks exercise the actual
child service. The original executable was restored and independently
verified. All three spawned processes were reaped. This supplements the
previous successful static promotion and rollback fixture. It is not a
production deployment, a successful upgrade between two compatible
versions, or WebOps-specific rollout qualification.

## P7: SQL server adapters

Install reviewed psycopg2 and PyMySQL in the trusted interpreter used for
local MCP, independently of the SQLite/security adapter. The new
jani_sql_servers.py uses a local Unix socket and a dedicated non-admin
database principal, optionally a mode 0600 operator-owned password file.
Configuration: version, workspace, engine (postgresql or mysql), socket,
database, user, tables, queries, repairs and optional passwordFile.
Tables map names to a single primary key and allowed columns; query
aliases pin table, key and columns; repair aliases pin table, key,
column, before and after. No arbitrary SQL, URI or credential is exposed
as a tool argument. The adapter uses bound values, serializable
transactions, finite connection/statement/lock timeouts, exact typed
primary-key identity, locked precondition and postcondition and rollback
on exceptions. Commit errors are uncertain and require independent
observation before retry.

Example fixture scope:
```json
{
  "version": 1,
  "workspace": "/operator/worktree",
  "engine": "postgresql",
  "socket": "/run/postgresql",
  "database": "jani_fixture",
  "user": "jani_fixture",
  "passwordFile": "/operator/private/db-password",
  "tables": {"requests": {"key": "id", "columns": ["id", "state"]}},
  "queries": {"inspect": {"table": "requests", "key": 1, "columns": ["id", "state"]}},
  "repairs": {"fix": {"table": "requests", "key": 1, "column": "state", "before": "bad", "after": "ok"}}
}
```

The PostgreSQL path requires a plain public base table with single-column
primary key and rejects RLS, rules, partitions, inheritance, triggers and
foreign keys. The MySQL-family path requires an InnoDB base table, explicit
database/table TRIGGER grant to make trigger metadata visible, no visible
triggers or foreign keys, and a single-column primary key. TRIGGER grant
itself is a privileged operation; review database role scope and prohibit
untrusted access to the credential. Metadata visibility alone cannot prove
a hostile schema safe. Use only operator-reviewed fixture schemas, local
sockets, independent authorization, no concurrent DDL, and approved
non-sensitive data. Do not expose the local credential or process to
untrusted repository commands.

The real RunPod test exercised PostgreSQL 15.20 and MariaDB 10.11.19 using
independent dedicated roles and two tables: requests(id,state) seeded with
(1,bad),(2,unchanged); blocked(id,state) seeded with (1,bad) and a trigger.
The roles had SELECT/UPDATE and MariaDB had explicit TRIGGER metadata
visibility. Each run executed nine broker tool calls and refused five
invalid operations (unknown alias, mismatched precondition, trigger,
coerced key, duplicate repair). The independent SQL query confirmed both
tables' exact final state. Oracle MySQL, remote TLS and production
database environments are not qualified by the MariaDB result.

## P8: extended evaluation

The three-case baseline is retained for comparable measurements. An
additional independently validated suite in eval/engineering-extended
tests recovery identity, exact path/effect authorization and transitive
dependency impact, with visible and hidden tests and narrow write scopes.
Both suites have reference-driven broker/evaluation regression coverage.
The manual secret-backed DeepSeek workflow now accepts a fixed suite
choice, validates both suites and reports the selected allowlisted case
set. A reference solution pass establishes the harness, not live model
reasoning. The paid job is still opt-in and requires a securely configured
JANI_DEEPSEEK_API_KEY repository secret. No key was transferred to RunPod
or committed. No new live model score was obtained.
