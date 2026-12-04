---
id: JANI-EVAL-001
title: "Eval: measuring whether the agent finishes the job"
status: implemented-partial
owner: backend/server
version: 1.0.0
last-reviewed: 2026-12-03
source:
  - backend/server/src/eval.rs
  - eval/starter/suite.json
  - eval/stress/suite.json
  - eval/engineering/suite.json
tests:
  - backend/server/tests/eval.rs
---

# Eval

A governed agent that cannot finish work is only a well-behaved one. `jani eval` measures completion on a suite of tasks, without asking the model whether it succeeded.

```
jani eval validate eval/starter                        # no model needed
jani eval run eval/starter --repeat 3 --out results/a \
    --exec smart --sandbox auto --model MODEL          # needs a model key
jani eval compare results/a/results.json results/b/results.json
```

## A case

```
<case>/case.json     {"prompt", "accept":[...], "hidden":[...], "writePaths":[...], "tags":[...], "repairRounds": N}
<case>/repo/         the starting files (a git repository is made from them for each run)
<case>/hidden/       copied in after the agent finishes, for the hidden checks
<case>/reference/    files that solve the task; used only by `validate`
```

- **Visible checks** (`accept`) are what the agent is told and can run. They also drive the repair loop of [DELIVERY.md](DELIVERY.md).
- **Hidden checks** (`hidden`) it never sees. A run is **solved** only if every declared visible and hidden check passes, with no delivery error. Hidden checks run on the delivered branch after delivery. Special-casing the visible test fails here (`passed_visible_failed_hidden`); there is a test for exactly that.
- **`writePaths`** are what the agent may edit. Keep the tests out of it.

## `validate`: no model, no trust

Proves each case is a fair question: the visible checks fail before any work, the hidden checks fail before any work (they test something), and the reference solution passes both. A case that cannot fail or cannot be solved is reported and the command exits non-zero. Run it whenever you add a case.

## `run`

Each run gets a fresh repository and state directory under `--out`, then goes through the full delivery loop. Per run it records: outcome, solved, whether tests were touched, rounds used, tokens in and out, tool calls, denials, commands refused for lack of an operator, seconds, and a link to the delivery report. `results.json` holds all of it; `report.md` summarises. Immutable per-case progress receipts are written as cases finish. Reusing an interrupted output directory is refused; inspect the receipts before starting a new evaluation.

Metrics:

- **solved rate** (pass@1): mean over all runs.
- **pass@n**: fraction of cases solved at least once across `--repeat`.
- **clean**: solved without changing a test file.
- **failure causes**: `visible_checks_failed`, `passed_visible_failed_hidden`, `asked_instead_of_finishing` (the agent asked a question nobody could answer; see [ASK.md](ASK.md)), `harness_or_model_error`.

The eval uses `--exec smart` unless you pass another mode. With no sandbox, builds and tests are *refused* (no operator to ask), which understates the model; the report says so. Use `--sandbox auto` where bubblewrap is available.

## The starter suite

`eval/starter` has eight small Python tasks (five bug fixes, two features, one multi-file rename) with unittest checks. It is deliberately easy to run and cheap, so it can be repeated. It measures whether the loop works end to end and ranks models roughly; it is not a benchmark of general engineering ability. Add cases from your own repositories to measure what you care about.

## The stress suite

`eval/stress` has four tasks the starter suite does not exercise:

| Case | What it needs |
| --- | --- |
| `large-file-tail` | find a bug near the end of a file over 100 KB, too large to send back whole |
| `deep-tree` | find one wrong function among more than 300 files |
| `many-modules` | fix sixteen modules in one long turn |
| `wide-rename` | rename a function and 24 callers |

Run it the same way:

```
jani eval validate eval/stress
jani eval run eval/stress --repeat 3 --out results/stress \
    --exec smart --sandbox auto --model MODEL
```

## What this has and has not shown

The harness is verified with scripted models only: one that applies the reference (scores 100%), one that claims success and changes nothing (0%), one that overfits the visible test (visible passes, hidden fails, not solved), and repeats with mixed results. The starter and stress tests are not a general model benchmark. The separate engineering suite has a recorded live Qwen3 8B baseline (0/3), with the exact conditions and limitations in [P5–P8 engineering increments](ENGINEERING_P5_P8.md).
