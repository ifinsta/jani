---
id: JANI-DELIVERY-001
title: "Delivery: work that someone other than the model checked"
status: implemented-partial
owner: backend/server
version: 1.0.0
last-reviewed: 2026-11-28
source:
  - backend/server/src/deliver.rs
  - backend/server/src/deliver/worktree.rs
tests:
  - backend/server/tests/deliver.rs
  - backend/server/tests/work.rs
---

# Delivery

`jani --print` ends when the model stops talking. `jani deliver` ends when the work has been checked by something that is not the model.

```
jani deliver "make add() correct" \
  --accept "python3 -m unittest -q" \
  --allow-write --write-path calc.py \
  --exec smart --sandbox auto
```

1. **Isolate.** In a git repository with a commit, the work happens on a new branch (`jani/<id>`, or `--branch`) in a worktree under `<state-dir>/deliveries/<id>/tree`. The operator's checkout is never touched. Without git it happens in place (`--no-worktree` forces that).
2. **Work.** The agent runs as it always does: same policy, sandbox, execution modes, consent prompts and journal. The prompt tells it the acceptance checks, to run them itself only when authorized, and not to change the tests.
3. **Verify, independently.** After the agent finishes, the **host** runs every `--accept` command (argv, no shell; in the same sandbox profile as the session). The model cannot run, skip, edit or report them: they are not a tool. Each is journaled as `acceptance.run` (`acceptance_passed` / `acceptance_failed`).
4. **Repair.** If a check fails, its command, exit status and output tail go back to the agent as a new turn of the **same conversation**, up to `--repair-rounds` (default 3).
5. **Commit.** Git commits the changed paths selected by the operator's `--write-path` scope, including deletions. Unrelated staged entries stay staged. An addition that would implicitly remove a file outside the selected scope stops the delivery before staging. Repository hooks and fsmonitor are disabled for host Git calls. `--no-commit` leaves the changes uncommitted.
6. **Publish (optional).** `--push REMOTE` pushes the branch; `--pr` then opens a pull request with `gh pr create`. Neither happens unless you ask.
7. **Report.** `<state-dir>/deliveries/<id>/report.md` and `report.json`.

## Recovering from denied commands

A command denial is final for that action, not necessarily the entire task.
Jani adds model-facing recovery guidance to denied command observations:
the decision is unchanged, the action is final, and authority has not
changed. The agent must never retry or achieve the denied effect through
a different command, script, alias, tool or service.

If a verification command is denied (for example an unconfined test in
smart execution), the agent can inspect code and tests using permitted
read tools, complete separately authorized edits and return for independent
host acceptance. It reports that it did not run the command; it does not
ask for consent merely to duplicate a check already declared by the operator.
The host runs only the original acceptance argv, under its existing
authorization and sandbox. Failed host checks remain failures and drive
the existing bounded repair loop. No acceptance commands means no verified
outcome. An essential action that lacks authority, a real design decision,
and pending approval still require the operator. No approvals, rules,
write scopes or sandbox settings are changed by recovery guidance.

## Outcomes

| Outcome | Meaning | Exit |
|---|---|---|
| `verified` | At least one check was declared and every check passed on the last round | 0 |
| `unverified` | No `--accept` given. Only the agent's own word | 0, with a warning on stderr |
| `failed` | Checks still failing after the last round, or the agent's turn failed | non-zero |

A model that says "all tests pass" without fixing anything is `failed`: the claim is quoted in the report, not believed (there is a test for exactly this).

## What the report flags

- Every check on every round, with its result and time.
- The diff against the recorded base commit when it is available. JSON reports expose it in `baseCommit`. Recovery of an older checkout without metadata records an unknown base.
- **Files that look like tests that the agent changed.** The cheapest way to pass a check is to weaken it. A `verified` delivery that edited tests says so, in bold, and `testFilesChanged` is in the JSON. The strong defense is to keep the tests out of `--write-path`; the flag is the backstop.
- Tokens, the number of rounds, and whether the audit chain verifies.

## Limits

- An explicitly supplied local MCP configuration is supported by delivery. Default local MCP services are not loaded automatically for unattended delivery; enterprise/signed gateway restrictions still apply. A workspace-bound local service must be configured for the actual delivery worktree. See [runtime and browser engineering](ENGINEERING_RUNTIME_BROWSER.md).

- "Verified" means the commands exited 0. It is only as good as the checks.
- Acceptance runs on the host's toolchain. If you use `--sandbox auto`, the worktree is read-only apart from the write scope and build output directories, and there is no network, so checks that write elsewhere or download will fail.
- Python caches bytecode by source mtime (seconds) and size. A repair that rewrites a file within the same second and byte length can run stale code. Set `PYTHONDONTWRITEBYTECODE=1` for the checks if you hit this.
- `--pr` needs `gh` installed and logged in, and was only tested against a stand-in `gh`. Reacting to CI results after the pull request is open is not implemented.
- The worktree is left in place for review. Remove it with `git worktree remove <path>`.
