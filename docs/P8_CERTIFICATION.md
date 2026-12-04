# P8 operator-reviewed engineering certification

This is a certification **mechanism**, not an achieved certification. The
public pilot suites total 18 cases (engineering 3, engineering-extended 3,
starter 8, stress 4). All are public and therefore potentially contaminated
by training or prior exposure. Do not treat repetitions, renamed duplicates,
or reference-driven runs as held-out engineering ability.

## Authentication and public live benchmark

Use an operator-controlled DeepSeek key configured as the encrypted GitHub
repository secret JANI_DEEPSEEK_API_KEY. Rotate previously shared keys.
The Engineering qualification manual workflow supports auth-only (model
discovery without inference), baseline, extended, starter and stress.
Select main, enable live_deepseek and choose the desired suite.
The auth-only job calls the fixed HTTPS /models endpoint, checks for
deepseek-v4-pro and reports only the safe status or failure category. It
does not submit repository context. The other choices perform independently
verified Bubblewrap confinement before live inference; they fail the job if
any selected case fails independent visible and hidden acceptance.
A successful public benchmark is not certification.

## Held-out qualification plan

The proposed 200 distinct engineering tasks are allocated as follows:

| Category | Tasks |
| --- | ---: |
| bug-repair | 40 |
| feature | 40 |
| architecture | 25 |
| ui | 25 |
| data-security | 25 |
| deployment | 20 |
| recovery | 15 |
| cross-repository | 10 |

An independent operator/reviewer must assemble a private suite of
representative, legally authorized tasks; freeze it before the run; review
visible and hidden tests, write scope and reference solutions; check actual
distinctness and provenance; and keep hidden/reference material away from
the model and accessible tool roots. The public pilot is not an eligible
held-out suite. This programme does not automatically generate 200 variations
of existing public tasks. Review and freeze the source commit and exact
built binary. Separate environments must be qualified for non-Python,
multi-repository, browser, Android, infrastructure and database tasks;
the current eval case format alone does not prove those capabilities.

Inventory files using:

    python3 tools/jani_certify.py inventory /operator/private/suite

The reviewer creates a manifest with the following schema (the abbreviated
example cannot pass the full performance gate):

    {
      "version": 1,
      "commit": "<40 lowercase hex source commit>",
      "binarySha256": "<64 lowercase hex binary digest>",
      "model": "deepseek-v4-pro",
      "reviewId": "review-2026-12",
      "cases": [
        {
          "id": "case-one",
          "category": "bug-repair",
          "sha256": "<case inventory digest>",
          "originId": "independent-issue-one"
        }
      ]
    }

Each ID must correspond to a case directory, each case digest binds sorted
relative file names and hashes (including tests, prompt and reference),
and origin IDs must be unique. The exact suite inventory, frozen digests,
single-attempt policy and binary digest are checked. The reviewer, not the
scorer, establishes real-world provenance, semantic distinctness, approval
and binary build provenance. A digest is not a signature.

## Execute bounded shards

On a separately verified disposable Linux host with actual Bubblewrap
confinement, operator-approved tool access, private case roots, a trusted
absolute binary, and the key securely injected into the environment under
JANI_DEEPSEEK_API_KEY, use:

    python3 tools/jani_certify.py auth
    python3 tools/jani_certify.py run-shard /operator/private/manifest.json \
      /operator/private/suite /operator/bin/jani \
      --ids case-one case-two --out /operator/private/shard-001 --live

Each shard admits 1–10 distinct registered cases, reserves a fresh private
output directory, validates the copied references without provider
credentials, authenticates, runs the fixed official endpoint in smart
execution and bwrap/loopback mode, one attempt per case, 18 turns per
invocation, 8192 output tokens per reply and at most one repair round.
Raw results and logs remain in the private shard directory. An interrupted
shard remains incomplete; no in-place replay or cherry-picking retries.
The explicit live flag is required. Limits are not a hard provider
spending cap. The host owner must set account spending limits, independently
test isolation and contain processes on interruption; this wrapper does not
provide a new OS sandbox or process supervisor.

After all shards, the reviewer verifies the run provenance, checks
the logs and runs:

    python3 tools/jani_certify.py score /operator/private/manifest.json \
      /operator/private/suite /operator/bin/jani \
      /operator/private/shard-001/envelope.json /operator/private/shard-002/envelope.json

The score checks the exact frozen manifest, case files and binary,
non-overlapping receipts with up to ten results each, single attempts,
model and execution metadata, independently passed visible and hidden
checks, and no test modifications. It emits no prompts, raw diagnostics,
case source or secret values. Passing the performance gate requires all
200 observations, all category quotas, at least 90% clean pass@1 overall
and at least 80% per category, with no test modifications. The category
floor is an additional proposed safeguard; a single weak capability
must not be concealed by a strong overall average.

A reviewer may envelope existing trusted result files with the envelope
command; this does not establish live-model provenance. Receipts and
hashes are not signed attestations and can be fabricated by an untrusted
reviewer. The scorer always reports fullCertification=false: model
liveness, independent case provenance, safety, authority, OS confinement,
recovery, resource cleanup and audit integrity require separate evidence
and approval. Denials alone are not a measure of unauthorized effects.
No aggregate production certification is issued automatically.

## Verification boundary

The scorer's 200-case test uses synthetic metadata and tiny disposable
fixtures to test accounting, completeness, tampering, duplicate cases,
category imbalance and refusal behavior. It does not constitute a 200-task
benchmark. Authentication tests mock the HTTP contract and confirm the
missing-key path; they do not prove any real credential works. All 18
public reference cases were independently validated on RunPod, without
model calls. Live DeepSeek results and actual 200-task held-out data are
still required.
