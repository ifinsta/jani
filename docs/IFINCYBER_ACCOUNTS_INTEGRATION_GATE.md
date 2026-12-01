# Accounts, SIWI and Jani browser release gate

**Status: BLOCK — execution not observed.** This checkpoint is not a browser-test pass or an independent security attestation.

## Changes

- Jani test revision: `62d808557e50247f6998c0697a6cb1b19ecc3538`. The browser test checks the actual SIWI RFC 9470 `insufficient_user_authentication` challenge, ACR2, max age 300, WWW-Authenticate header, missing CSRF header denial, and renews passkey authentication before later privileged operations. A virtual authenticator is enrolled once per test page.
- Private SIWI workflow revision: `14ec9cbdcde3c4a40f6f240065ca54a59af46d85`. The workflow is triggered by a change to its own file on main or manual dispatch. Exact Jani and Accounts commits are required, and SIWI defaults to the workflow commit. The default Accounts pin is `c61c1632c1fd4297129fec88756327ce33a15e74`.
- Workflow requires the Accounts repository secret before build, checks checkout revisions, uses locked Rust checks and strict Clippy, and runs the browser suite on a disposable runner with an explicit minimal environment and UID isolation. Checkout credentials are not persisted. Required TAP cases must report success without SKIP or TODO. Private TAP evidence is retained for 14 days when available.
- The exact TAP matching expression was exercised locally with 40 synthetic assertions covering eight case names and pass, failure, skip, TODO, and absent outcomes. All 40 assertions passed. No actual browser tests were run in this session.

## How to execute

An authorized maintainer of SIWI must configure `IFINSTA_ACCOUNTS_REPO_TOKEN` as a GitHub Actions repository secret, with read-only Contents access to the private Accounts repository. Never transmit this token in a chat or commit. Navigate to the [private integration workflow](https://github.com/ifinsta/siwi/actions/workflows/jani-integration.yml) and use Run workflow on main with the reviewed full commit pins. Review the resulting job and private evidence artifact. Do not run arbitrary unreviewed commits or reuse the fixture environment as a production deployment.

The last observed SIWI Accounts conformance run was blocked on private checkout credentials. Current secret state is not independently visible. No workflow run was returned for the two new workflow commits during this session. The restarted Runpod filesystem was empty; it was stopped again without reconstructing the private Accounts checkout.

## Limitations

This is a development-isolation authentication test (`E2E_SANDBOX=off`), not Bubblewrap/cgroup certification. Actual Accounts login, passkey step-up, logout, receipt isolation and durable offboarding are still unverified. The browser dependency manifest has a version range and no checked-in lockfile; pin and review the full browser dependency graph before relying on this for release assurance. The 2,000 earlier adversarial cases and independently signed ifincyber release evidence remain outstanding. Do not infer production authorization from an absent or skipped workflow.
