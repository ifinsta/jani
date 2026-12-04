# Operator-triggered qualification

The Engineering qualification workflow separates a no-credential positive Docker
test from a paid live DeepSeek baseline. The host job builds Jani, validates the
engineering suite and exercises the actual Docker adapter on a hosted Linux VM:
immutable local image ID, non-root execution, read-only root, network namespace,
digest transfer, independent output check, replay refusal and confirmed release.

For the live job, create a GitHub Actions repository secret named
`JANI_DEEPSEEK_API_KEY` using a dedicated restricted DeepSeek credential.
Never put a key in source, workflow inputs, logs or chat. Rotate any previously
shared credential. From Actions → Engineering qualification → Run workflow,
select main and enable live_deepseek. Only the manual main-branch job receives
the credential. It requires a successful real Bubblewrap confinement test before
making model requests. The model is deepseek-v4-pro at the official HTTPS
OpenAI-compatible endpoint. The run is bounded to the selected public suite, one repetition, 18 turns per agent invocation, 8192 output tokens per
reply, one case-configured repair round and a 35-minute job timeout. These are
execution limits, not a provider billing cap. Set the provider account's own
spending limit or use dedicated limited credit before dispatch.

The summary is restricted to case IDs, acceptance booleans, counters and known
failure categories. Raw logs and intermediate run state are not uploaded and are
removed at the end of the job. Missing results or any failed case fail the
qualification job. A three-case pass would establish a stronger synthetic
baseline, not the proposed 200-task general engineering gate or full P0–P8
production certification. Hosted runner Docker and confinement results are
specific to that environment. Android visual, executable production rollback,
additional database engines and broader real-repository workloads remain
separate qualifications.

The manual suite choices are auth-only, baseline, extended, starter and stress.
All four public suites are separately validated and the summary rejects
incomplete or mismatched case sets and ineligible model/execution metadata.
See [P8 certification](P8_CERTIFICATION.md) for the held-out 200-case gate.

## DeepSeek Chat Completions continuation

The official OpenAI-compatible base URL is https://api.deepseek.com;
Jani appends /chat/completions. Thinking is enabled by default for
deepseek-v4-pro and deepseek-flash. DeepSeek requires complete assistant
reasoning_content in subsequent tool-call requests, including responses
without calls. Jani retains streamed fragments in their original order,
as it already does for non-streamed replies. The official endpoint omits
the redundant auto tool choice; explicit closing tool_choice none remains
supported. Other endpoints keep their existing request shape.

Reasoning passes the same governance inspection as other model output.
If inspection would alter reasoning or an unterminated private key is
detected, the gateway refuses continuation; it does not replay a secret or
manufacture a replacement reasoning trace. Existing egress and checkpoint
redaction still apply. This is not permission to move reasoning between
provider trust domains. See https://api-docs.deepseek.com/guides/thinking_mode/
and https://api-docs.deepseek.com/api/list-models/.

Regression coverage includes fragmented SSE reasoning replay, governance
refusal, and exact reasoning history observed in subsequent HTTP requests
for both three-case engineering suites using scripted reference solutions.
The secret-backed workflow now performs authenticated model discovery
before sending any repository context, without printing the key or
provider response. These protocol tests are not a live DeepSeek score.
