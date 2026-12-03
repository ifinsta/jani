# Edge application observability pilot

Status: source-only integration, not a verified deployment. Jani's existing
JSMT/1 transport and device authentication are unchanged. A local Edge sidecar
emits validated numeric observations as JSON logs. Enroll the probe using
the existing approved PKI and configure an explicit service named
`edge-telemetry` with its dedicated authorized log source (file or systemd
journal). Do not mix raw application logs with this source. The operator
must restrict that source to the Edge receiver and approved local producer
group; device authentication does not attest that every log is truthful.

The gateway projects a validated subset of these logs into
`edge_observation_samples` in the same SQLite transaction as raw accepted
envelopes. Tenant/device scope comes only from the authenticated envelope;
the fixed schema rejects additional fields and unknown metric names. This
does not grant any remote execution rights. Raw logs that do not satisfy the
projection are still handled by existing log policy.

`jani-gateway inspect --db <database> --tenant <tenant>` includes
`edge_sampled_observations`: count, average and maximum duration by name
for retained accepted samples. This is a privileged local operator command,
not a public endpoint or Jani-agent authorization grant. Counts are not
unsampled request totals or complete audit evidence. The gateway must start
with the updated schema before running inspect on an old database.

Required before production: exact Core→Edge→probe→gateway e2e test, mTLS
authentication and wrong-tenant tests, loss/duplicate and saturation
reconciliation, durable Edge spool, retention/rotation and recovery,
operational alerting/authorized Jani intelligence and remediations with
approval policy. No source-only result constitutes runtime certification.

## Replacement candidate — local summary consumption

Edge is the intended telemetry runtime owner; the existing probe/gateway are legacy until an approved migration. The new local summary reader is opt-in, not a production integration or a replacement collector. It reads bounded JSON on stdin, validates exact tenant/device/stream/epoch against operator-supplied values, rejects duplicate or unknown fields, and emits only operational counters. For a trusted operator-provisioned Edge export:

```sh
edge-telemetry-inspect DB TENANT DEVICE STREAM EPOCH | python tools/edge_telemetry_summary.py TENANT DEVICE STREAM EPOCH
```

Use a shell that checks both pipeline exit statuses, or capture the successful export in an owner-controlled file. The summary is neither a cryptographic receipt nor an authority grant; the reader cannot independently authenticate its source. No automatic execution, remediation or policy changes. The legacy service remains unchanged pending full payload parity, durable producer and deployment migration, independent review and rollback qualification. Python unit tests and actual candidate Edge output consumption passed in an isolated Runpod drill. No private trust implementation or signing keys are included in this public repository.

## Direct local native consumer

The operator can invoke `python tools/edge_telemetry_summary.py TENANT DEVICE STREAM EPOCH --inspect /absolute/path/edge-telemetry-inspect --db /absolute/path/native.db`. This invokes a locally provisioned trusted inspector without shell, enforces a deadline, checks exact expected scope and bounded output, and fails closed on errors. It is not a remote agent command, does not grant permissions, and requires local OS read permission to the Edge database. Actual native collection service cycle and direct inspection verified on Runpod; legacy deployment and governed execution unchanged. No production activation or retirement approval.
