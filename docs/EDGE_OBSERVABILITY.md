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
