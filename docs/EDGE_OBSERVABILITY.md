# Edge application observability

Native local consumption is the only supported Jani-main telemetry integration. See the [historical implementation](https://github.com/ifinsta/jani/tree/d9e3426b7780fc060a41e51512e824befad3ac5c) for audit and controlled migration only. No production activation or remote execution grant.

## Replacement candidate — local summary consumption

Edge is the operational telemetry runtime owner. The standalone legacy probe/gateway has been removed from Jani main. The new local summary reader is opt-in, not a production integration or a replacement collector. It reads bounded JSON on stdin, validates exact tenant/device/stream/epoch against operator-supplied values, rejects duplicate or unknown fields, and emits only operational counters. For a trusted operator-provisioned Edge export:

```sh
edge-telemetry-inspect DB TENANT DEVICE STREAM EPOCH | python tools/edge_telemetry_summary.py TENANT DEVICE STREAM EPOCH
```

Use a shell that checks both pipeline exit statuses, or capture the successful export in an owner-controlled file. The summary is neither a cryptographic receipt nor an authority grant; the reader cannot independently authenticate its source. No automatic execution, remediation or policy changes. Existing deployed legacy services are not changed by this source retirement. Preserve their data and use the pinned historical revision for authorized offline migration only. Python unit tests and actual candidate Edge output consumption passed in an isolated Runpod drill. No private trust implementation or signing keys are included in this public repository.

## Direct local native consumer

The operator can invoke `python tools/edge_telemetry_summary.py TENANT DEVICE STREAM EPOCH --inspect /absolute/path/edge-telemetry-inspect --db /absolute/path/native.db`. This invokes a locally provisioned trusted inspector without shell, enforces a deadline, checks exact expected scope and bounded output, and fails closed on errors. It is not a remote agent command, does not grant permissions, and requires local OS read permission to the Edge database. Actual native collection service cycle and direct inspection verified on Runpod; existing deployed services and governed execution unchanged. No production activation or retirement approval.
