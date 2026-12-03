#!/usr/bin/env python3
"""Read an explicitly supplied local Edge summary, not an authorization token."""
import argparse
import json
import re
import sys

MAX_BYTES = 8192
MAX_INT = (1 << 63) - 1
SCHEMA = "edge.telemetry.summary/1"

def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate_field")
        result[key] = value
    return result

def identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:\-]{1,200}", value) is not None

def positive(value):
    return type(value) is int and 1 <= value <= MAX_INT

def decode(raw, tenant, device, stream, epoch):
    """Expected scope comes from the local operator, not from the summary."""
    if not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("summary_bounds")
    if not all(identifier(v) for v in (tenant, device, stream)) or not positive(epoch):
        raise ValueError("expected_scope")
    data = json.loads(raw, object_pairs_hook=pairs)
    if not isinstance(data, dict) or set(data) != {"schema", "scope", "accepted", "last_sequence"}:
        raise ValueError("summary_shape")
    scope = data["scope"]
    if data["schema"] != SCHEMA or not isinstance(scope, dict) or set(scope) != {"tenant", "device", "stream", "epoch"}:
        raise ValueError("summary_schema")
    if not positive(scope["epoch"]) or scope != {"tenant": tenant, "device": device, "stream": stream, "epoch": epoch}:
        raise ValueError("summary_scope")
    accepted, last = data["accepted"], data["last_sequence"]
    if type(accepted) is not int or type(last) is not int or not 0 <= accepted == last <= MAX_INT:
        raise ValueError("summary_counts")
    return data

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tenant")
    parser.add_argument("device")
    parser.add_argument("stream")
    parser.add_argument("epoch", type=int)
    args = parser.parse_args()
    try:
        data = decode(sys.stdin.buffer.read(MAX_BYTES + 1), args.tenant, args.device, args.stream, args.epoch)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        print("Edge telemetry summary rejected", file=sys.stderr)
        return 1
    # No policy, execution, remediation, gateway or credential side effect.
    print(json.dumps(data, separators=(",", ":"), sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
