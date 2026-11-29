#!/usr/bin/env python3
"""Jani Lab v2: operator-only confirmatory evidence format and verifier prototype."""
from __future__ import annotations

import argparse
import hashlib
import json
from math import comb
from pathlib import Path
import re
import subprocess
import tempfile

VERSION = "jani-lab/confirm/v2"
DOMAIN = b"jani-lab/confirm/v2\0"
MAX_PLAN = 65536
MAX_BUNDLE = 2 * 1024 * 1024
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")


class ProtocolError(Exception):
    pass


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def exact(obj, fields):
    if not isinstance(obj, dict) or set(obj) != set(fields.split()):
        raise ProtocolError("unexpected or missing fields")


def unique(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ProtocolError("duplicate JSON field")
        out[key] = value
    return out


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def number(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ProtocolError("integer outside protocol bounds")
    return value


def read(path, limit):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ProtocolError("expected regular non-symlink input")
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ProtocolError("input too large")
    return data


def plan_from(raw, pin):
    if len(raw) > MAX_PLAN or not digest(pin) or sha(raw) != pin:
        raise ProtocolError("plan pin mismatch")
    p = parse(raw)
    exact(p, "version experimentId discoveryEvidenceSha256 discoverySuiteSha256 suiteSha256 baselineSha256 candidateSha256 evaluatorSha256 environmentSha256 verifierKeySha256 seed pairs timeoutMs budgetMs familySize objective thresholdBps targetTest testIds")
    if p["version"] != VERSION or p["objective"] not in ("performance", "regression"):
        raise ProtocolError("unsupported version or objective")
    for k in ("experimentId", "discoveryEvidenceSha256", "discoverySuiteSha256", "suiteSha256", "baselineSha256", "candidateSha256", "evaluatorSha256", "environmentSha256", "verifierKeySha256", "seed"):
        if not digest(p[k]):
            raise ProtocolError("invalid digest or experiment identity")
    if p["baselineSha256"] == p["candidateSha256"] or p["suiteSha256"] == p["discoverySuiteSha256"]:
        raise ProtocolError("confirmation requires different revisions and holdout suite digest")
    n = number(p["pairs"], 6, 40)
    timeout = number(p["timeoutMs"], 1, 3600000)
    number(p["budgetMs"], 2*n*timeout, 288000000)
    number(p["familySize"], 1, 100)
    ids = p["testIds"]
    if not isinstance(ids, list) or not 10 <= len(ids) <= 256 or any(not isinstance(t, str) or not re.fullmatch(r"[A-Za-z0-9_./:-]{1,128}", t) for t in ids) or ids != sorted(set(ids)):
        raise ProtocolError("test inventory must be sorted, unique and bounded")
    if p["objective"] == "performance":
        number(p["thresholdBps"], 1, 9999)
        if p["targetTest"] is not None:
            raise ProtocolError("performance plan cannot name a regression target")
    elif type(p["thresholdBps"]) is not int or p["thresholdBps"] != 0 or p["targetTest"] not in ids:
        raise ProtocolError("regression plan requires a pinned target test")
    return p


def schedule(p):
    # Pseudorandom balanced order from an operator-generated preregistered seed.
    n = p["pairs"]
    ranks = sorted(range(n), key=lambda i: hashlib.sha256(b"jani-lab/order/v2\0" + bytes.fromhex(p["seed"]) + i.to_bytes(4, "big")).digest())
    baseline_first = set(ranks[:n//2])
    return [(i, kind) for i in range(n) for kind in (("baseline", "candidate") if i in baseline_first else ("candidate", "baseline"))]


def verify_signature(raw, signature, key, pin):
    if len(key) != 44 or not key.startswith(ED25519_PREFIX) or sha(key) != pin or len(signature) != 64:
        raise ProtocolError("invalid pinned Ed25519 public key or signature")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, value in (("key.der", key), ("message", DOMAIN + raw), ("signature", signature)):
            (root / name).write_bytes(value)
        result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", str(root/"key.der"), "-rawin", "-in", str(root/"message"), "-sigfile", str(root/"signature")], capture_output=True, timeout=10, check=False)
        if result.returncode != 0:
            raise ProtocolError("independent signature rejected")


def evaluate(plan_raw, pin, raw, signature, key):
    p = plan_from(plan_raw, pin)
    if len(raw) > MAX_BUNDLE:
        raise ProtocolError("bundle too large")
    verify_signature(raw, signature, key, p["verifierKeySha256"])
    b = parse(raw)
    exact(b, "version planSha256 experimentId evaluatorSha256 environmentSha256 suiteSha256 trials")
    for field, expected in (("version", VERSION), ("planSha256", pin), ("experimentId", p["experimentId"]), ("evaluatorSha256", p["evaluatorSha256"]), ("environmentSha256", p["environmentSha256"]), ("suiteSha256", p["suiteSha256"])):
        if b[field] != expected:
            raise ProtocolError("bundle binding mismatch")
    order = schedule(p)
    trials = b["trials"]
    if not isinstance(trials, list) or len(trials) != len(order):
        raise ProtocolError("all planned trials must be present")
    nonces, groups = set(), {}
    total = 0
    for trial, (index, variant) in zip(trials, order):
        exact(trial, "pair variant trialId revisionSha256 durationMs tests")
        if number(trial["pair"], index, index) != index or trial["variant"] != variant or trial["revisionSha256"] != p[variant+"Sha256"]:
            raise ProtocolError("trial schedule or revision mismatch")
        nonce = trial["trialId"]
        if not digest(nonce) or nonce in nonces:
            raise ProtocolError("duplicate or invalid trial identity")
        nonces.add(nonce)
        duration = number(trial["durationMs"], 1, p["timeoutMs"])
        total += duration
        tests = trial["tests"]
        if not isinstance(tests, dict) or set(tests) != set(p["testIds"]) or any(value not in ("pass", "fail", "skip") for value in tests.values()):
            raise ProtocolError("test inventory or status mismatch")
        groups[index, variant] = trial
    if total > p["budgetMs"]:
        raise ProtocolError("reported trial budget exceeded")
    wins, rows, safe = 0, [], True
    for i in range(p["pairs"]):
        a, c = groups[i, "baseline"], groups[i, "candidate"]
        at, ct = a["tests"], c["tests"]
        clean = all(x == "pass" for x in ct.values())
        if p["objective"] == "performance":
            comparable = clean and all(x == "pass" for x in at.values())
            win = comparable and 10000*c["durationMs"] <= (10000-p["thresholdBps"])*a["durationMs"]
        else:
            target = p["targetTest"]
            comparable = clean and all(x == "pass" for k, x in at.items() if k != target) and at[target] != "skip"
            win = comparable and at[target] == "fail"
        safe &= comparable
        wins += int(win)
        rows.append({"pair": i, "baselineMs": a["durationMs"], "candidateMs": c["durationMs"], "thresholdMet": win, "comparable": comparable})
    n = p["pairs"]
    # One-sided exact binomial test of threshold success probability > 1/2.
    # Non-wins (including equal durations and failed pairs) remain in denominator.
    tail = sum(comb(n, i) for i in range(wins, n+1)) / 2**n
    adjusted = min(1.0, tail*p["familySize"])
    return {"version": VERSION, "experimentId": p["experimentId"], "planSha256": pin, "bundleSha256": sha(raw), "signatureVerified": True, "pairs": n, "wins": wins, "comparisons": rows, "reportedTrialDurationMs": total, "pValue": tail, "bonferroniPValue": adjusted, "conditionalThresholdEvidence": safe and adjusted <= .05, "statisticalConfirmation": False, "requiresHumanApproval": True, "autoApplied": False, "limitations": ["Signed inventory is a verifier assertion, not proof of honest test execution.", "Distinct suite digest does not establish independent holdout data.", "Independence, seed provenance and complete experiment-family reporting require external review.", "No Mirror verification, persistent replay cache, live runner, enforced resource budget or v1 registry integration."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("schedule")
    check = sub.add_parser("evaluate")
    for arg in ("bundle", "signature", "public-key"):
        check.add_argument("--"+arg, required=True)
    args = parser.parse_args()
    raw = read(args.plan, MAX_PLAN)
    if args.command == "schedule":
        result = {"version": VERSION, "planSha256": args.plan_sha256, "order": schedule(plan_from(raw, args.plan_sha256))}
    else:
        result = evaluate(raw, args.plan_sha256, read(args.bundle, MAX_BUNDLE), read(args.signature, 64), read(args.public_key, 44))
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (ProtocolError, OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError) as error:
        raise SystemExit(f"jani-lab-v2: {error}") from None
