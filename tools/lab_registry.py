#!/usr/bin/env python3
"""Trusted local Jani Lab registry; never install as a model-callable tool."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
from contextlib import closing

MAX_EVENTS = 1000
MAX_EVENT = 128 * 1024
GENESIS = "0" * 64
DOMAIN = b"jani-lab/registry/v1\0"
OBJECTIVES = ("stable_regression_fixed", "stable_performance_improvement")


class RegistryError(Exception):
    pass


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise RegistryError("duplicate JSON field")
        result[key] = value
    return result


def parse(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise RegistryError("invalid JSON") from error


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def read(path, limit):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise RegistryError("expected a regular, non-symlink file")
    with path.open("rb") as file:
        raw = file.read(limit + 1)
    if len(raw) > limit:
        raise RegistryError("input exceeds size limit")
    return raw


def plan_from(raw, pin):
    if len(raw) > 16384 or not digest(pin) or sha(raw) != pin:
        raise RegistryError("plan digest mismatch or size limit exceeded")
    plan = parse(raw)
    keys = set("version scenarioLabel hypothesis objective tenantId sourceRunId findingId keyId image expectedTests timeoutSeconds baselineSha256 candidateSha256 suiteSha256 runnerSha256".split())
    if not isinstance(plan, dict) or set(plan) != keys:
        raise RegistryError("invalid plan schema")
    if plan["version"] != "jani-lab/plan/v1" or plan["tenantId"] != "local" or plan["objective"] not in OBJECTIVES:
        raise RegistryError("unsupported plan version, tenant or objective")
    for key, limit in (("scenarioLabel", 128), ("hypothesis", 2048)):
        if not isinstance(plan[key], str) or not plan[key].strip() or len(plan[key]) > limit:
            raise RegistryError("invalid plan text")
    for key, pattern in (("sourceRunId", r"[A-Za-z0-9_.-]{1,128}"), ("findingId", r"mir-[a-f0-9]{24}"), ("keyId", r"[A-Za-z0-9_.-]{1,64}"), ("image", r"[A-Za-z0-9./_:-]+@sha256:[a-f0-9]{64}")):
        if not isinstance(plan[key], str) or not re.fullmatch(pattern, plan[key]):
            raise RegistryError("invalid plan identifier or image")
    for key in ("baselineSha256", "candidateSha256", "suiteSha256", "runnerSha256"):
        if not digest(plan[key]):
            raise RegistryError("invalid plan input digest")
    if plan["baselineSha256"] == plan["candidateSha256"]:
        raise RegistryError("identical baseline and candidate")
    for key, low, high in (("expectedTests", 10, 100000), ("timeoutSeconds", 10, 3600)):
        if type(plan[key]) is not int or not low <= plan[key] <= high:
            raise RegistryError("invalid plan bounds")
    return plan


def binding(plan, pin, result):
    environment = sha((plan["image"] + "|network=none|readonly|no-new-privileges|pids=256|mem=2g|cpus=2").encode())
    expected = {"version": "jani-lab/v1", "tenantId": plan["tenantId"],
                "sourceRunId": plan["sourceRunId"], "findingId": plan["findingId"],
                "scenarioId": pin, "baselineRevision": plan["baselineSha256"],
                "candidateRevision": plan["candidateSha256"], "suiteSha256": plan["suiteSha256"],
                "evaluatorSha256": plan["runnerSha256"], "environmentSha256": environment,
                "verifierKeyId": plan["keyId"], "expectedTestsPerTrial": plan["expectedTests"],
                "repetitions": 3, "signatureVerified": True, "requiresHumanApproval": True, "autoApplied": False}
    if not isinstance(result, dict) or any(type(result.get(k)) is not type(v) or result[k] != v for k, v in expected.items()):
        raise RegistryError("Jani result does not match registered plan")
    reason = result.get("reason")
    decision = result.get("decision")
    if not digest(result.get("evidenceDigest")) or not ((reason in OBJECTIVES and decision == "review_candidate") or (reason == "improvement_not_demonstrated" and decision == "not_proven")):
        raise RegistryError("invalid advisory evaluation result")
    return "objective_supported" if reason == plan["objective"] else "objective_not_demonstrated"


def verifier(binary, binary_pin, state, key, raw):
    binary = Path(binary).absolute()
    state = Path(state).resolve(strict=True)
    if binary.is_symlink() or not binary.is_file() or not digest(binary_pin):
        raise RegistryError("invalid trusted Jani executable or pin")
    with binary.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != binary_pin:
            raise RegistryError("Jani executable digest mismatch")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}:[a-f0-9]{64}", key):
        raise RegistryError("expected one verifier public key")
    with tempfile.TemporaryDirectory(prefix="jani-registry-") as temp:
        path = Path(temp) / "trials.json"
        path.write_bytes(raw)
        process = subprocess.run([str(binary), "lab", "evaluate", str(path), "--state-dir", str(state), "--lab-key", key], cwd=temp, capture_output=True, timeout=60, check=False)
        if process.returncode or len(process.stdout) > MAX_EVENT:
            raise RegistryError("Jani rejected evidence or returned oversized output")
        return parse(process.stdout)


def connect(path, create=False):
    path = Path(path).absolute()
    if path.is_symlink():
        raise RegistryError("registry must not be a symlink")
    if create:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    if not path.is_file():
        raise RegistryError("registry must be initialized first")
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
    if create:
        db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, payload BLOB NOT NULL, digest TEXT NOT NULL UNIQUE)")
    return db


def event_hash(seq, previous, raw):
    return sha(DOMAIN + seq.to_bytes(8, "big") + bytes.fromhex(previous) + raw)


def unpack(value):
    return base64.b64decode(value, validate=True)


def scan(db):
    plans, records = {}, {}
    previous, count = GENESIS, 0
    for seq, parent, size, raw, stored in db.execute("SELECT seq,previous,length(payload),CASE WHEN length(payload)<=? THEN payload ELSE NULL END,digest FROM events ORDER BY seq LIMIT ?", (MAX_EVENT, MAX_EVENTS + 1)):
        count += 1
        if count > MAX_EVENTS or seq != count or parent != previous or size is None or size > MAX_EVENT or not isinstance(raw, bytes) or stored != event_hash(seq, previous, raw):
            raise RegistryError("registry chain or bounds invalid")
        item = parse(raw)
        kind, pin = item["kind"], item["planSha256"]
        if kind == "plan":
            if pin in plans:
                raise RegistryError("duplicate plan")
            plans[pin] = plan_from(unpack(item["raw"]), pin)
        elif kind == "result":
            if pin not in plans or sha(unpack(item["raw"])) != item["receiptSha256"] or not digest(item["binarySha256"]):
                raise RegistryError("unbound registry result")
            receipt_from(unpack(item["raw"]))
            result = item["evaluation"]
            eid = result["evidenceDigest"]
            if eid in records or binding(plans[pin], pin, result) != item["outcome"]:
                raise RegistryError("duplicate or inconsistent result")
            records[eid] = item
        else:
            raise RegistryError("unknown registry event")
        previous = stored
    return plans, records, previous, count


def append(db, item, head, count):
    raw = encode(item)
    if count >= MAX_EVENTS or len(raw) > MAX_EVENT:
        raise RegistryError("registry capacity exceeded")
    new_head = event_hash(count + 1, head, raw)
    db.execute("INSERT INTO events VALUES (?,?,?,?)", (count + 1, head, raw, new_head))
    return new_head


def register(db, raw, pin):
    plan_from(raw, pin)
    db.execute("BEGIN IMMEDIATE")
    try:
        plans, _, head, count = scan(db)
        if pin in plans:
            raise RegistryError("plan already registered")
        new_head = append(db, {"kind": "plan", "planSha256": pin, "raw": base64.b64encode(raw).decode()}, head, count)
        db.commit()
        return new_head
    except BaseException:
        db.rollback()
        raise


def receipt_from(raw):
    if len(raw) > 65536:
        raise RegistryError("receipt exceeds size limit")
    receipt = parse(raw)
    if not isinstance(receipt, dict):
        raise RegistryError("invalid receipt object")
    for kind in ("baseline", "candidate"):
        trials = receipt.get(kind)
        if not isinstance(trials, list) or len(trials) != 3:
            raise RegistryError("expected three receipts per variant")
        for trial in trials:
            signature = trial.get("signature") if isinstance(trial, dict) else None
            if not isinstance(signature, str) or not re.fullmatch(r"[a-f0-9]{128}", signature):
                raise RegistryError("receipt signatures must use canonical lowercase hex")
    return receipt


def record(db, pin, raw, binary_pin, verify):
    if len(raw) > 65536 or not digest(binary_pin):
        raise RegistryError("invalid receipt size or verifier pin")
    receipt_from(raw)
    plans, _, _, _ = scan(db)
    if pin not in plans:
        raise RegistryError("register the plan before importing evidence")
    result = verify(raw)
    outcome = binding(plans[pin], pin, result)
    db.execute("BEGIN IMMEDIATE")
    try:
        plans, records, head, count = scan(db)
        if pin not in plans or result["evidenceDigest"] in records:
            raise RegistryError("missing plan or duplicate signed evidence")
        item = {"kind": "result", "planSha256": pin, "receiptSha256": sha(raw), "binarySha256": binary_pin, "raw": base64.b64encode(raw).decode(), "evaluation": result, "outcome": binding(plans[pin], pin, result)}
        new_head = append(db, item, head, count)
        db.commit()
        return {"head": new_head, "evidenceDigest": result["evidenceDigest"], "outcome": outcome, "autoApplied": False}
    except BaseException:
        db.rollback()
        raise


def history(db, expected_head=None):
    plans, records, head, count = scan(db)
    if expected_head is not None and expected_head != head:
        raise RegistryError("registry does not match externally retained head")
    return {"head": head, "events": count, "trust": "historical_not_reverified", "experiments": [{"planSha256": pin, "hypothesis": plan["hypothesis"], "objective": plan["objective"], "findingId": plan["findingId"], "results": [{"evidenceDigest": eid, "outcome": item["outcome"], "receiptSha256": item["receiptSha256"]} for eid, item in records.items() if item["planSha256"] == pin]} for pin, plan in plans.items()], "autoApplied": False}


def recheck(db, eid, verify):
    plans, records, head, _ = scan(db)
    if eid not in records:
        raise RegistryError("unknown evidence digest")
    item = records[eid]
    result = verify(unpack(item["raw"]))
    outcome = binding(plans[item["planSha256"]], item["planSha256"], result)
    if result != item["evaluation"] or outcome != item["outcome"]:
        raise RegistryError("fresh evaluation differs from stored evaluation")
    return {"head": head, "evidenceDigest": eid, "outcome": outcome, "trust": "reverified_by_jani", "autoApplied": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    p = sub.add_parser("register")
    p.add_argument("plan", type=Path)
    p.add_argument("--plan-sha256", required=True)
    p = sub.add_parser("history")
    p.add_argument("--expected-head")
    for cmd in ("record", "recheck"):
        p = sub.add_parser(cmd)
        p.add_argument("--jani", type=Path, required=True)
        p.add_argument("--jani-sha256", required=True)
        p.add_argument("--state-dir", type=Path, required=True)
        p.add_argument("--lab-key", required=True)
        if cmd == "record":
            p.add_argument("receipt", type=Path)
            p.add_argument("--plan-sha256", required=True)
        else:
            p.add_argument("evidence_digest")
    args = parser.parse_args()
    with closing(connect(args.registry, args.command == "init")) as db:
        if args.command == "init":
            result = {"head": GENESIS, "events": 0}
        elif args.command == "register":
            result = {"head": register(db, read(args.plan, 16384), args.plan_sha256)}
        elif args.command == "history":
            result = history(db, args.expected_head)
        else:
            def verify(raw):
                return verifier(args.jani, args.jani_sha256, args.state_dir, args.lab_key, raw)
            if args.command == "record":
                result = record(db, args.plan_sha256, read(args.receipt, 65536), args.jani_sha256, verify)
            else:
                result = recheck(db, args.evidence_digest, verify)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (RegistryError, OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        raise SystemExit(f"jani-lab-registry: {error}") from None
