#!/usr/bin/env python3
"""Operator-only preregistration and external signed evidence import."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

import lab_protocol_v2 as protocol
import lab_registry as registry
import lab_runner as runner

MAX_INPUT = 16 * 1024 * 1024
MAX_OUTPUT = 65536


class ExecutionError(Exception):
    pass


def connect(path, create=False):
    path = Path(path).absolute()
    if path.is_symlink():
        raise ExecutionError("redirected database")
    if create:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    if not path.is_file():
        raise ExecutionError("initialize the execution database first")
    db = sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, isolation_level=None)
    if create:
        db.executescript("""CREATE TABLE experiments (id TEXT PRIMARY KEY, pin TEXT UNIQUE NOT NULL, plan BLOB NOT NULL, status TEXT NOT NULL CHECK(status IN ('running','completed','aborted')), bundle BLOB, signature BLOB, public_key BLOB, error TEXT);
        CREATE TABLE trials (id TEXT PRIMARY KEY, experiment TEXT NOT NULL REFERENCES experiments(id));""")
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("CREATE TABLE IF NOT EXISTS external_reservation (experiment TEXT PRIMARY KEY REFERENCES experiments(id), plan_pin TEXT NOT NULL UNIQUE)")
    return db


def discovery_check(db, plan, verify):
    plans, records, _, _ = registry.scan(db)
    item = records.get(plan["discoveryEvidenceSha256"])
    if item is None:
        raise ExecutionError("discovery evidence absent")
    original = plans[item["planSha256"]]
    fresh = verify(registry.unpack(item["raw"]))
    if fresh != item["evaluation"] or registry.binding(original, item["planSha256"], fresh) != item["outcome"] or item["outcome"] != "objective_supported":
        raise ExecutionError("discovery evidence failed fresh verification")
    objective = {"performance": "stable_performance_improvement", "regression": "stable_regression_fixed"}[plan["objective"]]
    if original["objective"] != objective or fresh["suiteSha256"] != plan["discoverySuiteSha256"] or fresh["baselineRevision"] != plan["baselineSha256"] or fresh["candidateRevision"] != plan["candidateSha256"]:
        raise ExecutionError("confirmation does not match discovery revisions, suite or objective")


def claim(db, plan, raw, pin):
    try:
        db.execute("INSERT INTO experiments(id,pin,plan,status) VALUES(?,?,?,'running')", (plan["experimentId"], pin, raw))
    except sqlite3.IntegrityError as error:
        raise ExecutionError("experiment or plan already claimed; never rerun automatically") from error


def child(adapter, variant, suite, timeout):
    if os.name != "posix":
        raise ExecutionError("trusted adapter execution currently requires POSIX")
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen([sys.executable, "-I", "-S", str(adapter), str(variant), str(suite)], cwd=adapter.parent, env={"PATH": os.defpath, "LANG": "C.UTF-8"}, stdin=subprocess.DEVNULL, stdout=output, stderr=errors, start_new_session=True)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise ExecutionError("trial wall-clock timeout") from error
        finally:
            # Also terminate descendants left in the same process group after a normal exit.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        if process.returncode or output.tell() > MAX_OUTPUT:
            raise ExecutionError("adapter failed or output exceeded limit")
        output.seek(0)
        return protocol.parse(output.read(MAX_OUTPUT+1))


def _trusted_fixture_run(db, raw, pin, inputs, private_key, public_key, verify_discovery, execute):
    """Legacy data-only test fixture; never use with untrusted candidate code."""
    p = protocol.plan_from(raw, pin)
    key = Path(private_key).resolve(strict=True)
    if protocol.sha(public_key) != p["verifierKeySha256"]:
        raise ExecutionError("public key does not match plan")
    actual_public = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"], timeout=10, stderr=subprocess.DEVNULL)
    if actual_public != public_key:
        raise ExecutionError("private key does not match pinned public key")
    trees = {name: Path(inputs[name]).resolve(strict=True) for name in ("baseline", "candidate", "suite")}
    for tree in trees.values():
        if not tree.is_dir() or key == tree or tree in key.parents:
            raise ExecutionError("source trees must be directories outside signing key storage")
    for name, tree in trees.items():
        for other, path in trees.items():
            if name != other and (tree == path or tree in path.parents or path in tree.parents):
                raise ExecutionError("experiment trees must be disjoint")
    blobs = {}
    for name, field in (("adapter", "evaluatorSha256"), ("environment", "environmentSha256")):
        path = Path(inputs[name]).resolve(strict=True)
        if path == key or any(tree in path.parents for tree in trees.values()):
            raise ExecutionError("adapter, environment and signing key must be external to inputs")
        blobs[name] = protocol.read(path, MAX_INPUT)
        if protocol.sha(blobs[name]) != p[field]:
            raise ExecutionError("pinned experiment input changed: " + name)
    verify_discovery(p)
    with tempfile.TemporaryDirectory(prefix="jani-exec-v2-") as temp:
        root = Path(temp)
        for name, tree in trees.items():
            if runner.copy_and_digest(tree, root/name) != p[name+"Sha256"]:
                raise ExecutionError("pinned experiment input changed: " + name)
        for name, data in blobs.items():
            (root/name).write_bytes(data)
        def check_snapshots():
            with tempfile.TemporaryDirectory(prefix="jani-exec-check-") as check:
                for name in trees:
                    if runner.copy_and_digest(root/name, Path(check)/name) != p[name+"Sha256"]:
                        raise ExecutionError("trusted adapter modified pinned tree")
            for name, data in blobs.items():
                if protocol.sha(protocol.read(root/name, MAX_INPUT)) != protocol.sha(data):
                    raise ExecutionError("trusted adapter modified pinned input")
        claim(db, p, raw, pin)
        try:
            b = {k: p[k] for k in ("version", "experimentId", "evaluatorSha256", "environmentSha256", "suiteSha256")}
            b.update(planSha256=pin, trials=[])
            started = time.monotonic_ns()
            deadline = started + p["budgetMs"] * 1000000
            for i, kind in protocol.schedule(p):
                remaining = deadline - time.monotonic_ns()
                if remaining <= 0:
                    raise ExecutionError("experiment wall-clock budget exhausted")
                # Detect modifications of the snapshots before each launch.
                check_snapshots()
                before = time.monotonic_ns()
                remaining = deadline-before
                if remaining <= 0:
                    raise ExecutionError("experiment wall-clock budget exhausted")
                tests = execute(root/"adapter", root/kind, root/"suite", min(p["timeoutMs"]/1000, remaining/1e9))
                after = time.monotonic_ns()
                ms = max(1, (after-before+999999)//1000000)
                if after > deadline or ms > p["timeoutMs"]:
                    raise ExecutionError("trial or experiment wall-clock budget exceeded")
                if not isinstance(tests, dict) or set(tests) != set(p["testIds"]) or any(v not in ("pass", "fail", "skip") for v in tests.values()):
                    raise ExecutionError("adapter test inventory mismatch")
                b["trials"].append(dict(pair=i, variant=kind, trialId=secrets.token_hex(32), revisionSha256=p[kind+"Sha256"], durationMs=ms, tests=tests))
            check_snapshots()
            if time.monotonic_ns() > deadline:
                raise ExecutionError("experiment wall-clock budget exhausted")
            bundle = json.dumps(b, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
            if len(bundle) > protocol.MAX_BUNDLE:
                raise ExecutionError("bundle exceeds protocol limit")
            message = root/"message"
            message.write_bytes(protocol.DOMAIN+bundle)
            signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key), "-in", str(message)], timeout=10, stderr=subprocess.DEVNULL)
            result = protocol.evaluate(raw, pin, bundle, signature, public_key)
            db.execute("BEGIN IMMEDIATE")
            try:
                db.executemany("INSERT INTO trials VALUES(?,?)", [(t["trialId"], p["experimentId"]) for t in b["trials"]])
                changed = db.execute("UPDATE experiments SET status='completed',bundle=?,signature=?,public_key=? WHERE id=? AND status='running'", (bundle, signature, public_key, p["experimentId"]))
                if changed.rowcount != 1:
                    raise ExecutionError("experiment claim lost")
                db.commit()
            except BaseException:
                db.rollback()
                raise
            return result
        except BaseException:
            db.execute("UPDATE experiments SET status='aborted',error='execution_failed' WHERE id=? AND status='running'", (p["experimentId"],))
            raise


def reserve_external(db, raw, pin, verify_discovery):
    """Record a plan before independent external execution; never launch it."""
    p = protocol.plan_from(raw, pin)
    verify_discovery(p)
    db.execute("BEGIN IMMEDIATE")
    try:
        claim(db, p, raw, pin)
        db.execute("INSERT INTO external_reservation VALUES (?,?)", (p["experimentId"], pin))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return {"experimentId": p["experimentId"], "planSha256": pin,
            "status": "reserved_for_external_execution", "authority": "none",
            "executionStarted": False, "autoApplied": False}


def import_external(db, raw, pin, bundle, signature, public_key, verify_discovery):
    """Verify an independently supplied signature and atomically record evidence."""
    p = protocol.plan_from(raw, pin)
    verify_discovery(p)
    result = protocol.evaluate(raw, pin, bundle, signature, public_key)
    trials = protocol.parse(bundle)["trials"]
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(
            "SELECT e.pin,e.plan,e.status,r.plan_pin FROM experiments e "
            "JOIN external_reservation r ON r.experiment=e.id WHERE e.id=?",
            (p["experimentId"],),
        ).fetchone()
        if row != (pin, raw, "running", pin):
            raise ExecutionError("matching unused external reservation required")
        db.executemany("INSERT INTO trials VALUES (?,?)",
                       [(t["trialId"], p["experimentId"]) for t in trials])
        changed = db.execute(
            "UPDATE experiments SET status='completed',bundle=?,signature=?,public_key=? "
            "WHERE id=? AND status='running'",
            (bundle, signature, public_key, p["experimentId"]),
        )
        if changed.rowcount != 1:
            raise ExecutionError("external reservation lost")
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return dict(result, evidenceOrigin="external_signed_import",
                artifactEvidenceVerified=False, promotionAuthorized=False)


def history(db):
    rows = []
    for eid, pin, raw, status, bundle, sig, key in db.execute("SELECT id,pin,plan,status,bundle,signature,public_key FROM experiments ORDER BY id LIMIT 1001"):
        if len(rows) >= 1000:
            raise ExecutionError("history exceeds review limit")
        p = protocol.plan_from(raw, pin)
        if eid != p["experimentId"]:
            raise ExecutionError("stored experiment identity mismatch")
        result = protocol.evaluate(raw, pin, bundle, sig, key) if status == "completed" else None
        if result is not None:
            stored = {r[0] for r in db.execute("SELECT id FROM trials WHERE experiment=?", (eid,))}
            if stored != {t["trialId"] for t in protocol.parse(bundle)["trials"]}:
                raise ExecutionError("trial index mismatch")
        rows.append({"id": eid, "planSha256": pin, "objective": p["objective"], "status": status, "result": result})
    return rows


def hypotheses(rows):
    """Deterministic research suggestions; no model, no execution, no authority."""
    out = []
    for row in rows:
        r = row["result"]
        if row["status"] != "completed":
            code, text = "investigate_interruption", "Investigate the failed or interrupted experiment before proposing a new plan."
        elif any(not p["comparable"] for p in r["comparisons"]):
            code, text = "restore_comparability", "Investigate failing or skipped tests and restore matched coverage before benchmarking."
        elif r["conditionalThresholdEvidence"]:
            code, text = "independent_replication", "Test whether the observed threshold success replicates on an independently selected suite and host."
        else:
            code, text = "investigate_variation", "Investigate variation or inadequate effect size with a new preregistered experiment; do not select favorable trials."
        hid = protocol.sha(("jani-lab/hypothesis/v1\0"+row["id"]+code).encode())
        out.append({"hypothesisId": hid, "experimentId": row["id"], "planSha256": row["planSha256"], "bundleSha256": r["bundleSha256"] if r else None, "code": code, "hypothesis": text, "requiresHumanApproval": True, "autoApplied": False})
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "history", "hypotheses"):
        sub.add_parser(name)
    # Keep the legacy command recognizable, but fail before opening any key
    # or launching a candidate. Private keys are never accepted by the new CLI.
    sub.add_parser("run")
    for name in ("reserve-external", "import-external"):
        cmd = sub.add_parser(name)
        for arg in ("plan", "plan-sha256", "discovery-registry", "jani", "jani-sha256", "state-dir", "lab-key"):
            cmd.add_argument("--"+arg, required=True)
        if name == "import-external":
            for arg in ("bundle", "signature", "public-key"):
                cmd.add_argument("--"+arg, required=True)
    args = parser.parse_args()
    if args.command == "run":
        raise ExecutionError("local candidate execution with signing credentials retired; reserve and import externally signed evidence")
    with closing(connect(args.registry, args.command == "init")) as db:
        if args.command == "init":
            result = {"status": "initialized"}
        elif args.command in ("history", "hypotheses"):
            rows = history(db)
            result = {"trust": "local_history_signatures_rechecked", "items": hypotheses(rows) if args.command == "hypotheses" else rows, "autoApplied": False}
        else:
            with closing(registry.connect(args.discovery_registry)) as discovery:
                def check(p):
                    discovery_check(discovery, p, lambda raw: registry.verifier(args.jani, args.jani_sha256, args.state_dir, args.lab_key, raw))
                raw = protocol.read(args.plan, protocol.MAX_PLAN)
                if args.command == "reserve-external":
                    result = reserve_external(db, raw, args.plan_sha256, check)
                else:
                    result = import_external(db, raw, args.plan_sha256,
                        protocol.read(args.bundle, protocol.MAX_BUNDLE),
                        protocol.read(args.signature, 64), protocol.read(args.public_key, 44), check)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (ExecutionError, protocol.ProtocolError, registry.RegistryError, runner.TrialError, OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        raise SystemExit(f"jani-lab-execution: {error}") from None
