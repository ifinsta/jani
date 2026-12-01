#!/usr/bin/env python3
"""Operator-reviewed recursive research lineage; never changes code or authority."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess

import lab_protocol_v2 as protocol

VERSION = "jani-lab/lineage/v1"
REVIEW_DOMAIN = b"jani-lab/lineage-review/v1\0"
LIMIT = 65536


class LineageError(Exception):
    pass


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def config(raw, pin):
    if len(raw) > LIMIT or protocol.sha(raw) != pin:
        raise LineageError("campaign pin mismatch")
    c = protocol.parse(raw)
    protocol.exact(c, "version campaignId initialBaseline benchmarkSuite benchmarkInventory benchmarkEvaluator benchmarkEnvironment primaryKey replicaKey reviewKey thresholdBps minPairs maxCycles maxRecordedPairs")
    if c["version"] != VERSION:
        raise LineageError("unsupported campaign")
    for k in ("campaignId", "initialBaseline", "benchmarkSuite", "benchmarkInventory", "benchmarkEvaluator", "benchmarkEnvironment", "primaryKey", "replicaKey", "reviewKey"):
        if not protocol.digest(c[k]):
            raise LineageError("invalid campaign digest")
    if len({c[k] for k in ("primaryKey", "replicaKey", "reviewKey")}) != 3:
        raise LineageError("review and experiment keys must differ")
    protocol.number(c["thresholdBps"], 1000, 9999)
    protocol.number(c["minPairs"], 6, 40)
    protocol.number(c["maxCycles"], 1, 20)
    protocol.number(c["maxRecordedPairs"], 2*c["minPairs"], 1600)
    return c


def connect(path, pin, create=False):
    path = Path(path).absolute()
    if path.is_symlink():
        raise LineageError("redirected lineage store")
    if create:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
    if not path.is_file():
        raise LineageError("initialize lineage first")
    db = sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, isolation_level=None)
    try:
        if create:
            db.executescript("CREATE TABLE campaign(pin TEXT NOT NULL); CREATE TABLE reviews(seq INTEGER PRIMARY KEY, payload BLOB NOT NULL, signature BLOB NOT NULL, head TEXT NOT NULL UNIQUE);")
            db.execute("INSERT INTO campaign VALUES (?)", (pin,))
        if db.execute("SELECT pin FROM campaign").fetchall() != [(pin,)]:
            raise LineageError("campaign store mismatch")
        return db
    except BaseException:
        db.close()
        raise


def initial(c, pin):
    return {"head": protocol.sha(b"jani-lab/lineage-genesis/v1\0"+bytes.fromhex(pin)), "baseline": c["initialBaseline"], "stack": [c["initialBaseline"]], "seen": {c["initialBaseline"]}, "experiments": set(), "trialIds": set(), "replicaSuites": set(), "cycles": 0, "pairs": 0, "events": 0}


def apply(c, pin, state, d):
    protocol.exact(d, "version campaignSha256 previousHead action baseline candidate evidence")
    if d["version"] != VERSION or d["campaignSha256"] != pin or d["previousHead"] != state["head"] or d["baseline"] != state["baseline"]:
        raise LineageError("stale or mismatched review")
    action = d["action"]
    candidate = d["candidate"]
    evidence = d["evidence"]
    if not protocol.digest(candidate):
        raise LineageError("invalid candidate")
    if action == "rollback":
        if evidence != [] or len(state["stack"]) < 2 or candidate != state["stack"][-2]:
            raise LineageError("rollback must select immediate reviewed predecessor")
        state["stack"].pop()
        state["baseline"] = candidate
    elif action in ("accept", "reject"):
        if candidate in state["seen"] or state["cycles"] >= c["maxCycles"] or not isinstance(evidence, list) or len(evidence) != 2:
            raise LineageError("candidate replay or cycle limit")
        ids, trials = set(), set()
        for e, key in zip(evidence, (c["primaryKey"], c["replicaKey"])):
            protocol.exact(e, "experimentId planSha256 bundleSha256 suiteSha256 environmentSha256 evaluatorSha256 verifierKeySha256 pairs trialIds favorable")
            for field in ("experimentId", "planSha256", "bundleSha256", "suiteSha256", "environmentSha256", "evaluatorSha256", "verifierKeySha256"):
                if not protocol.digest(e[field]):
                    raise LineageError("invalid evidence digest")
            n = protocol.number(e["pairs"], c["minPairs"], 40)
            t = e["trialIds"]
            if e["verifierKeySha256"] != key or type(e["favorable"]) is not bool or not isinstance(t, list) or len(t) != 2*n or any(not protocol.digest(x) for x in t) or len(set(t)) != len(t) or trials.intersection(t):
                raise LineageError("invalid or repeated evidence")
            ids.add(e["experimentId"])
            trials.update(t)
        a, b = evidence
        if len(ids) != 2 or ids & state["experiments"] or trials & state["trialIds"] or a["suiteSha256"] != c["benchmarkSuite"] or a["evaluatorSha256"] != c["benchmarkEvaluator"] or a["environmentSha256"] != c["benchmarkEnvironment"] or b["suiteSha256"] == a["suiteSha256"] or b["suiteSha256"] in state["replicaSuites"] or a["environmentSha256"] == b["environmentSha256"] or a["evaluatorSha256"] == b["evaluatorSha256"]:
            raise LineageError("replication or replay requirements not met")
        pairs = sum(e["pairs"] for e in evidence)
        if state["pairs"] + pairs > c["maxRecordedPairs"]:
            raise LineageError("recorded pair allowance exceeded")
        if action == "accept" and not all(e["favorable"] for e in evidence):
            raise LineageError("both experiments must support improvement")
        state["seen"].add(candidate)
        state["experiments"].update(ids)
        state["trialIds"].update(trials)
        state["replicaSuites"].add(b["suiteSha256"])
        state["pairs"] += pairs
        state["cycles"] += 1
        if action == "accept":
            state["stack"].append(candidate)
            state["baseline"] = candidate
    else:
        raise LineageError("unknown review action")
    state["events"] += 1
    if state["events"] > 2*c["maxCycles"]:
        raise LineageError("review limit exceeded")


def scan(db, c, pin, review_key):
    if protocol.sha(review_key) != c["reviewKey"]:
        raise LineageError("wrong pinned reviewer key")
    state = initial(c, pin)
    for seq, raw, sig, head in db.execute("SELECT seq, CASE WHEN length(payload)<=? THEN payload END, CASE WHEN length(signature)=64 THEN signature END, head FROM reviews ORDER BY seq LIMIT ?", (LIMIT, 2*c["maxCycles"]+1)):
        if seq != state["events"]+1 or not isinstance(raw, bytes) or not isinstance(sig, bytes) or head != protocol.sha(REVIEW_DOMAIN+raw+sig):
            raise LineageError("invalid review chain")
        protocol.verify_signature(REVIEW_DOMAIN+raw, sig, review_key, c["reviewKey"])
        apply(c, pin, state, protocol.parse(raw))
        state["head"] = head
    return state


def evidence_from(db, c, state, eid, key_pin, primary):
    if not protocol.digest(eid):
        raise LineageError("invalid experiment ID")
    row = db.execute("SELECT pin,plan,status,bundle,signature,public_key FROM experiments WHERE id=?", (eid,)).fetchone()
    if not row or row[2] != "completed":
        raise LineageError("completed experiment required")
    pin, raw, _, bundle, sig, key = row
    # New research decisions must use evidence from the external import path.
    # Legacy signed rows remain historical observations, not new baselines.
    try:
        reservation = db.execute("SELECT plan_pin FROM external_reservation WHERE experiment=?", (eid,)).fetchone()
    except sqlite3.OperationalError as error:
        raise LineageError("external evidence registry required") from error
    if reservation != (pin,):
        raise LineageError("completed external reservation required")
    p = protocol.plan_from(raw, pin)
    if p["experimentId"] != eid or p["baselineSha256"] != state["baseline"] or p["verifierKeySha256"] != key_pin or p["objective"] != "performance" or p["thresholdBps"] != c["thresholdBps"] or p["pairs"] < c["minPairs"] or p["familySize"] < 2*c["maxCycles"]:
        raise LineageError("experiment does not match campaign baseline, key or threshold")
    if primary and (p["suiteSha256"] != c["benchmarkSuite"] or p["evaluatorSha256"] != c["benchmarkEvaluator"] or p["environmentSha256"] != c["benchmarkEnvironment"] or protocol.sha(encode(p["testIds"])) != c["benchmarkInventory"]):
        raise LineageError("fixed benchmark inventory changed")
    result = protocol.evaluate(raw, pin, bundle, sig, key)
    trial_ids = sorted(t["trialId"] for t in protocol.parse(bundle)["trials"])
    if set(trial_ids) != {r[0] for r in db.execute("SELECT id FROM trials WHERE experiment=?", (eid,))}:
        raise LineageError("experiment trial index mismatch")
    return p["candidateSha256"], {"experimentId": eid, "planSha256": pin, "bundleSha256": result["bundleSha256"], "suiteSha256": p["suiteSha256"], "environmentSha256": p["environmentSha256"], "evaluatorSha256": p["evaluatorSha256"], "verifierKeySha256": key_pin, "pairs": p["pairs"], "trialIds": trial_ids, "favorable": result["conditionalThresholdEvidence"]}


def prepare(c, pin, state, action, db=None, primary=None, replica=None):
    if action == "rollback":
        candidate, evidence = state["stack"][-2] if len(state["stack"]) > 1 else None, []
    elif action in ("accept", "reject") and db is not None:
        a, x = evidence_from(db, c, state, primary, c["primaryKey"], True)
        b, y = evidence_from(db, c, state, replica, c["replicaKey"], False)
        if a != b:
            raise LineageError("replication candidate mismatch")
        candidate, evidence = a, [x, y]
    else:
        raise LineageError("valid review action and experiment store required")
    d = {"version": VERSION, "campaignSha256": pin, "previousHead": state["head"], "action": action, "baseline": state["baseline"], "candidate": candidate, "evidence": evidence}
    import copy
    apply(c, pin, copy.deepcopy(state), d)
    return d


def record(db, c, pin, key, raw, sig, expected_head, experiments=None):
    if len(raw) > LIMIT:
        raise LineageError("review too large")
    d = protocol.parse(raw)
    db.execute("BEGIN IMMEDIATE")
    try:
        state = scan(db, c, pin, key)
        if state["head"] != expected_head:
            raise LineageError("retained head mismatch")
        protocol.verify_signature(REVIEW_DOMAIN+raw, sig, key, c["reviewKey"])
        evidence = d["evidence"]
        fresh = prepare(c, pin, state, d["action"], experiments, evidence[0]["experimentId"] if evidence else None, evidence[1]["experimentId"] if evidence else None)
        if encode(fresh) != encode(d):
            raise LineageError("review differs from freshly verified evidence")
        apply(c, pin, state, d)
        head = protocol.sha(REVIEW_DOMAIN+raw+sig)
        db.execute("INSERT INTO reviews VALUES (?,?,?,?)", (state["events"], raw, sig, head))
        db.commit()
        state["head"] = head
        return status(state)
    except BaseException:
        db.rollback()
        raise


def status(state):
    return {"promotionAuthorized": False, "artifactEvidenceVerified": False, "head": state["head"], "researchBaseline": state["baseline"], "reviewedLineage": state["stack"], "cycles": state["cycles"], "recordedPairs": state["pairs"], "events": state["events"], "authority": "none", "autoApplied": False, "next": "operator_review_new_experiment_from_research_baseline"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("ledger", "campaign", "campaign-sha256", "review-key"):
        parser.add_argument("--"+arg, required=True)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("status").add_argument("--expected-head")
    for cmd in ("prepare", "record"):
        p = sub.add_parser(cmd)
        p.add_argument("--expected-head", required=True)
        p.add_argument("--experiments")
        if cmd == "prepare":
            p.add_argument("--action", choices=("accept", "reject", "rollback"), required=True)
            p.add_argument("--primary")
            p.add_argument("--replica")
        else:
            p.add_argument("--review", required=True)
            p.add_argument("--signature", required=True)
    args = parser.parse_args()
    c = config(protocol.read(args.campaign, LIMIT), args.campaign_sha256)
    key = protocol.read(args.review_key, 44)
    if len(key) != 44 or not key.startswith(protocol.ED25519_PREFIX) or protocol.sha(key) != c["reviewKey"]:
        raise LineageError("review key mismatch")
    with closing(connect(args.ledger, args.campaign_sha256, args.command == "init")) as db:
        state = scan(db, c, args.campaign_sha256, key)
        if getattr(args, "expected_head", None) is not None and state["head"] != args.expected_head:
            raise LineageError("retained head mismatch")
        if args.command in ("init", "status"):
            result = status(state)
        else:
            from contextlib import nullcontext
            with (closing(sqlite3.connect(Path(args.experiments).resolve(strict=True).as_uri()+"?mode=ro", uri=True)) if args.experiments else nullcontext(None)) as experiments:
                if args.command == "prepare":
                    result = prepare(c, args.campaign_sha256, state, args.action, experiments, args.primary, args.replica)
                else:
                    result = record(db, c, args.campaign_sha256, key, protocol.read(args.review, LIMIT), protocol.read(args.signature, 64), args.expected_head, experiments)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (LineageError, protocol.ProtocolError, OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, sqlite3.Error, subprocess.SubprocessError) as error:
        raise SystemExit(f"jani-lab-lineage: {error}") from None
