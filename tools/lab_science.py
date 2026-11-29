#!/usr/bin/env python3
"""Exploratory paired analysis of freshly reverified Jani Lab registry evidence."""
from __future__ import annotations

import argparse
from contextlib import closing
import json
from math import comb
from pathlib import Path
import sqlite3
import statistics
import subprocess

import lab_registry as registry


class ScienceError(Exception):
    pass


def integer(value, minimum=0, maximum=2**64 - 1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ScienceError("invalid signed measurement")
    return value


def binomial_tail(n, k, p):
    return sum(comb(n, i) * p**i * (1-p)**(n-i) for i in range(k, n+1))


def bisect_tail(n, k, target):
    low, high = 0.0, 1.0
    for _ in range(60):
        mid = (low + high) / 2
        if binomial_tail(n, k, mid) < target:
            low = mid
        else:
            high = mid
    return (low + high) / 2


def exact_direction(wins, losses):
    """Two-sided exact sign test and Clopper-Pearson interval, excluding ties."""
    n = wins + losses
    if not n:
        return {"nonTiedPairs": 0, "pValue": None, "winProbability95CI": None}
    p = min(1.0, 2 * sum(comb(n, i) for i in range(min(wins, losses)+1)) / 2**n)
    lo = bisect_tail(n, wins, .025) if wins else 0.0
    hi = bisect_tail(n, wins+1, .975) if wins < n else 1.0
    return {"nonTiedPairs": n, "pValue": p, "winProbability95CI": [lo, hi]}


def analyze(result, objective):
    """Analyze only the existing v1 three-pair protocol; never grant approval."""
    if objective not in registry.OBJECTIVES:
        raise ScienceError("unknown preregistered objective")
    if result.get("signatureVerified") is not True or result.get("autoApplied") is not False or result.get("requiresHumanApproval") is not True:
        raise ScienceError("expected advisory verified evaluation")
    count = integer(result.get("expectedTestsPerTrial"), 10, 100000)
    if integer(result.get("repetitions"), 3, 3) != 3:
        raise ScienceError("expected v1 trial count")
    comparisons = result.get("comparisons")
    if not isinstance(comparisons, list) or len(comparisons) != 3:
        raise ScienceError("expected exactly three paired measurements")
    rows, changes, speed_signs = [], [], []
    clean, fixes, meets = [], [], []
    for i, pair in enumerate(comparisons):
        if not isinstance(pair, dict) or integer(pair.get("iteration"), i, i) != i:
            raise ScienceError("invalid paired iteration")
        measures = []
        for kind in ("baseline", "candidate"):
            value = pair.get(kind)
            if not isinstance(value, dict):
                raise ScienceError("missing trial measurements")
            p, f, s = (integer(value.get(k), 0, count) for k in ("passed", "failed", "skipped"))
            if p + f + s != count:
                raise ScienceError("inconsistent test total")
            measures.append((p, f, s, integer(value.get("durationMs"), 1)))
        (bp, bf, bs, bt), (cp, cf, cs, ct) = measures
        if cs > bs:
            raise ScienceError("candidate skipped more tests")
        change = 100 * (bt - ct) / bt
        threshold = 100 * ct <= 90 * bt
        both_clean = bf == cf == 0
        clean.append(both_clean)
        fixes.append(bf > 0 and cf == 0 and cp > bp)
        meets.append(both_clean and threshold)
        changes.append(change)
        speed_signs.append((bt > ct) - (bt < ct))
        rows.append({"iteration": i, "baselineDurationMs": bt, "candidateDurationMs": ct,
                     "durationReductionPct": change, "baselineFailed": bf, "candidateFailed": cf,
                     "baselineSkipped": bs, "candidateSkipped": cs, "meetsSpeedGate": meets[-1]})
    reason = ("stable_regression_fixed" if all(fixes) else
              "stable_performance_improvement" if all(meets) else "improvement_not_demonstrated")
    if result.get("reason") != reason or result.get("decision") != ("not_proven" if reason == "improvement_not_demonstrated" else "review_candidate"):
        raise ScienceError("measurements disagree with Jani's advisory verdict")
    wins, losses = speed_signs.count(1), speed_signs.count(-1)
    same_skips = all(row["baselineSkipped"] == row["candidateSkipped"] for row in rows)
    direction = exact_direction(wins, losses) if all(clean) and same_skips else None
    warnings = ["Three pairs are exploratory; independence, randomization and host stability are not established.",
                "Equal test counts do not authenticate test identities or coverage.",
                "No cross-experiment pooling, multiplicity correction, causal inference or deployment approval."]
    if not same_skips:
        warnings.append("Executed test counts differ within at least one pair; runtime comparison is confounded.")
    if not all(clean):
        warnings.append("At least one trial failed; timing comparisons are descriptive only.")
    return {"version": "jani-lab/science/v1", "objective": objective,
            "objectiveSupportedByEngineeringRule": reason == objective, "engineeringReason": reason,
            "pairs": rows, "pairCount": 3, "regressionFixPairs": sum(fixes), "speedGatePairs": sum(meets),
            "timing": {"meanReductionPct": statistics.mean(changes), "medianReductionPct": statistics.median(changes),
                       "rangeReductionPct": [min(changes), max(changes)], "wins": wins, "losses": losses,
                       "ties": 3-wins-losses, "exactSignTestVsNoChange": direction},
            "statisticalConfirmation": False, "requiresHumanApproval": True, "autoApplied": False,
            "limitations": warnings}


def report(db, eid, verify, expected_head=None):
    plans, records, head, _ = registry.scan(db)
    if expected_head is not None and head != expected_head:
        raise ScienceError("registry head differs from retained pin")
    if eid not in records:
        raise ScienceError("unknown evidence digest")
    item = records[eid]
    pin = item["planSha256"]
    fresh = verify(registry.unpack(item["raw"]))
    if registry.binding(plans[pin], pin, fresh) != item["outcome"] or fresh != item["evaluation"]:
        raise ScienceError("fresh evaluation differs from stored evidence")
    return dict(analyze(fresh, plans[pin]["objective"]), registryHead=head, planSha256=pin,
                evidenceDigest=eid, trust="reverified_by_jani")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--expected-head")
    parser.add_argument("--jani", type=Path, required=True)
    parser.add_argument("--jani-sha256", required=True)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--lab-key", required=True)
    parser.add_argument("evidence_digest")
    args = parser.parse_args()
    with closing(registry.connect(args.registry)) as db:
        def verify(raw):
            return registry.verifier(args.jani, args.jani_sha256, args.state_dir, args.lab_key, raw)
        print(json.dumps(report(db, args.evidence_digest, verify, args.expected_head), indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (ScienceError, registry.RegistryError, OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        raise SystemExit(f"jani-lab-science: {error}") from None
