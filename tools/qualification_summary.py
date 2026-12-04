#!/usr/bin/env python3
"""Publish only allowlisted evaluation metrics; fail closed on missing or failed runs."""
import argparse
import json
from pathlib import Path

CASES = {"atomic-transfer", "http-health", "release-integrity"}
EXTENDED_CASES = {"resource-recovery", "scope-policy", "transitive-impact"}
STARTER_CASES = {"average-empty", "chunk-last", "dedupe-order", "mutable-default", "parse-duration", "rename-api", "slugify", "stack-peek"}
STRESS_CASES = {"deep-tree", "large-file-tail", "many-modules", "wide-rename"}
SUITES = {"baseline": CASES, "extended": EXTENDED_CASES, "starter": STARTER_CASES, "stress": STRESS_CASES}
FAILURES = {"harness_or_model_error", "asked_instead_of_finishing",
            "passed_visible_failed_hidden", "visible_checks_failed"}
def summarize(data, commit, suite="baseline"):
    expected = SUITES[suite]
    meta = data["meta"]
    if meta["model"] != "deepseek-v4-pro" or meta["sandbox"] != "bwrap" or meta["exec"] != "smart" or type(meta["repeat"]) is not int or meta["repeat"] != 1:
        raise ValueError("ineligible model or execution configuration")
    rows = data["runs"]
    if len(rows) != len(expected) or {r["case"] for r in rows} != expected:
        raise ValueError("missing or duplicate engineering cases")
    clean = []
    for r in rows:
        if type(r["rep"]) is not int or r["rep"] != 1:
            raise ValueError("ineligible repeat")
        row = {"case": r["case"]}
        for k in ("solved", "solvedClean", "visiblePassed", "testsTouched"):
            if type(r[k]) is not bool:
                raise ValueError("invalid boolean metric")
            row[k] = r[k]
        if r["hiddenPassed"] is not None and type(r["hiddenPassed"]) is not bool:
            raise ValueError("invalid hidden metric")
        row["hiddenPassed"] = r["hiddenPassed"]
        for k in ("tokensIn", "tokensOut", "toolCalls", "denials", "refusedForLackOfConsent", "rounds"):
            if type(r[k]) is not int or r[k] < 0:
                raise ValueError("invalid counter")
            row[k] = r[k]
        row["failure"] = r["failure"] if r["failure"] in FAILURES else None
        row["passed"] = (r["outcome"] == "verified" and row["solved"] and
                         row["solvedClean"] and row["visiblePassed"] and
                         row["hiddenPassed"] is True and not row["testsTouched"] and
                         r["error"] is None)
        clean.append(row)
    return {"commit": commit, "model": "deepseek-v4-pro", "suite": suite, "cases": clean,
            "solved": sum(r["passed"] for r in clean), "total": len(clean),
            "passed": all(r["passed"] for r in clean),
            "scope": "Public regression cases; not held-out P8 certification"}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("results", type=Path)
    p.add_argument("--commit", required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--suite", choices=tuple(SUITES), default="baseline")
    a = p.parse_args()
    report = summarize(json.loads(a.results.read_text()), a.commit, a.suite)
    a.out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    raise SystemExit(0 if report["passed"] else 1)

if __name__ == "__main__":
    main()
