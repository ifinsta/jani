#!/usr/bin/env python3
"""Bounded research drafts and advisory cross-project observations; no launch authority."""
from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import subprocess
import urllib.parse
import urllib.request

import lab_execution as execution
import lab_protocol_v2 as protocol

VERSION = "jani-lab/research/v1"
LIMIT = 131072
RULES = {
    "investigate_interruption": (("diagnose_executor", 0), ("audit_claim_recovery", 0)),
    "restore_comparability": (("inspect_test_failures", 0), ("review_inventory", 0)),
    "investigate_variation": (("measure_host_variation", 6), ("evaluate_alternative", 8)),
    "independent_replication": (("replicate_holdout", 8), ("replicate_host", 12)),
}


class ResearchError(Exception):
    pass


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def candidates(rows):
    items = []
    for proposal in execution.hypotheses(rows):
        for code, pairs in RULES[proposal["code"]]:
            item = {k: proposal[k] for k in ("experimentId", "planSha256", "bundleSha256", "hypothesisId")}
            item.update(code=code, pairs=pairs, priority=list(RULES).index(proposal["code"]))
            item["id"] = protocol.sha(b"jani-lab/research-item/v1\0" + encode(item))
            items.append(item)
    return sorted(items, key=lambda i: (i["priority"], i["pairs"], i["id"]))[:16]


def ranking_request(items, model):
    if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", model):
        raise ResearchError("invalid reviewed model identifier")
    # Only fixed taxonomy and slot numbers leave the host; no repository text or IDs.
    slots = ", ".join(f"{i}:{item['code']}" for i, item in enumerate(items))
    return {"model": model, "prompt": "Rank these research alternatives, diagnostic safety first. Return ONLY a JSON array of every integer slot exactly once, best first. Slots: " + slots, "max_tokens": 128, "temperature": 0}


def parse_ranking(response, count):
    try:
        choices = response["choices"]
        if len(choices) != 1:
            raise ResearchError("expected one completion")
        order = protocol.parse(choices[0]["text"].encode())
    except (KeyError, TypeError, AttributeError, ValueError) as error:
        raise ResearchError("invalid model ranking") from error
    if not isinstance(order, list) or len(order) != count or any(type(i) is not int for i in order) or sorted(order) != list(range(count)):
        raise ResearchError("model must rank every slot exactly once")
    return order


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ResearchError("WebOps redirect refused")


def webops_rank(origin, key, model, items):
    parsed = urllib.parse.urlsplit(origin)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ResearchError("explicit HTTPS WebOps origin required")
    if not re.fullmatch(r"wops_llm_[A-Za-z0-9_-]{8,256}", key or ""):
        raise ResearchError("inference-only WebOps key required")
    payload = ranking_request(items, model)
    request = urllib.request.Request(origin.rstrip("/") + "/api/llm/v1/completions", data=encode(payload), headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=15) as response:
        raw = response.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ResearchError("oversized model response")
    return parse_ranking(protocol.parse(raw), len(items))


def draft(rows, max_items, max_pairs, order=None):
    protocol.number(max_items, 1, 8)
    protocol.number(max_pairs, 0, 80)
    items = candidates(rows)
    if order is None:
        order = list(range(len(items)))
    if not isinstance(order, list) or any(type(i) is not int for i in order) or sorted(order) != list(range(len(items))):
        raise ResearchError("invalid ranking")
    # Model ordering can break ties only; diagnostics retain precedence.
    ranked = sorted((items[i] for i in order), key=lambda i: i["priority"])
    selected, seen, used = [], set(), 0
    for item in ranked:
        if len(selected) == max_items:
            break
        if item["experimentId"] in seen or used + item["pairs"] > max_pairs:
            continue
        selected.append(item)
        seen.add(item["experimentId"])
        used += item["pairs"]
    return {"version": VERSION, "historySha256": protocol.sha(encode(rows)), "maxItems": max_items, "maxPairs": max_pairs, "ranking": order, "alternatives": items, "selected": selected, "reservedPairs": used, "reservedTrials": used*2, "status": "draft_only", "authority": "none", "autoApplied": False}


def review(rows, raw, pin):
    if len(raw) > LIMIT or not protocol.digest(pin) or protocol.sha(raw) != pin:
        raise ResearchError("reviewed draft pin mismatch")
    d = protocol.parse(raw)
    if encode(d) != encode(draft(rows, d["maxItems"], d["maxPairs"], d["ranking"])):
        raise ResearchError("draft differs from current history or constraints")
    return {"draftSha256": pin, "status": "reviewed_handoff_only", "authority": "none", "autoApplied": False, "items": [{"researchId": i["id"], "hypothesis": i["code"], "experimentId": i["experimentId"], "maxPairs": i["pairs"], "next": "operator_diagnosis" if not i["pairs"] else "operator_preregister_new_experiment"} for i in d["selected"]]}


def hivewire_observation(envelope, task, owner, epoch, now):
    if envelope.get("protocol_version") != 2 or envelope.get("ok") is not True or type(envelope.get("exit_code")) is not int or envelope["exit_code"] != 0 or envelope.get("command") != "dispatch-snapshot":
        raise ResearchError("Hivewire observation refused")
    s = envelope.get("result")
    if not isinstance(s, dict) or s.get("version") != 1 or s.get("authority") != "none" or s.get("task") != task or s.get("owner") != owner or type(s.get("epoch")) is not int or s["epoch"] != epoch or epoch <= 0 or s.get("state") not in ("claimed", "planning", "in_progress"):
        raise ResearchError("stale or invalid Hivewire assignment")
    for k in ("baseCommit", "headCommit"):
        if not isinstance(s.get(k), str) or not re.fullmatch(r"[a-f0-9]{40}", s[k]):
            raise ResearchError("invalid assignment revision")
    if not all(protocol.digest(s.get(k)) for k in ("hivewireConfigSha256", "hivewireTermsSha256")):
        raise ResearchError("invalid assignment contract digests")
    observed, deadline = (datetime.fromisoformat(s[k]) for k in ("observedAt", "deadline"))
    if not observed.tzinfo or not deadline.tzinfo or not 0 <= (now-observed).total_seconds() <= 60 or deadline <= now:
        raise ResearchError("expired or stale assignment observation")
    return {"snapshotSha256": protocol.sha(encode(s)), "task": task, "owner": owner, "epoch": epoch, "headCommit": s["headCommit"], "authority": "none", "status": "observed_only"}


def cyber_observation(report, artifact, environment):
    if not protocol.digest(artifact) or environment != "sandbox":
        raise ResearchError("expected scoped sandbox artifact")
    status = report.get("status")
    if status not in ("BLOCK", "REVIEW_REQUIRED", "APPROVED_FOR_SCOPED_RELEASE"):
        raise ResearchError("unknown ifincyber assurance status")
    if status == "APPROVED_FOR_SCOPED_RELEASE":
        if report.get("promotion_authorized") is not True or report.get("artifact_sha256") != artifact or report.get("environment") != environment or report.get("errors") != []:
            raise ResearchError("assurance artifact or verdict mismatch")
    elif report.get("promotion_authorized") is not False:
        raise ResearchError("inconsistent ifincyber verdict")
    return {"reportSha256": protocol.sha(encode(report)), "artifactSha256": artifact, "sourceStatus": status, "status": "unverified_report_observation", "promotionAuthorized": False, "authority": "none"}



def pinned_program(path, pin):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or not path.is_file() or not protocol.digest(pin):
        raise ResearchError("expected absolute reviewed executable")
    import hashlib
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != pin:
            raise ResearchError("executable digest mismatch")
    return str(path)


def snapshot_live(binary, pin, repo, task, owner, epoch):
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", value) or value.startswith("-") for value in (task, owner)):
        raise ResearchError("invalid task or owner")
    protocol.number(epoch, 1, 2**63-1)
    args = [pinned_program(binary, pin), "dispatch-snapshot", task, "--owner", owner, "--expected-epoch", str(epoch), "--as", "human", "--json"]
    result = subprocess.run(args, cwd=Path(repo).resolve(strict=True), capture_output=True, timeout=15, check=False)
    if result.returncode or len(result.stdout) > LIMIT:
        raise ResearchError("Hivewire snapshot command refused")
    return hivewire_observation(protocol.parse(result.stdout), task, owner, epoch, datetime.now(timezone.utc))


def verify_cyber(python, pin, bundle, policy, key, artifact, image, commit, evidence_root):
    if not protocol.digest(artifact) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image) or not protocol.digest(commit):
        raise ResearchError("expected exact ifincyber artifact, image and source digests")
    # The operator owns this interpreter AND its reviewed installed ifincyber package.
    with tempfile.TemporaryDirectory(prefix="jani-cyber-") as temp:
        output = Path(temp)/"verdict.json"
        args = [pinned_program(python, pin), "-I", "-m", "ifincyber.assurance", "verify", "--bundle", str(Path(bundle).resolve(strict=True)), "--policy", str(Path(policy).resolve(strict=True)), "--trusted-key", str(Path(key).resolve(strict=True)), "--artifact-sha256", artifact, "--container-digest", image, "--source-commit", commit, "--environment", "sandbox", "--evidence-root", str(Path(evidence_root).resolve(strict=True)), "--output", str(output)]
        result = subprocess.run(args, cwd=temp, capture_output=True, timeout=60, check=False)
        if result.returncode not in (0, 2):
            raise ResearchError("ifincyber verifier failed")
        report = protocol.parse(protocol.read(output, LIMIT))
        observed = cyber_observation(report, artifact, "sandbox")
        if (result.returncode == 0) != (observed["sourceStatus"] == "APPROVED_FOR_SCOPED_RELEASE"):
            raise ResearchError("ifincyber exit code contradicts verdict")
        observed["status"] = "local_verifier_invoked_advisory_only"
        return observed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    for cmd in ("draft", "review"):
        a = sub.add_parser(cmd)
        a.add_argument("--registry", required=True)
        if cmd == "draft":
            a.add_argument("--max-items", type=int, default=3)
            a.add_argument("--max-pairs", type=int, default=24)
            a.add_argument("--webops-origin")
            a.add_argument("--model")
        else:
            a.add_argument("--draft", required=True)
            a.add_argument("--sha256", required=True)
    a = sub.add_parser("observe-hivewire")
    for key in ("snapshot", "task", "owner"):
        a.add_argument("--"+key, required=True)
    a.add_argument("--epoch", type=int, required=True)
    a = sub.add_parser("observe-ifincyber")
    a.add_argument("--report", required=True)
    a.add_argument("--artifact-sha256", required=True)
    a = sub.add_parser("snapshot-hivewire")
    for key in ("binary", "binary-sha256", "repo", "task", "owner"):
        a.add_argument("--"+key, required=True)
    a.add_argument("--epoch", type=int, required=True)
    a = sub.add_parser("verify-ifincyber")
    for key in ("python", "python-sha256", "bundle", "policy", "trusted-key", "artifact-sha256", "container-digest", "source-commit", "evidence-root"):
        a.add_argument("--"+key, required=True)
    args = p.parse_args()
    if args.command in ("draft", "review"):
        with closing(execution.connect(args.registry)) as db:
            rows = execution.history(db)
        if args.command == "draft":
            if bool(args.webops_origin) != bool(args.model):
                raise ResearchError("supply both WebOps origin and model or neither")
            items = candidates(rows)
            order = webops_rank(args.webops_origin, os.environ.get("WEBOPS_LLM_KEY"), args.model, items) if args.webops_origin and items else None
            result = draft(rows, args.max_items, args.max_pairs, order)
        else:
            result = review(rows, protocol.read(args.draft, LIMIT), args.sha256)
    elif args.command == "observe-hivewire":
        result = hivewire_observation(protocol.parse(protocol.read(args.snapshot, LIMIT)), args.task, args.owner, args.epoch, datetime.now(timezone.utc))
    elif args.command == "snapshot-hivewire":
        result = snapshot_live(args.binary, args.binary_sha256, args.repo, args.task, args.owner, args.epoch)
    elif args.command == "verify-ifincyber":
        result = verify_cyber(args.python, args.python_sha256, args.bundle, args.policy, args.trusted_key, args.artifact_sha256, args.container_digest, args.source_commit, args.evidence_root)
    else:
        result = cyber_observation(protocol.parse(protocol.read(args.report, LIMIT)), args.artifact_sha256, "sandbox")
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    try:
        main()
    except (ResearchError, protocol.ProtocolError, execution.ExecutionError, OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error, subprocess.SubprocessError) as error:
        raise SystemExit(f"jani-lab-research: {error}") from None
