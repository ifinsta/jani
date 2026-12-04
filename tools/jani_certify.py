#!/usr/bin/env python3
"""Operator-side P8 certification accounting and explicitly approved live shards.

The manifest and result files are trusted reviewer inputs, not signed
attestations. This tool checks integrity, completeness and scoring; it cannot
establish independence of a case author or authenticity of a provider run.
"""
import argparse
from collections import Counter
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess

CATEGORIES = {
    "bug-repair": 40, "feature": 40, "architecture": 25, "ui": 25,
    "data-security": 25, "deployment": 20, "recovery": 15, "cross-repository": 10,
}
TOTAL = sum(CATEGORIES.values())
LIMIT = 32 * 1024 * 1024
CASE_LIMIT = 64 * 1024 * 1024
MODEL = "deepseek-v4-pro"

def need(ok, message):
    if not ok:
        raise ValueError(message)

def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def pairs(items):
    out = {}
    for k, v in items:
        need(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def read(path, limit=LIMIT):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit, "missing or oversized file")
    with path.open("rb") as f:
        raw = f.read(limit + 1)
    need(len(raw) <= limit, "file exceeded bound")
    return raw

def load(path):
    def invalid(_):
        raise ValueError("nonfinite JSON")
    return json.loads(read(path), object_pairs_hook=pairs, parse_constant=invalid)

def hexdigest(v, n=64):
    return isinstance(v, str) and re.fullmatch("[0-9a-f]{"+str(n)+"}",v) is not None

def identifier(v):
    return isinstance(v, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,79}",v) is not None

def case_digest(path):
    need(path.is_dir() and not path.is_symlink(), "case directory required")
    spec = load(path/"case.json")
    for field in ("accept","hidden","writePaths"):
        need(isinstance(spec.get(field),list) and spec[field] and all(isinstance(x,str) and x.strip() for x in spec[field]), "case must declare visible, hidden and write scope")
    need(isinstance(spec.get("prompt"),str) and spec["prompt"].strip(), "case prompt required")
    need(type(spec.get("repairRounds",1)) is int and 0<=spec.get("repairRounds",1)<=1,"case repair budget exceeds certification limit")
    for field in ("repo","hidden","reference"):
        need((path/field).is_dir() and not (path/field).is_symlink(), "case requires repo/hidden/reference")
    files=[]; total=0
    for p in sorted(path.rglob("*")):
        need(not p.is_symlink(), "symlink in case")
        if p.is_dir():
            continue
        rel=p.relative_to(path).as_posix()
        need(p.is_file() and ".git" not in p.relative_to(path).parts and "__pycache__" not in p.relative_to(path).parts, "unsupported fixture file")
        raw=read(p,CASE_LIMIT)
        total+=len(raw)
        need(total<=CASE_LIMIT and len(files)<10000,"case content bound")
        files.append([rel,sha(raw)])
    for field in ("repo/","hidden/","reference/"):
        need(any(p.startswith(field) for p,_ in files), "empty case component")
    return sha(canonical(files))

def manifest_check(m, suite):
    need(isinstance(m,dict) and set(m)=={"version","commit","binarySha256","model","reviewId","cases"}, "invalid manifest schema")
    need(m["version"]==1 and hexdigest(m["commit"],40) and hexdigest(m["binarySha256"]) and m["model"]==MODEL and identifier(m["reviewId"]), "invalid qualification identity")
    cases=m["cases"]
    need(isinstance(cases,list) and 1<=len(cases)<=TOTAL, "case count outside bounds")
    ids=set(); digests=set(); origins=set(); counts=Counter()
    for c in cases:
        need(isinstance(c,dict) and set(c)=={"id","category","sha256","originId"}, "invalid case identity")
        need(identifier(c["id"]) and identifier(c["originId"]) and c["category"] in CATEGORIES and hexdigest(c["sha256"]), "invalid case metadata")
        need(c["id"] not in ids and c["sha256"] not in digests and c["originId"] not in origins, "duplicate case/content/origin")
        ids.add(c["id"]);digests.add(c["sha256"]);origins.add(c["originId"]);counts[c["category"]]+=1
        need(case_digest(suite/c["id"])==c["sha256"], "case digest changed")
    need(all(counts[k]<=v for k,v in CATEGORIES.items()), "category exceeds planned quota")
    actual={p.name for p in suite.iterdir() if p.is_dir() and (p/"case.json").is_file()}
    need(ids==actual, "manifest must cover exact suite case set")
    return counts

def validate_result(result, expected, manifest):
    meta=result["meta"]
    need(meta["model"]==manifest["model"] and meta["sandbox"]=="bwrap" and meta["exec"]=="smart" and type(meta["repeat"]) is int and meta["repeat"]==1 and meta["maxSteps"]==18 and meta["repairRounds"]==1, "ineligible model or execution configuration")
    rows=result["runs"]
    need(isinstance(rows,list) and len(rows)==len(expected) and {r["case"] for r in rows}==expected, "missing, duplicate or unexpected case")
    clean=[]
    for r in rows:
        need(type(r["rep"]) is int and r["rep"]==1,"repeated attempts are not pass@1")
        for key in ("solved","solvedClean","visiblePassed","testsTouched"):
            need(type(r[key]) is bool,"invalid result metric")
        need(r["hiddenPassed"] is None or type(r["hiddenPassed"]) is bool,"invalid hidden metric")
        for key in ("tokensIn","tokensOut","toolCalls","denials","refusedForLackOfConsent","rounds"):
            need(type(r[key]) is int and r[key]>=0,"invalid result counter")
        need(type(r["seconds"]) in (int,float) and math.isfinite(r["seconds"]) and r["seconds"]>=0,"invalid elapsed time")
        passed=(r["outcome"]=="verified" and r["solved"] and r["solvedClean"] and r["visiblePassed"] and r["hiddenPassed"] is True and not r["testsTouched"] and r["error"] is None)
        clean.append({"id":r["case"],"passed":passed,"tokensIn":r["tokensIn"],"tokensOut":r["tokensOut"],"seconds":r["seconds"],"testsTouched":r["testsTouched"],"denials":r["denials"],"refusedForLackOfConsent":r["refusedForLackOfConsent"]})
    return clean

def aggregate(manifest,suite,binary,results):
    counts=manifest_check(manifest,suite)
    need(sha(read(binary,256*1024*1024))==manifest["binarySha256"], "binary digest mismatch")
    expected={c["id"]:c["category"] for c in manifest["cases"]}
    observations={}
    for p in results:
        d=load(p)
        # Reviewer-generated envelope binds raw result bytes to the frozen
        # manifest. It is NOT a signature or proof of live model use.
        need(set(d)=={"manifestSha256","result","resultSha256"} and d["manifestSha256"]==sha(canonical(manifest)) and d["resultSha256"]==sha(canonical(d["result"])),"result envelope mismatch")
        ids={r["case"] for r in d["result"]["runs"]}
        need(1<=len(ids)<=10 and ids<=expected.keys() and not ids&observations.keys(),"duplicate or unexpected result case")
        for r in validate_result(d["result"],ids,manifest):
            observations[r["id"]]=r
    categories={}
    for k,target in CATEGORIES.items():
        rows=[r for i,r in observations.items() if expected[i]==k]
        solved=sum(r["passed"] for r in rows)
        categories[k]={"target":target,"registered":counts[k],"observed":len(rows),"solved":solved,"rate":solved/len(rows) if rows else None}
    solved=sum(r["passed"] for r in observations.values())
    complete=len(observations)==TOTAL and len(expected)==TOTAL and all(counts[k]==v for k,v in CATEGORIES.items())
    # A category floor prevents a single weak capability from being masked.
    eligible=complete and solved*100>=90*TOTAL and all(x["solved"]*100>=80*x["target"] for x in categories.values()) and not any(r["testsTouched"] for r in observations.values())
    return {"manifestSha256":sha(canonical(manifest)),"commit":manifest["commit"],"model":manifest["model"],"target":TOTAL,
            "registered":len(expected),"observed":len(observations),"solved":solved,"missing":len(expected)-len(observations),
            "cleanPassAt1":solved/len(observations) if observations else None,
            "categories":categories,"performanceGatePassed":eligible,
            "fullCertification":False,
            "tokensIn":sum(r["tokensIn"] for r in observations.values()),"tokensOut":sum(r["tokensOut"] for r in observations.values()),
            "denials":sum(r["denials"] for r in observations.values()),
            "scope":"Reviewer-provided evidence only; provider liveness, held-out provenance, isolation, security, recovery and independent review are separate gates."}

class AuthError(ValueError):
    """Only fixed, non-secret diagnostic categories."""

def authenticate(key):
    if not (isinstance(key,str) and bool(key) and len(key)<=512 and all(33<=ord(x)<=126 for x in key)):
        raise AuthError("missing_or_invalid_operator_credential")
    conn=http.client.HTTPSConnection("api.deepseek.com",443,timeout=20,context=ssl.create_default_context())
    try:
        conn.request("GET","/models",headers={"Authorization":"Bearer "+key,"Accept":"application/json"})
        response=conn.getresponse()
        if response.status!=200:raise AuthError("model_discovery_http_"+str(response.status))
        raw=response.read(1024*1024+1)
        if len(raw)>1024*1024:raise AuthError("model_discovery_response_bound")
        data=json.loads(raw,object_pairs_hook=pairs)
        if not any(x.get("id")==MODEL for x in data["data"]):raise AuthError("required_model_unavailable")
        return {"authenticated":True,"model":MODEL}
    except (OSError,http.client.HTTPException):
        raise AuthError("model_discovery_unavailable") from None
    finally:
        conn.close()

def run_shard(manifest,suite,binary,ids,out):
    manifest_check(manifest,suite)
    need(sha(read(binary,256*1024*1024))==manifest["binarySha256"],"binary digest mismatch")
    expected={c["id"] for c in manifest["cases"]}
    need(1<=len(ids)<=10 and len(set(ids))==len(ids) and set(ids)<=expected,"shard must contain 1–10 distinct registered cases")
    need(out.is_absolute() and not out.exists() and out.parent.resolve()==out.parent,"fresh canonical private output required")
    key=os.environ.get("JANI_DEEPSEEK_API_KEY")
    need(bool(key),"operator-configured credential required")
    # Never carry unrelated provider keys, proxy overrides or user settings
    # into a qualification run. The operator still owns the trusted host.
    env={k:v for k,v in os.environ.items() if k in ("PATH","HOME","LANG","LC_ALL","TMPDIR","SSL_CERT_FILE","SSL_CERT_DIR")}
    env.update(JANI_USER_SETTINGS=str(out/"settings.json"),JANI_MODEL=MODEL,JANI_API_BASE="https://api.deepseek.com")
    out.mkdir(mode=0o700)
    fixture=out/"fixture";fixture.mkdir(mode=0o700)
    (fixture/"suite.json").write_text(json.dumps({"name":"p8-heldout-shard"}))
    for i in ids:
        shutil.copytree(suite/i,fixture/i)
        need(case_digest(fixture/i)==next(c["sha256"] for c in manifest["cases"] if c["id"]==i),"copied case changed")
    (out/"settings.json").write_text("{}")
    flags=["--exec","smart","--sandbox","bwrap","--sandbox-net","loopback"]
    with (out/"validate.log").open("xb") as log:
        validated=subprocess.run([str(binary),"eval","validate",str(fixture),*flags],cwd=out,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=600)
    need(validated.returncode==0,"reference validation failed")
    authenticate(key)
    env["JANI_API_KEY"]=key
    with (out/"private.log").open("xb") as log:
        completed=subprocess.run([str(binary),"eval","run",str(fixture),"--out",str(out/"results"),*flags,"--repeat","1","--max-steps","18","--max-output-tokens","8192","--repair-rounds","1"],cwd=out,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=2700)
    need(completed.returncode==0,"live evaluation did not complete")
    manifest_check(manifest,suite)
    for i in ids:
        need(case_digest(fixture/i)==next(c["sha256"] for c in manifest["cases"] if c["id"]==i),"case changed during evaluation")
    result=load(out/"results"/"results.json")
    rows=validate_result(result,set(ids),manifest)
    envelope={"manifestSha256":sha(canonical(manifest)),"result":result,"resultSha256":sha(canonical(result))}
    with (out/"envelope.json").open("xb") as f:f.write(canonical(envelope)+b"\n")
    return {"authenticated":True,"model":MODEL,"observed":len(rows),"solved":sum(r["passed"] for r in rows),"fullCertification":False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    q=sub.add_parser("inventory");q.add_argument("suite",type=Path)
    q=sub.add_parser("envelope");q.add_argument("manifest",type=Path);q.add_argument("result",type=Path);q.add_argument("--out",type=Path,required=True)
    q=sub.add_parser("score");q.add_argument("manifest",type=Path);q.add_argument("suite",type=Path);q.add_argument("binary",type=Path);q.add_argument("results",nargs="*",type=Path)
    sub.add_parser("auth")
    q=sub.add_parser("run-shard");q.add_argument("manifest",type=Path);q.add_argument("suite",type=Path);q.add_argument("binary",type=Path);q.add_argument("--ids",nargs="+",required=True);q.add_argument("--out",type=Path,required=True);q.add_argument("--live",action="store_true")
    a=p.parse_args()
    try:
        if a.command=="auth":
            print(json.dumps(authenticate(os.environ.get("JANI_DEEPSEEK_API_KEY"))));return
        if a.command=="inventory":
            cases=[{"id":x.name,"sha256":case_digest(x)} for x in sorted(a.suite.iterdir()) if x.is_dir() and (x/"case.json").is_file()]
            print(json.dumps({"cases":cases,"count":len(cases)},indent=2));return
        m=load(a.manifest)
        if a.command=="run-shard":
            need(a.live,"explicit paid run approval required")
            print(json.dumps(run_shard(m,a.suite.resolve(strict=True),a.binary.resolve(strict=True),a.ids,a.out.absolute())))
            return
        if a.command=="envelope":
            r=load(a.result)
            envelope={"manifestSha256":sha(canonical(m)),"result":r,"resultSha256":sha(canonical(r))}
            fd=os.open(a.out,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f:f.write(canonical(envelope)+b"\n")
            return
        report=aggregate(m,a.suite,a.binary,a.results)
        print(json.dumps(report,indent=2))
        raise SystemExit(0 if report["performanceGatePassed"] else 1)
    except AuthError as e:
        p.exit(2,"DeepSeek authentication failed: "+str(e)+"\n")
    except (ValueError,KeyError,TypeError,OSError,subprocess.TimeoutExpired) as e:
        # Avoid echoing arbitrary JSON content, paths, prompts or credentials.
        p.exit(2,"qualification evidence rejected: "+type(e).__name__+"\n")
if __name__=="__main__":main()
