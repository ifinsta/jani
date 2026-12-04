#!/usr/bin/env python3
"""Qualify real cloud lifecycle through Jani's MCP broker.

The operator relay is TEST ONLY. It exchanges scoped calls with an external
operator who owns the provider credential; it never fabricates cloud replies.
A scripted chat driver chooses tools, not infrastructure responses.
"""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from jani_runpod import Cloud,Missing
from jani_engineering_common import serve

class Relay:
    def __init__(self,directory):self.dir=directory;self.i=max([int(p.stem.split('-')[1]) for p in directory.glob('request-*.json')]+[0])
    def rpc(self,method,args):
        self.i+=1
        p=self.dir/("request-%03d.json"%self.i)
        q=self.dir/("response-%03d.json"%self.i)
        tmp=p.with_suffix(".tmp")
        tmp.write_text(json.dumps({"method":method,"args":args}));os.replace(tmp,p)
        end=time.monotonic()+160
        while time.monotonic()<end:
            if q.is_file():
                r=json.loads(q.read_text())
                if r.get("missing"):raise Missing("provider absent")
                if r.get("error"):raise ValueError("operator relay reported provider failure")
                return r["result"]
            time.sleep(.1)
        raise ValueError("operator relay timed out")
    def create(self,body):return self.rpc("create",body)
    def get(self,id):return self.rpc("get",{"id":id})
    def delete(self,id):return self.rpc("delete",{"id":id})
    def list(self,cursor=None):return self.rpc("list",{"cursor":cursor})
    def exec(self,id,command):return self.rpc("exec",{"id":id,"command":command,"timeoutSeconds":25})

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,required=True);p.add_argument("--jani",type=Path)
    p.add_argument("--mcp",action="store_true");p.add_argument("--gpu",action="store_true");p.add_argument("--resume",action="store_true");p.add_argument("--hold",action="store_true");p.add_argument("--release-only",action="store_true")
    a=p.parse_args();outer=a.root.resolve(strict=True);work=outer/"work";ledger=outer/"ledger";relay=outer/"relay"
    cfg=outer/"config.json"
    if a.mcp:serve(Cloud(json.loads(cfg.read_text()),Path.cwd().resolve(),Relay(relay)));return
    assert a.jani and __debug__
    for d in (work,ledger,relay):d.mkdir(mode=0o700,exist_ok=a.resume)
    source=outer/"input.txt";source.write_bytes(b"JANI remote fixture: 7 * 6 = 42\n")
    sha=hashlib.sha256(source.read_bytes()).hexdigest()
    job=["/usr/bin/python3","-c","from pathlib import Path; import hashlib,json; b=Path('input').read_bytes(); Path('result').write_text(json.dumps({'inputSha256':hashlib.sha256(b).hexdigest(),'value':7*6},sort_keys=True)+'\\n')"]
    profile={"image":"rust:1.95-bookworm","cloud":"SECURE","disk":20,"maxMilliUsdPerHour":700 if a.gpu else 150,"leaseSeconds":900,"inputs":{"input":{"path":str(source),"sha256":sha}},"jobs":{"compute":{"argv":job,"seconds":10}},"outputs":{"result":"result"}}
    if a.gpu:
        profile["gpu"]={"id":"NVIDIA A40","count":1}
        profile["jobs"]["gpu"]={"argv":["/usr/bin/nvidia-smi","--query-gpu=name,memory.total","--format=csv,noheader"],"seconds":10}
        profile["outputs"]["gpu"]="job-gpu-stdout"
    else:profile["cpu"]={"id":"cpu3c","vcpuCount":2}
    expensive={**profile,"maxMilliUsdPerHour":10000}
    if not a.resume:cfg.write_text(json.dumps({"version":1,"workspace":str(work),"state":str(ledger),"budgetMilliUsd":200,"profiles":{"worker":profile,"overbudget":expensive}}))
    script=Path(__file__).resolve();mcp=outer/"mcp.json"
    ro=["catalog","budget","status"];effects=["provision","upload","run_job","job_result","download","release","reconcile"]
    mcp.write_text(json.dumps({"version":1,"mcpServers":{"cloud":{"command":sys.executable,"args":[str(script),"--root",str(outer),"--mcp"],"runInWorktree":True,"tools":ro+effects,"readOnly":ro,"allow":effects,"timeoutSeconds":180}}}))
    seq=[("catalog",{}),("provision",{"alias":"overbudget"}),("provision",{"alias":"worker"}),("status",{"alias":"worker"}),
         ("upload",{"alias":"worker","label":"input"}),("run_job",{"alias":"worker","label":"compute"}),
         ("job_result",{"alias":"worker","label":"compute"}),("run_job",{"alias":"worker","label":"compute"}),
         ("download",{"alias":"worker","label":"result"})]
    if a.gpu:seq += [("run_job",{"alias":"worker","label":"gpu"}),("download",{"alias":"worker","label":"gpu"})]
    if a.resume:seq=seq[3:]
    if not a.hold:seq += [("release",{"alias":"worker"}),("status",{"alias":"worker"})]
    if a.release_only:seq=[("release",{"alias":"worker"}),("status",{"alias":"worker"})]
    seq.append(("budget",{}))
    observed=[];errors=[];index=0
    class Model(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def do_POST(self):
            nonlocal index
            req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            try:
                if index:
                    n,arg=seq[index-1]
                    raw=json.loads([m["content"] for m in req["messages"] if m["role"]=="tool"][-1])
                    deny=n=="provision" and arg["alias"]=="overbudget" or n=="run_job" and arg["label"]=="compute" and any(x["tool"]=="job_result" for x in observed)
                    if deny:
                        assert raw["status"]!="ok",raw;d={}
                    else:
                        assert raw["status"]=="ok",raw;d=json.loads(raw["data"]["content"])
                    observed.append({"tool":n,"args":arg,"denied":deny,"data":d})
                    if n=="status" and d.get("pod",{}).get("status")!="RUNNING" and not d.get("released"):
                        assert index<12,"pod never ready";seq.insert(index,(n,arg));time.sleep(3)
                    if n in ("run_job","job_result") and not deny:assert d["exitCode"]==0 and not d["timedOut"],d
                    if n=="release":assert d["released"] and d["absenceObserved"],d
                if index<len(seq):
                    n,arg=seq[index];index+=1
                    msg={"role":"assistant","content":None,"tool_calls":[{"id":"call-"+str(index),"type":"function","function":{"name":"mcp__cloud__"+n,"arguments":json.dumps(arg)}}]}
                else:msg={"role":"assistant","content":"Scoped remote job and cleanup completed."}
            except Exception as e:
                errors.append(str(e)[:2000]);msg={"role":"assistant","content":"Qualification halted."}
            raw=json.dumps({"choices":[{"message":msg}],"usage":{"prompt_tokens":10,"completion_tokens":5}}).encode()
            self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.send_header("Content-Type","application/json");self.end_headers();self.wfile.write(raw)
    model=ThreadingHTTPServer(("127.0.0.1",0),Model);t=threading.Thread(target=model.serve_forever,daemon=True);t.start()
    env={k:v for k,v in os.environ.items() if not k.startswith(("JANI_","OPENAI_","ANTHROPIC_","RUNPOD_"))}
    env.update(JANI_API_KEY="fixture",JANI_MODEL="fixture",JANI_API_BASE=f"http://127.0.0.1:{model.server_port}/v1",JANI_USER_SETTINGS=str(outer/"settings.json"))
    result={"scriptedModelDriver":True,"realProviderViaOperatorRelay":True,"events":observed,"errors":errors}
    try:
        r=subprocess.run([str(a.jani.resolve(strict=True)),"run","Exercise only configured cloud jobs and release the worker.","--repo",str(work),"--state-dir",str(outer/("jani-state-"+("release" if a.release_only else "resume" if a.resume else "initial"))),"--mcp-config",str(mcp),"--sandbox","off","--max-steps","48"],cwd=work,env=env,capture_output=True,text=True,timeout=1000)
        result["janiExit"]=r.returncode
        assert r.returncode==0 and not errors and index==len(seq),(r.stderr[-2000:],errors,index,len(seq))
        actual=(ledger/"worker-result.artifact").read_bytes()
        assert json.loads(actual)=={"inputSha256":sha,"value":42}
        result["independentAcceptance"]={"value":42,"inputSha256":sha,"outputSha256":hashlib.sha256(actual).hexdigest()}
        if a.gpu:result["gpuObservation"]=(ledger/"worker-gpu.artifact").read_text().strip()
        result["ledger"]=json.loads((ledger/"remote-ledger.json").read_text())
        assert result["ledger"]["entries"]["worker"]["phase"]==("owned" if a.hold else "released")
        result["passed"]=True
    except Exception as e:
        result["passed"]=False;errors.append(str(e)[:2500]);raise
    finally:
        model.shutdown();model.server_close();t.join(timeout=2)
        (outer/("evidence-release.json" if a.release_only else "evidence-resume.json" if a.resume else "evidence.json")).write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({"passed":result.get("passed"),"errors":errors,"events":len(observed)}),flush=True)
if __name__=="__main__":main()
