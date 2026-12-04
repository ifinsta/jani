#!/usr/bin/env python3
"""Actual WebOps GPU lifecycle driven through Jani, in a disposable GPU pod."""
import argparse
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from jani_webops_gpu import GPU

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True);p.add_argument("--webops",type=Path,required=True)
    p.add_argument("--python",type=Path,required=True);p.add_argument("--install",type=Path,required=True)
    p.add_argument("--port",type=int,default=8011);p.add_argument("--out",type=Path,required=True);p.add_argument("--disposable-gpu",action="store_true")
    a=p.parse_args();assert a.disposable_gpu and __debug__
    jani=a.jani.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="jani-webops-gpu-") as tmp:
        outer=Path(tmp);work=outer/"work";work.mkdir();state=outer/"ledger";state.mkdir(mode=0o700)
        cfg={"version":1,"workspace":str(work),"state":str(state),"webops":str(a.webops.resolve(strict=True)),
             "python":str(a.python.absolute()),"install":str(a.install.resolve(strict=True)),"name":"jani-"+secrets.token_hex(8),
             "model":"qwen3:1.7b","port":a.port,"upstreamPort":a.port+1,"leaseSeconds":600}
        config=outer/"gpu.json";config.write_text(json.dumps(cfg));mcp=outer/"mcp.json"
        ro=["catalog","status"];effects=["start","probe","stop","reconcile"]
        mcp.write_text(json.dumps({"version":1,"mcpServers":{"gpu":{"command":sys.executable,
            "args":[str(Path(__file__).with_name("jani_webops_gpu.py").resolve()),"--config",str(config),"--trusted-operator"],
            "runInWorktree":True,"tools":ro+effects,"readOnly":ro,"allow":effects,"timeoutSeconds":120}}}))
        seq=["catalog","start","status"];events=[];errors=[];index=0;gpu_usage=[]
        class Model(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                nonlocal index
                req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                try:
                    if index:
                        raw=json.loads([m["content"] for m in req["messages"] if m["role"]=="tool"][-1])
                        assert raw["status"]=="ok",raw
                        d=json.loads(raw["data"]["content"]);n=seq[index-1];events.append({"tool":n,"observation":d})
                        if n=="status" and d["status"]=="building":
                            assert index<45,"GPU model pull did not finish";seq.append("status");time.sleep(5)
                        elif n=="status":
                            assert d["status"]=="running" and d["modelInstalled"] and d["gateway"],d;seq.append("probe")
                        elif n=="probe":
                            assert d["authenticatedInference"] and d["unauthorizedRejected"],d
                            gpu_usage.append(subprocess.check_output(["nvidia-smi","--query-compute-apps=process_name,used_memory","--format=csv,noheader"],text=True).strip())
                            seq.append("stop")
                        elif n=="stop":assert d["stopped"] and d["gatewayClosed"] and d["upstreamClosed"]
                    if index<len(seq):
                        n=seq[index];index+=1;msg={"role":"assistant","content":None,"tool_calls":[{"id":"gpu-"+str(index),"type":"function","function":{"name":"mcp__gpu__"+n,"arguments":"{}"}}]}
                    else:msg={"role":"assistant","content":"GPU deployment lifecycle completed."}
                except Exception as exc:
                    errors.append(str(exc)[:1500]);msg={"role":"assistant","content":"GPU qualification halted."}
                raw=json.dumps({"choices":[{"message":msg}],"usage":{"prompt_tokens":10,"completion_tokens":5}}).encode()
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        server=ThreadingHTTPServer(("127.0.0.1",0),Model);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        env={k:v for k,v in os.environ.items() if not k.startswith(("JANI_","OPENAI_","ANTHROPIC_"))}
        env.update(JANI_API_KEY="scripted-fixture",JANI_MODEL="scripted",JANI_API_BASE=f"http://127.0.0.1:{server.server_port}/v1",JANI_USER_SETTINGS=str(outer/"settings.json"))
        result={"scriptedModelDriver":True,"actualWebOpsGPU":True,"events":events,"errors":errors,"gpuComputeProcesses":gpu_usage}
        try:
            r=subprocess.run([str(jani),"run","Use the configured GPU deployment tools and stop the service after verifying actual inference.","--repo",str(work),"--state-dir",str(outer/"jani"),"--mcp-config",str(mcp),"--sandbox","off","--max-steps","60"],cwd=work,env=env,capture_output=True,text=True,timeout=540)
            assert r.returncode==0 and not errors and index==len(seq) and seq[-1]=="stop",(r.stderr[-1800:],errors)
            for port in (a.port,a.port+1):
                with socket.socket() as s:assert s.connect_ex(("127.0.0.1",port))!=0
            assert gpu_usage and "ollama" in gpu_usage[0].lower(),gpu_usage
            result["independentPortsClosed"]=True;result["passed"]=True
        except Exception as exc:
            result["passed"]=False;errors.append(str(exc)[:2000]);raise
        finally:
            server.shutdown();server.server_close();t.join(timeout=2)
            if (state/"remote-ledger.json").exists():
                g=GPU(cfg,work)
                with g.ledger.transaction() as entries:
                    if entries["gpu"]["phase"]!="stopped":
                        try:g.stop(entries["gpu"])
                        except Exception as exc:errors.append("cleanup requires reconciliation: "+str(exc)[:180])
                result["ledger"]=json.loads((state/"remote-ledger.json").read_text())
            a.out.write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps({"passed":result.get("passed"),"events":len(events),"errors":errors,"gpu":gpu_usage}),flush=True)
if __name__=="__main__":main()
