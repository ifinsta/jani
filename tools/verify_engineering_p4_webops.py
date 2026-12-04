#!/usr/bin/env python3
"""Real WebOps development qualification, using a disposable owner/token.

Run with the WebOps Python environment and DJANGO_SETTINGS_MODULE configured,
against a local disposable WebOps panel. Never prints or persists a raw token.
Provider responses are scripted solely to drive Jani's actual broker; the
WebOps operations, model weights/inference and lifecycle are real.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True)
    p.add_argument("--webops",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--disposable-panel",action="store_true")
    args=p.parse_args()
    if not args.disposable_panel or not __debug__:p.error("requires disposable panel and assertions")
    sys.path.insert(0,str(args.webops.resolve(strict=True)))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE","config.settings")
    import django
    django.setup()
    from django.contrib.auth import get_user_model
    from django.utils import timezone
    from apps.api.models import MCPAccessToken
    from apps.deployments.models import BaseDeployment
    from apps.services.runtime import portable_runtime
    from jani_webops import WebOps
    token="wops_mcp_"+secrets.token_urlsafe(32)
    owner=get_user_model().objects.create_user(username="jani-fixture-"+secrets.token_hex(5))
    issued=MCPAccessToken.objects.create(user=owner,name="disposable Jani qualification",digest=hashlib.sha256(token.encode()).hexdigest(),can_control=True,expires_at=timezone.now()+timezone.timedelta(hours=1))
    url="http://127.0.0.1:8090/api/mcp/"
    client=WebOps(url,token)
    result={"scriptedModelDriver":True,"webopsReal":True,"events":[],"errors":[]}
    try:
        caps=client.invoke("get_capabilities",{})
        result["capabilities"]={k:caps.get(k) for k in ("runtime","runtime_ready","cpu_model_catalog","queue_durable","workload_policy")}
        pre=client.invoke("check_model",{"model":"HuggingFaceTB/SmolLM2-135M-Instruct"})
        result["preflight"]={k:pre.get(k) for k in ("success","errors","parameters","weights_gb","estimated_ram_gb","revision")}
        assert pre["success"],pre
        with tempfile.TemporaryDirectory(prefix="jani-webops-fixture-") as tmp:
            outer=Path(tmp);work=outer/"work";work.mkdir();state=outer/"ledger";state.mkdir(mode=0o700)
            tools=Path(__file__).resolve().parent
            cfg=outer/"bridge.json";cfg.write_text(json.dumps({"version":1,"workspace":str(work),"endpoint":url,"state":str(state),
                "budgetMilliUsd":100,"leaseSeconds":900,
                "models":{"small":{"model":"HuggingFaceTB/SmolLM2-135M-Instruct","capabilities":["text"],"milliUsdPerHour":240},
                          "overbudget":{"model":"Qwen/Qwen2.5-0.5B-Instruct","capabilities":["text"],"milliUsdPerHour":1000}},
                "applications":{"review":{"repository":"https://github.com/ifinsta/jani","branch":"main"}}}))
            mcp=outer/"mcp.json"
            ro=["catalog","recommend","status","budget","logs"]
            allowed=["provision","control","probe","request_app","reconcile"]
            mcp.write_text(json.dumps({"version":1,"mcpServers":{"webops":{"command":sys.executable,
                "args":[str(tools/"jani_webops.py"),"--config",str(cfg),"--trusted-operator"],
                "inheritEnv":["WEBOPS_MCP_TOKEN"],"runInWorktree":True,"tools":ro+allowed,
                "readOnly":ro,"allow":allowed,"timeoutSeconds":60}}}))
            # Driver does not forge WebOps replies. It only chooses actual broker
            # operations and waits on recorded server state.
            queue=[("catalog",{}),("recommend",{"capability":"vision"}),("provision",{"alias":"overbudget"}),
                   ("provision",{"alias":"small"}),("status",{"alias":"small"})]
            issued_calls=[]
            def next_call(d):
                if not issued_calls:return queue.pop(0)
                n,a=issued_calls[-1]
                if n=="catalog":assert d["models"] and d["runtimeReady"]
                if n=="recommend":assert d["models"]==[]
                if n=="status":
                    s=d["deployment"]["status"]
                    if s=="building":
                        time.sleep(6)
                        return ("status",{"alias":"small"})
                    assert s=="running" and d["deployment"]["runtime"]["active"],d
                    return ("logs",{"alias":"small"})
                if n=="logs":assert d["logs"];return ("probe",{"alias":"small"})
                if n=="probe":assert d["inferenceObserved"];return ("control",{"alias":"small","action":"stop"})
                if n=="control" and a["alias"]=="small":
                    assert d["deployment"]["status"]=="stopped" and not d["deployment"]["runtime"]["active"]
                    return ("request_app",{"alias":"review"})
                if n=="request_app":
                    assert d["operatorReviewRequired"];return ("control",{"alias":"review","action":"cancel_request"})
                if n=="control" and a["alias"]=="review":
                    assert d["status"]=="cancelled";return ("budget",{})
                if n=="budget":return None
                return queue.pop(0)
            class Provider(BaseHTTPRequestHandler):
                def log_message(self,*_):pass
                def do_POST(self):
                    req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                    try:
                        d={}
                        if issued_calls:
                            raw=json.loads([m["content"] for m in req["messages"] if m["role"]=="tool"][-1])
                            n,a=issued_calls[-1]
                            if n=="provision" and a["alias"]=="overbudget":
                                assert raw["status"]!="ok",raw
                                result["overbudgetDenied"]=True
                            else:
                                assert raw["status"]=="ok",raw
                                d=json.loads(raw["data"]["content"])
                            result["events"].append({"tool":n,"arguments":a,"status":raw["status"],"observation":d})
                        action=next_call(d)
                        if action:
                            issued_calls.append(action)
                            n,a=action
                            msg={"role":"assistant","content":None,"tool_calls":[{"id":f"p4-{len(issued_calls)}","type":"function","function":{"name":"mcp__webops__"+n,"arguments":json.dumps(a)}}]}
                        else:msg={"role":"assistant","content":"Completed actual WebOps lifecycle; host observations remain authoritative."}
                    except Exception as exc:
                        result["errors"].append(str(exc)[:3000]);msg={"role":"assistant","content":"Qualification interrupted."}
                    data=json.dumps({"choices":[{"message":msg}],"usage":{"prompt_tokens":10,"completion_tokens":5}}).encode()
                    self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
            server=ThreadingHTTPServer(("127.0.0.1",0),Provider);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
            env={k:v for k,v in os.environ.items() if not k.startswith(("JANI_","OPENAI_","ANTHROPIC_"))}
            env.update(WEBOPS_MCP_TOKEN=token,JANI_API_KEY="scripted-fixture",JANI_MODEL="scripted",
                       JANI_API_BASE=f"http://127.0.0.1:{server.server_port}/v1",JANI_USER_SETTINGS=str(outer/"settings.json"))
            try:
                run=subprocess.run([str(args.jani.resolve(strict=True)),"run","Exercise authorized WebOps model and application review lifecycle.","--repo",str(work),
                         "--state-dir",str(outer/"jani"),"--mcp-config",str(mcp),"--sandbox","off","--max-steps","60"],
                         cwd=work,env=env,capture_output=True,text=True,timeout=400)
            finally:server.shutdown();server.server_close();thread.join(timeout=2)
            result["janiExit"]=run.returncode
            result["ledger"]=json.loads((state/"ledger.json").read_text()) if (state/"ledger.json").exists() else {}
            assert run.returncode==0 and not result["errors"],(result["errors"],run.stderr[-2500:])
            rows=list(BaseDeployment.objects.filter(deployed_by=owner))
            model=next(d for d in rows if d.get_deployment_type()=="llm")
            app=next(d for d in rows if d.get_deployment_type()=="application")
            model.refresh_from_db();app.refresh_from_db()
            assert model.status=="stopped" and not portable_runtime().status(model)["active"]
            assert app.is_deleted and app.status=="stopped"
            result["independentHost"]={"modelStopped":True,"appReviewCancelled":True,"runtimeInactive":True,"rows":len(rows)}
            result["passed"]=True
    except Exception as exc:
        result["passed"]=False;result["errors"].append(str(exc)[:3000])
        raise
    finally:
        # Reconcile the fixture's own actual processes only; never delete user workloads.
        for d in BaseDeployment.objects.filter(deployed_by=owner):
            if d.get_deployment_type()=="llm" and d.port:
                rt=portable_runtime()
                if rt.status(d)["active"]:rt.lifecycle(d,"stop")
        issued.revoked_at=timezone.now();issued.save(update_fields=["revoked_at"])
        result["fixtureTokenRevoked"]=True
        args.out.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({"passed":result.get("passed"),"preflight":result.get("preflight"),"errors":result["errors"],"events":len(result["events"])}),flush=True)
if __name__=="__main__":main()
