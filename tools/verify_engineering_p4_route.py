#!/usr/bin/env python3
"""Protocol qualification against the actual WebOps gateway (scripted upstream)."""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True);p.add_argument("--gateway",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    if not __debug__:p.error("assertions required")
    jani=a.jani.resolve(strict=True);gateway=a.gateway.resolve(strict=True)
    requests=[]
    class Upstream(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def send(self,obj):
            raw=json.dumps(obj).encode();self.send_response(200);self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        def do_GET(self):
            self.send({"object":"list","data":[{"id":"fixture-chat","object":"model"}]})
        def do_POST(self):
            req=json.loads(self.rfile.read(int(self.headers["Content-Length"])));requests.append(req)
            if len(requests)==1:
                msg={"role":"assistant","content":None,"tool_calls":[{"id":"call1","type":"function","function":{"name":"read","arguments":json.dumps({"path":"README.md"})}}]}
            else:
                assert any("ROUTE_FIXTURE" in str(m.get("content")) for m in req["messages"] if m["role"]=="tool")
                msg={"role":"assistant","content":"ROUTE_FIXTURE observed."}
            self.send({"choices":[{"index":0,"message":msg}],"usage":{"prompt_tokens":5,"completion_tokens":5}})
    upstream=ThreadingHTTPServer(("127.0.0.1",0),Upstream)
    t=threading.Thread(target=upstream.serve_forever,daemon=True);t.start()
    with tempfile.TemporaryDirectory(prefix="jani-route-") as tmp:
        outer=Path(tmp);work=outer/"work";work.mkdir();(work/"README.md").write_text("ROUTE_FIXTURE\n")
        key=secrets.token_urlsafe(32)
        keyfile=outer/"fixture-key";keyfile.write_text(key);keyfile.chmod(0o600)
        os.environ.update(WEBOPS_LLM_KEY_FILE=str(keyfile),WEBOPS_LLM_UPSTREAM_PORT=str(upstream.server_port),WEBOPS_LLM_BACKEND="vllm")
        spec=importlib.util.spec_from_file_location("fixture_gateway",gateway)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        server=ThreadingHTTPServer(("127.0.0.1",0),module.Handler)
        th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
        try:
            conn=http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=4)
            conn.request("GET","/v1/models");assert conn.getresponse().status==401;conn.close()
            base=f"http://127.0.0.1:{server.server_port}/v1"
            profiles={"version":1,"profiles":{
                "first":{"base":base,"model":"fixture-chat","keyEnv":"FIXTURE_INVALID","capabilities":["chat_tools"],"milliUsdPerHour":10},
                "second":{"base":base,"model":"fixture-chat","keyEnv":"FIXTURE_VALID","capabilities":["chat_tools"],"milliUsdPerHour":20}}}
            cfg=outer/"routes.json";cfg.write_text(json.dumps(profiles))
            env={k:v for k,v in os.environ.items() if not k.startswith(("JANI_","OPENAI_","ANTHROPIC_"))}
            env.update(FIXTURE_INVALID="wrong-fixture-key",FIXTURE_VALID=key,JANI_USER_SETTINGS=str(outer/"settings.json"))
            route=Path(__file__).with_name("jani_model_route.py").resolve()
            proc=subprocess.run([sys.executable,str(route),"--config",str(cfg),"--capability","chat_tools","--max-milli-usd-per-hour","20",
                "--jani",str(jani),"--","run","Read README.md.","--repo",str(work),"--state-dir",str(outer/"jani"),
                "--sandbox","off","--max-steps","6"],cwd=work,env=env,text=True,capture_output=True,timeout=45)
            assert proc.returncode==0,(proc.stdout,proc.stderr)
            assert "ROUTE_FIXTURE observed." in proc.stdout and len(requests)==2,(proc.stdout,proc.stderr)
            report=json.loads(proc.stderr.splitlines()[0])
            assert report["selected"]=="second" and report["observations"][0]["reason"]=="HTTP 401"
            assert key not in proc.stderr and key not in proc.stdout
            result={"actualWebOpsGateway":True,"upstreamScripted":True,"unauthenticated401":True,
                    "preSessionSelection":report,"janiToolTurn":True,"providerRequests":len(requests),"credentialExposed":False}
            a.out.write_text(json.dumps(result,indent=2)+"\n");print(json.dumps(result))
        finally:server.shutdown();server.server_close();th.join(timeout=2)
    upstream.shutdown();upstream.server_close();t.join(timeout=2)
if __name__=="__main__":main()
