#!/usr/bin/env python3
"""Shared disposable qualification driver; scripts model tool choices only."""
import json,os,subprocess,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer

def run(jani,root,outer,sequence,mcp,*,deliver=None,timeout=300,validate=None):
    events=[];errors=[];index=0
    class Model(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_POST(self):
            nonlocal index
            req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            try:
                if index:
                    n,a=sequence[index-1]
                    r=json.loads([m["content"] for m in req["messages"] if m["role"]=="tool"][-1])
                    data=r.get("data")
                    if isinstance(data,dict) and "content" in data:
                        try:data=json.loads(data["content"])
                        except (ValueError,TypeError):pass
                    event={"tool":n,"status":r["status"],"data":data,"error":r.get("error")}
                    if validate:validate(index-1,event)
                    events.append(event)
                if index<len(sequence):
                    n,a=sequence[index];index+=1
                    msg={"role":"assistant","content":None,"tool_calls":[{"id":"fixture-"+str(index),"type":"function","function":{"name":n,"arguments":json.dumps(a)}}]}
                else:msg={"role":"assistant","content":"Qualification operations finished; independent acceptance is authoritative."}
            except Exception as e:
                errors.append(str(e)[:1800]);msg={"role":"assistant","content":"Qualification halted."}
            raw=json.dumps({"choices":[{"message":msg}],"usage":{"prompt_tokens":10,"completion_tokens":5}}).encode()
            self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
    server=ThreadingHTTPServer(("127.0.0.1",0),Model);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
    env={k:v for k,v in os.environ.items() if not k.startswith(("JANI_","OPENAI_","ANTHROPIC_"))}
    env.update(JANI_API_KEY="fixture",JANI_MODEL="fixture",JANI_API_BASE=f"http://127.0.0.1:{server.server_port}/v1",JANI_USER_SETTINGS=str(outer/"settings.json"))
    cmd=[str(jani),*(deliver or ["run","Exercise approved qualification tools."]),"--repo",str(root),"--state-dir",str(outer/"jani-state"),"--mcp-config",str(mcp),"--sandbox","off","--max-steps",str(len(sequence)+4)]
    try:
        r=subprocess.run(cmd,cwd=root,env=env,capture_output=True,text=True,timeout=timeout)
        assert r.returncode==0 and not errors and index==len(sequence),(r.stderr[-1500:],r.stdout[-1500:],errors,index,len(sequence))
        return {"scriptedModelDriver":True,"events":events,"janiExit":r.returncode}
    finally:server.shutdown();server.server_close();t.join(timeout=2)

def config(outer,server,script,cfg,ro,effects,timeout=60):
    import sys
    p=outer/"mcp.json"
    c=outer/"adapter.json";c.write_text(json.dumps(cfg))
    p.write_text(json.dumps({"version":1,"mcpServers":{server:{"command":sys.executable,"args":[str(script),"--config",str(c),"--trusted-operator"],"runInWorktree":True,"tools":ro+effects,"readOnly":ro,"allow":effects,"timeoutSeconds":timeout}}}))
    return p
