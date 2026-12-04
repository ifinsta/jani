#!/usr/bin/env python3
"""Real SSH protocol and Docker fail-closed qualification through Jani."""
import argparse
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json,os,subprocess,sys,tempfile,threading
from pathlib import Path
from jani_engineering_common import digest
from jani_remote_targets import Targets

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True);p.add_argument("--ssh-fixture",type=Path,required=True)
    p.add_argument("--docker-socket",required=True);p.add_argument("--out",type=Path,required=True)
    p.add_argument("--disposable",action="store_true");a=p.parse_args();assert a.disposable and __debug__
    with tempfile.TemporaryDirectory(prefix="jani-targets-") as tmp:
        outer=Path(tmp);work=outer/"work";work.mkdir();state=outer/"state";state.mkdir(mode=0o700)
        source=outer/"input";source.write_bytes(b"remote-targets fixture\n")
        common={"leaseSeconds":600,"inputs":{"input":{"path":str(source),"sha256":digest(source.read_bytes())}},
            "jobs":{"check":{"argv":["/usr/bin/python3","-c","from pathlib import Path; Path('result').write_bytes(Path('input').read_bytes().upper())"],"seconds":8}},"outputs":{"result":"result"}}
        ssh={"host":"127.0.0.1","port":2229,"user":"jani-fixture-ssh","identityFile":str(a.ssh_fixture/"client"),"knownHosts":str(a.ssh_fixture/"known_hosts"),"python":"/usr/bin/python3"}
        docker={"socket":a.docker_socket,"image":"sha256:"+"0"*64,"python":"/usr/local/bin/python3","memoryMiB":128,"cpus":1,"pids":32}
        cfg={"version":1,"workspace":str(work),"state":str(state),"targets":{"ssh":{**common,"kind":"ssh","transport":ssh},"docker":{**common,"kind":"docker","transport":docker}}}
        config=outer/"targets.json";config.write_text(json.dumps(cfg));mcp=outer/"mcp.json"
        ro=["catalog","status"];effects=["open","upload","run_job","job_result","download","release"]
        mcp.write_text(json.dumps({"version":1,"mcpServers":{"remote":{"command":sys.executable,"args":[str(Path(__file__).with_name("jani_remote_targets.py").resolve()),"--config",str(config),"--trusted-operator"],"runInWorktree":True,"tools":ro+effects,"readOnly":ro,"allow":effects,"timeoutSeconds":60}}}))
        seq=[("catalog",{}),("open",{"alias":"ssh"}),("upload",{"alias":"ssh","label":"input"}),("run_job",{"alias":"ssh","label":"check"}),("job_result",{"alias":"ssh","label":"check"}),("download",{"alias":"ssh","label":"result"}),("release",{"alias":"ssh"}),("open",{"alias":"docker"}),("release",{"alias":"docker"})]
        events=[];errors=[];index=0
        class Model(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                nonlocal index
                req=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                try:
                    if index:
                        n,arg=seq[index-1];r=json.loads([m["content"] for m in req["messages"] if m["role"]=="tool"][-1])
                        denied=n=="open" and arg["alias"]=="docker"
                        assert (r["status"]!="ok") if denied else (r["status"]=="ok"),r
                        d={} if denied else json.loads(r["data"]["content"])
                        if n in ("run_job","job_result"):assert d["exitCode"]==0 and not d["timedOut"]
                        if n=="release":assert d["released"]
                        events.append({"tool":n,"args":arg,"denied":denied,"observation":d})
                    if index<len(seq):
                        n,arg=seq[index];index+=1;msg={"role":"assistant","content":None,"tool_calls":[{"id":"target-"+str(index),"type":"function","function":{"name":"mcp__remote__"+n,"arguments":json.dumps(arg)}}]}
                    else:msg={"role":"assistant","content":"SSH workload verified; missing Docker image refused."}
                except Exception as e:errors.append(str(e)[:1500]);msg={"role":"assistant","content":"Qualification halted."}
                raw=json.dumps({"choices":[{"message":msg}],"usage":{"prompt_tokens":10,"completion_tokens":5}}).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.send_header("Content-Type","application/json");self.end_headers();self.wfile.write(raw)
        server=ThreadingHTTPServer(("127.0.0.1",0),Model);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        env={k:v for k,v in os.environ.items() if not k.startswith(("JANI_","OPENAI_","ANTHROPIC_"))}
        env.update(JANI_API_KEY="fixture",JANI_MODEL="fixture",JANI_API_BASE=f"http://127.0.0.1:{server.server_port}/v1",JANI_USER_SETTINGS=str(outer/"settings.json"))
        result={"scriptedDriver":True,"realSSH":True,"dockerNegativeOnly":True,"events":events,"errors":errors}
        try:
            r=subprocess.run([str(a.jani.resolve(strict=True)),"run","Verify configured remote target and release it.","--repo",str(work),"--state-dir",str(outer/"jani"),"--mcp-config",str(mcp),"--sandbox","off","--max-steps","20"],cwd=work,env=env,text=True,capture_output=True,timeout=120)
            assert r.returncode==0 and not errors and index==len(seq),(r.stderr,errors)
            assert (state/"ssh-result.artifact").read_bytes()==source.read_bytes().upper()
            ledger=json.loads((state/"remote-ledger.json").read_text());assert all(e["phase"]=="released" for e in ledger["entries"].values())
            assert not (Path("/tmp")/ledger["entries"]["ssh"]["name"]).exists()
            # A wrong pinned host key must fail, never trust-on-first-use.
            bad=outer/"wrong-host";bad.write_text("[127.0.0.1]:2229 "+(a.ssh_fixture/"client.pub").read_text().strip()+"\n")
            from jani_remote_targets import SSH
            transport=SSH({**ssh,"knownHosts":str(bad)},work)
            try:transport.create({"name":"jani-"+"1"*20});raise AssertionError("wrong host key accepted")
            except ValueError:pass
            result["hostKeyMismatchDenied"]=True;result["independentArtifact"]=digest((state/"ssh-result.artifact").read_bytes());result["remoteDirectoryRemoved"]=True;result["passed"]=True
        except Exception as e:result["passed"]=False;errors.append(str(e)[:2000]);raise
        finally:
            server.shutdown();server.server_close();t.join(timeout=2)
            a.out.write_text(json.dumps(result,indent=2)+"\n");print(json.dumps({"passed":result.get("passed"),"errors":errors,"events":len(events)}))
if __name__=="__main__":main()
