#!/usr/bin/env python3
"""P6: actual GitHub CI observations and local staged promotion/rollback."""
import argparse,json,subprocess,tempfile,threading
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from p58_fixture_driver import run,config
from jani_engineering_common import digest

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--jani",type=Path,required=True);p.add_argument("--repo",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    assert __debug__;tools=Path(__file__).resolve().parent;jani=a.jani.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="jani-release-") as tmp:
        outer=Path(tmp);root=outer/"work";root.mkdir();state=outer/"release";state.mkdir(mode=0o700)
        # Read only historical public commits. No publication, production target
        # or repository mutation from the model.
        subprocess.run(["git","init","-q",str(root)],check=True)
        releases={}
        for alias,commit,rid,jobs in [
            ("previous","93900e4a3407128636dc8d77d2b6b82558c3671f",45143143066,["rust (ubuntu-latest)","rust (windows-latest)"]),
            ("candidate","f2a229b34b9a47b36ff34a7cf18ff1db79e5af88",45144096458,["rust (ubuntu-latest)","rust (windows-latest)"]),
            ("failed","7eb43d80ff93a23007f29c8446dd9b88d2216dc2",47305146740,["build-and-test (ubuntu-latest)","build-and-test (windows-latest)"])]:
            subprocess.run(["git","fetch","--depth","1","https://github.com/ifinsta/jani.git",commit],cwd=root,check=True,capture_output=True,timeout=30)
            # Commit-bound bytes, chosen solely for a disposable static
            # service, not an executable Jani release.
            path="Cargo.toml" if alias=="candidate" else "README.md";raw=subprocess.check_output(["git","show",commit+":"+path],cwd=root)
            releases[alias]={"commit":commit,"runId":rid,"workflowId":395530362,"branch":"main","requiredJobs":jobs,"artifact":path,"sha256":digest(raw)}
        # README may be unchanged across adjacent commits: use a file with
        # distinguishable committed bytes if needed.
        if releases["previous"]["sha256"]==releases["candidate"]["sha256"]:
            names=subprocess.check_output(["git","diff","--name-only",releases["previous"]["commit"],releases["candidate"]["commit"]],cwd=root,text=True).splitlines()
            for path in names:
                if not path.endswith(".md"):continue
                x=[subprocess.run(["git","show",releases[k]["commit"]+":"+path],cwd=root,capture_output=True) for k in ("previous","candidate")]
                if all(v.returncode==0 and len(v.stdout)<=256*1024 for v in x) and x[0].stdout!=x[1].stdout:
                    for k,v in zip(("previous","candidate"),x):releases[k].update(artifact=path,sha256=digest(v.stdout))
                    break
            else:
                # CI identity is still distinct; enforce different served
                # bytes when selecting the release fixture artifact.
                for path in names:
                    x=[subprocess.run(["git","show",releases[k]["commit"]+":"+path],cwd=root,capture_output=True) for k in ("previous","candidate")]
                    if all(v.returncode==0 and 0<len(v.stdout)<=256*1024 for v in x) and x[0].stdout!=x[1].stdout:
                        for k,v in zip(("previous","candidate"),x):releases[k].update(artifact=path,sha256=digest(v.stdout))
                        break
                else:raise AssertionError("no distinct committed artifact")
        assert releases["previous"]["sha256"]!=releases["candidate"]["sha256"]
        seen=[];reject_candidate=[False]
        class Service(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                pointer=state/"active.json"
                v=json.loads(pointer.read_text()) if pointer.exists() else None
                if v is None:self.send_response(503);self.end_headers();return
                alias=v["alias"];seen.append(alias)
                raw=(state/(alias+".artifact")).read_bytes()
                if reject_candidate[0] and alias=="candidate":raw=b"wrong bytes"
                self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        server=ThreadingHTTPServer(("127.0.0.1",0),Service);t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        cfg={"version":1,"workspace":str(root),"repository":"ifinsta/jani","state":str(state),"health":f"http://127.0.0.1:{server.server_port}/release","releases":releases}
        mcp=config(outer,"release",tools/"jani_release.py",cfg,["catalog","ci_status","status"],["stage","promote","rollback","reconcile"],90)
        def mc(n,a={}):return ("mcp__release__"+n,a)
        seq=[mc("ci_status",{"alias":"failed"}),mc("stage",{"alias":"failed"}),mc("stage",{"alias":"previous"}),mc("promote",{"alias":"previous"}),
             mc("stage",{"alias":"candidate"}),mc("promote",{"alias":"candidate"}),mc("rollback"),mc("promote",{"alias":"candidate"}),mc("status")]
        def validate(i,e):
            if i==1:assert e["status"]!="ok",e;return
            assert e["status"]=="ok",e;d=e["data"]
            if i==0:assert not d["eligible"] and d["conclusion"]=="failure" and any(j["failedSteps"] for j in d["jobs"])
            if i in (2,4):assert d["staged"]
            if i in (3,5,6):assert d["promoted"] and d["healthDigestVerified"]
            if i==6:assert d["active"]=="previous";reject_candidate[0]=True
            if i==7:assert not d["promoted"] and d["rollbackVerified"] and d["active"]=="previous"
            if i==8:assert d["activeVerified"] and d["active"]=="previous" and d["intent"] is None
        try:
            result=run(jani,root,outer,seq,mcp,validate=validate,timeout=180)
            import urllib.request
            raw=urllib.request.urlopen(cfg["health"],timeout=5).read()
            assert digest(raw)==releases["previous"]["sha256"]
            result.update(passed=True,actualGitHub=True,localStaticRelease=True,independentServedDigest=digest(raw),servedAliases=seen,failedCIPromotionDenied=True)
            a.out.write_text(json.dumps(result,indent=2)+"\n");print(json.dumps({"passed":True,"events":len(result["events"]),"independentServedDigest":digest(raw)}))
        finally:server.shutdown();server.server_close();t.join(timeout=2)
if __name__=="__main__":main()
