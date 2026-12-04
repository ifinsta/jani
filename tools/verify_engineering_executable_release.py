#!/usr/bin/env python3
"""Actual executable activation and rollback using historic successful CI commits.

Disposable fixture: a trusted operator activation script signals a private Unix
socket; an independent supervisor starts the selected committed Python artifact.
"""
import argparse,json,os,socket,socketserver,subprocess,tempfile,threading,time,urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from p58_fixture_driver import run,config
from jani_engineering_common import digest

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True);p.add_argument("--out",type=Path,required=True);p.add_argument("--disposable",action="store_true")
    a=p.parse_args();assert a.disposable and __debug__
    tools=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="jani-exec-release-") as tmp:
        outer=Path(tmp);root=outer/"work";root.mkdir();state=outer/"state";state.mkdir(mode=0o700);content=outer/"content";content.mkdir()
        (content/"probe.txt").write_text("healthy executable release\n")
        subprocess.run(["git","init","-q",str(root)],check=True)
        releases={}
        for alias,commit,rid,path in [
            ("previous","93900e4a3407128636dc8d77d2b6b82558c3671f",45143143066,"tools/serve_updates.py"),
            ("candidate","f2a229b34b9a47b36ff34a7cf18ff1db79e5af88",45144096458,"tools/doccheck.py")]:
            subprocess.run(["git","fetch","--depth","1","https://github.com/ifinsta/jani.git",commit],cwd=root,check=True,capture_output=True,timeout=45)
            raw=subprocess.check_output(["git","show",commit+":"+path],cwd=root)
            releases[alias]={"commit":commit,"runId":rid,"workflowId":395530362,"branch":"main","requiredJobs":["rust (ubuntu-latest)","rust (windows-latest)"],"artifact":path,"sha256":digest(raw)}
        child=None;active=None;starts=[];stopped=[];lock=threading.Lock()
        def stop():
            nonlocal child,active
            if child is not None:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.wait()
                stopped.append(child.pid);child=None
            active=None
        def activate():
            nonlocal child,active
            stop()
            pointer=json.loads((state/"active.json").read_text())
            if pointer is None:return True
            alias=pointer["alias"];release=releases[alias];path=state/(alias+".artifact")
            assert pointer["sha256"]==release["sha256"]==digest(path.read_bytes())
            with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
            # Only reviewed historical source bytes are executed. The candidate
            # deliberately has an incompatible entrypoint and must be rolled back.
            child=subprocess.Popen(["/usr/bin/python3","-I",str(path),"--root",str(content),"--host","127.0.0.1","--port",str(port)],
                                  cwd=content,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            starts.append({"alias":alias,"pid":child.pid})
            deadline=time.monotonic()+6
            while time.monotonic()<deadline and child.poll() is None:
                try:
                    if urllib.request.urlopen(f"http://127.0.0.1:{port}/probe.txt",timeout=.4).read()==(content/"probe.txt").read_bytes():
                        active=(alias,port);return True
                except OSError:pass
                time.sleep(.1)
            stop();return False
        class Control(socketserver.StreamRequestHandler):
            def handle(self):
                if self.rfile.readline(20)!=b"activate\n":return
                with lock:
                    try:ok=activate()
                    except Exception:stop();ok=False
                self.wfile.write(b"ok\n" if ok else b"failed\n")
        sock=outer/"activation.sock";ctrl=socketserver.UnixStreamServer(str(sock),Control);os.chmod(sock,0o600)
        class Observer(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_GET(self):
                with lock:
                    try:
                        if active is None or child is None or child.poll() is not None:raise ValueError("not ready")
                        alias,port=active
                        assert urllib.request.urlopen(f"http://127.0.0.1:{port}/probe.txt",timeout=1).read()==(content/"probe.txt").read_bytes()
                        raw=(state/(alias+".artifact")).read_bytes()
                        assert digest(raw)==releases[alias]["sha256"]
                    except Exception:self.send_response(503);self.end_headers();return
                    self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        server=ThreadingHTTPServer(("127.0.0.1",0),Observer)
        threads=[threading.Thread(target=x.serve_forever,daemon=True) for x in (ctrl,server)]
        for t in threads:t.start()
        hook=outer/"activate.py"
        hook.write_text("import socket,sys\nwith socket.socket(socket.AF_UNIX) as s:\n s.settimeout(12)\n s.connect("+repr(str(sock))+")\n s.sendall(b'activate\\n')\n sys.exit(0 if s.makefile('rb').readline(20)==b'ok\\n' else 1)\n")
        cfg={"version":1,"workspace":str(root),"repository":"ifinsta/jani","state":str(state),
             "health":f"http://127.0.0.1:{server.server_port}/release","releases":releases,
             "activation":{"script":str(hook),"sha256":digest(hook.read_bytes())}}
        mcp=config(outer,"release",tools/"jani_release.py",cfg,["catalog","ci_status","status"],["stage","promote","rollback","reconcile"],90)
        seq=[("stage",{"alias":"previous"}),("promote",{"alias":"previous"}),("stage",{"alias":"candidate"}),("promote",{"alias":"candidate"}),("status",{})]
        def validate(i,e):
            assert e["status"]=="ok",e
            d=e["data"]
            if i==1:assert d["promoted"] and d["active"]=="previous"
            if i==3:assert not d["promoted"] and d["rollbackVerified"] and d["active"]=="previous"
            if i==4:assert d["activeVerified"] and d["intent"] is None
        try:
            result=run(a.jani.resolve(strict=True),root,outer,[("mcp__release__"+n,args) for n,args in seq],mcp,validate=validate,timeout=240)
            assert [x["alias"] for x in starts]==["previous","candidate","previous"]
            assert len({x["pid"] for x in starts})==3 and active[0]=="previous"
            assert digest(urllib.request.urlopen(cfg["health"],timeout=3).read())==releases["previous"]["sha256"]
            with lock:stop()
            assert len(stopped)==3
            result.update(passed=True,actualGitHub=True,actualExecutable=True,processStarts=starts,allProcessesReaped=True,rollbackVerified=True)
            a.out.write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps({"passed":True,"actualExecutable":True,"actualGitHub":True,"processStarts":3,"allProcessesReaped":True}))
        finally:
            ctrl.shutdown();server.shutdown();ctrl.server_close();server.server_close()
            with lock:stop()
            for t in threads:t.join(timeout=2)
if __name__=="__main__":main()
