#!/usr/bin/env python3
"""Qualify Linux Landlock on actual engineering runtime/browser children.

Run as a dedicated non-root test user in a disposable environment. The test
proves path/port restrictions, not address confinement, UDP isolation or a
production browser sandbox. Namespace mode must not silently fall back.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from verify_engineering_p23 import APP, GOOD, port

PROBE = r'''
import json, socket, sys
from pathlib import Path
outside=Path(sys.argv[1]);scratch=Path(sys.argv[2]);wrong=int(sys.argv[3]);allowed=int(sys.argv[4])
checks={}
for label,action in [
 ("outsideReadDenied",lambda:(outside/"sentinel").read_text()),
 ("outsideWriteDenied",lambda:(outside/"sentinel").write_text("bad")),
 ("worktreeWriteDenied",lambda:Path("app.json").write_text("bad")),
 ("otherTcpBindDenied",lambda:socket.socket().bind(("127.0.0.1",wrong))),
 ("otherTcpConnectDenied",lambda:socket.socket().connect(("127.0.0.1",wrong)))]:
 try:action();checks[label]=False
 except PermissionError:checks[label]=True
(scratch/"allowed").write_text("ok")
checks["scratchWriteAllowed"]=(scratch/"allowed").read_text()=="ok"
with socket.socket() as s:
 s.bind(("127.0.0.1",allowed));checks["allowedTcpBind"]=True
print(json.dumps(checks),flush=True)
'''

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--chromium",type=Path,required=True)
    ap.add_argument("--out",type=Path,required=True)
    ap.add_argument("--disposable-fixture",action="store_true")
    args=ap.parse_args()
    if not args.disposable_fixture or not __debug__ or os.geteuid()==0:
        ap.error("dedicated non-root disposable fixture and assertions required")
    tools=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="jani-isolated-") as tmp:
        outer=Path(tmp);root=outer/"work";root.mkdir()
        art=outer/"art";art.mkdir(mode=0o700)
        scratch=outer/"scratch";scratch.mkdir(mode=0o700)
        outside=outer/"outside";outside.mkdir()
        (outside/"sentinel").write_text("private fixture")
        # Establish ordinary DAC permits the operations before Landlock.
        assert (outside/"sentinel").read_text()=="private fixture"
        (outside/"sentinel").write_text("private fixture")
        (root/"app.json").write_text(json.dumps(GOOD))
        (root/"server.py").write_text(APP)
        (root/"probe.py").write_text(PROBE)
        serviceport=port();probeport=port();wrong=port()
        config=outer/"engineering.json";config.write_text(json.dumps({"version":1,"workspace":str(root),"artifacts":str(art),
          "services":{"app":{"argv":[sys.executable,"server.py",str(serviceport)],"health":f"http://127.0.0.1:{serviceport}/health"},
          "probe":{"argv":[sys.executable,"probe.py",str(outside),str(scratch),str(wrong),str(probeport)],"health":f"http://127.0.0.1:{probeport}/"}},
          "browser":{"origin":f"http://127.0.0.1:{serviceport}","executable":str(args.chromium.resolve(strict=True)),
                     "viewports":{"desktop":{"width":800,"height":600}},"allowNoSandbox":True}}))
        candidates=[root,Path(sys.prefix),Path("/usr"),Path("/etc/fonts"),Path("/etc/ld.so.cache"),
                    Path("/etc/passwd"),Path("/etc/group"),Path("/etc/localtime"),Path("/dev/urandom"),Path("/proc"),Path("/sys"),
                    *map(Path,["/etc/ssl/openssl.cnf","/etc/chromium","/etc/machine-id","/etc/nsswitch.conf","/etc/hosts",
                    "/etc/resolv.conf","/etc/host.conf","/etc/ssl/certs","/etc/alternatives","/etc/chromium.d","/etc/X11","/etc/xdg","/etc/gtk-3.0","/etc/timezone"])]
        reads=list(dict.fromkeys(str(p.resolve()) for p in candidates if p.exists()))
        profile=outer/"profile.json";profile.write_text(json.dumps({"version":1,"workspace":str(root),"readOnly":reads,
             "writable":[str(art),str(scratch)],"tcpPorts":[serviceport,probeport],"scratch":str(scratch)}))
        cmd=[sys.executable,str(tools/"jani_engineering_isolation.py"),"--config",str(config),"--profile",str(profile)]
        proc=subprocess.Popen([*cmd,"--mode","landlock"],cwd=root,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        i=0
        def rpc(method,params):
            nonlocal i
            i+=1
            proc.stdin.write(json.dumps({"jsonrpc":"2.0","id":i,"method":method,"params":params})+"\n");proc.stdin.flush()
            line=proc.stdout.readline()
            if not line:raise RuntimeError(proc.stderr.read())
            r=json.loads(line);assert "result" in r,r
            return r["result"]
        def call(name,args={}):
            r=rpc("tools/call",{"name":name,"arguments":args})
            data=json.loads(r["content"][0]["text"])
            assert not r.get("isError"),data
            return data
        try:
            rpc("initialize",{})
            call("runtime_start",{"service":"probe"})
            for _ in range(80):
                if not call("runtime_status",{"service":"probe"})["running"]:break
                time.sleep(.05)
            logs=call("runtime_logs",{"service":"probe"})
            tests=next(json.loads(x["text"]) for x in logs["entries"] if x["text"].startswith("{"))
            assert all(tests.values()),tests
            call("runtime_stop",{"service":"probe"})
            call("runtime_start",{"service":"app"})
            for _ in range(40):
                health=call("runtime_health",{"service":"app"})
                if health.get("healthy"):break
                time.sleep(.05)
            assert health["status"]==200,health
            call("browser_open",{"viewport":"desktop"})
            call("browser_navigate",{"path":"/"})
            screenshot=call("browser_screenshot",{"label":"isolated"})
            call("browser_close");call("runtime_stop",{"service":"app"})
        finally:
            proc.stdin.close()
            try:proc.wait(timeout=10)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        assert proc.returncode==0,proc.stderr.read()
        # No fallback: run strict namespace mode with the same operator scope.
        # It may succeed on a capable host, but a mere handshake/EOF is not
        # evidence of full runtime/browser namespace isolation.
        ns=outer/"namespace.json";p=json.loads(profile.read_text())
        p["readOnly"]=[x for x in reads if not x.startswith(("/proc","/dev"))];ns.write_text(json.dumps(p))
        test=subprocess.run([sys.executable,str(tools/"jani_engineering_isolation.py"),"--config",str(config),"--profile",str(ns),"--mode","namespace"],
              cwd=root,input="",capture_output=True,text=True,timeout=15)
        result={"kernelLandlockChildChecks":tests,"runtimeHealth":health,"browserScreenshot":screenshot,
                "namespaceExit":test.returncode,"namespaceStderr":test.stderr[-1000:],
                "namespaceFullQualification":False,"scope":"filesystem and TCP port only; no production or full network guarantee"}
        args.out.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2))
if __name__=="__main__":main()
