"""P2: bounded local process supervision and diagnostic observations."""
import collections
import http.client
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

from jani_engineering_common import *
from edge_telemetry_summary import decode, inspect_local
from jani_debugger import DebugSession

def loopback_url(value):
    require(isinstance(value,str) and len(value)<=1024, "invalid URL")
    u=urlsplit(value)
    require(u.scheme=="http" and u.hostname=="127.0.0.1" and u.port and not u.username
            and not u.password and not u.fragment and not u.query, "explicit HTTP IPv4 loopback URL required")
    require(u.netloc==f"127.0.0.1:{u.port}", "noncanonical loopback origin")
    require(u.path.startswith("/") or not u.path, "invalid URL path")
    return u

class Service:
    def __init__(self, argv, root, lifetime):
        self.started=time.monotonic()
        self.proc=subprocess.Popen([sys.executable,str(Path(__file__).with_name("jani_process_guard.py")),str(lifetime),*argv],
                                  cwd=root,env=clean_env(),stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        self.logs=collections.deque(maxlen=128)
        self.seq=0
        self.lock=threading.Lock()
        self.stopped=False
        self.threads=[]
        for channel,pipe in (("stdout",self.proc.stdout),("stderr",self.proc.stderr)):
            def reader(channel=channel,pipe=pipe):
                try:
                    while True:
                        raw=pipe.readline(1024)
                        if not raw: break
                        with self.lock:
                            self.seq+=1
                            self.logs.append({"sequence":self.seq,"stream":channel,
                                              "text":scrub(raw.decode("utf-8","replace").rstrip())})
                finally:
                    pipe.close()
            t=threading.Thread(target=reader,daemon=True); t.start();self.threads.append(t)

    def status(self):
        code=self.proc.poll()
        return {"supervisorPid":self.proc.pid,"running":code is None and not self.stopped,"exitCode":code,
                "elapsedMs":round((time.monotonic()-self.started)*1000),"stopRequested":self.stopped}
    def close(self):
        with self.lock:
            if self.stopped:return
            self.stopped=True
        # Closing the lease also handles abrupt adapter exit (kernel EOF).
        if self.proc.stdin:self.proc.stdin.close()
        self.proc.wait(timeout=5)
        for t in self.threads:t.join(timeout=1)
    def tail(self, after):
        with self.lock:
            items=[v for v in self.logs if v["sequence"]>after][:32]
            return {"entries":items,"lastSequence":self.seq,"truncated":bool(self.logs and self.logs[0]["sequence"]>after+1) or len(items)==32}

class Runtime:
    def __init__(self,root,artifacts,cfg):
        require(sys.platform.startswith("linux"),"runtime supervisor currently requires Linux")
        self.root=root;self.artifacts=artifacts;self.spec=cfg.get("services",{});self.live={};self.debuggers={}
        require(isinstance(self.spec,dict) and len(self.spec)<=8,"service limit")
        for label,s in self.spec.items():
            name(label); exact(s,("argv","health"),("debugArgv","lifetimeSeconds"))
            for key in ("argv","debugArgv"):
                if key not in s:continue
                a=s[key];require(isinstance(a,list) and 1<=len(a)<=32 and all(isinstance(x,str) and len(x)<=2048 and "\x00" not in x for x in a),"invalid operator argv")
                require(Path(a[0]).is_absolute() and Path(a[0]).is_file(),"absolute operator executable required")
            loopback_url(s["health"])
            n=s.get("lifetimeSeconds",180)
            require(type(n) is int and 5<=n<=600,"invalid service lifetime")
        self.edge=cfg.get("edge")
        if self.edge:
            exact(self.edge,("tenant","device","stream","epoch"),("summary","inspector","database"))
            require(("summary" in self.edge and "inspector" not in self.edge and "database" not in self.edge)
                    or ("summary" not in self.edge and "inspector" in self.edge and "database" in self.edge),
                    "configure summary or local inspector/database")
            if "summary" in self.edge:
                self.edge_path=operator_path(self.edge["summary"],root)
            else:
                self.edge_inspector=operator_path(self.edge["inspector"],root)
                self.edge_database=operator_path(self.edge["database"],root)
    def tools(self):
        service={"service":ID}
        return [
            tool("runtime_start","Start a named operator-configured service.",service,("service",)),
            tool("runtime_stop","Stop a service process group owned by this session.",service,("service",)),
            tool("runtime_status","Inspect owned process state and exit code.",service,("service",),True),
            tool("runtime_logs","Read a bounded, redacted tail of owned service stdout/stderr.",{**service,"after":{"type":"integer","minimum":0}},("service",),True),
            tool("runtime_health","Probe the operator-configured local HTTP endpoint without redirects.",service,("service",),True),
            tool("runtime_debug","Launch a configured executable in GDB batch mode and collect a bounded backtrace. Never attaches to arbitrary processes.",service,("service",)),
            tool("debug_open","Start persistent GDB/MI session for configured debug target.",service,("service",)),
            tool("debug_breakpoint","Set function or workspace source-line breakpoint.",{**service,"function":STR,"path":STR,"line":{"type":"integer"}},("service",)),
            tool("debug_remove","Remove owned breakpoint.",{**service,"number":STR},("service","number")),
            tool("debug_resume","Run, next, step, finish or continue until next stop.",{**service,"action":{"type":"string","enum":["run","next","step","finish","continue"]}},("service","action")),
            tool("debug_stack","Inspect bounded stopped stack frames.",service,("service",),True),
            tool("debug_close","Close persistent debugger and terminate owned inferior.",service,("service",)),
            tool("runtime_edge","Read exact-scope counters from an operator-provisioned Edge summary.",{},(),True),
        ]
    def call(self,op,a):
        if op.startswith("debug_"):
            label=name(a.get("service"))
            require(label in self.spec and "debugArgv" in self.spec[label],"debug target not configured")
            current=self.debuggers.get(label)
            if op=="debug_open":
                exact(a,("service",))
                require(current is None or current.state=="closed","debugger already open")
                self.debuggers[label]=DebugSession(self.root,self.spec[label]["debugArgv"])
                return {"state":"ready"}
            require(current is not None and current.state!="closed","debugger not open")
            if op=="debug_breakpoint":
                exact(a,("service",),("function","path","line"))
                return current.breakpoint(a.get("function"),a.get("path"),a.get("line"))
            if op=="debug_remove":
                exact(a,("service","number"));return current.remove(a["number"])
            if op=="debug_resume":
                exact(a,("service","action"));return current.resume(a["action"])
            if op=="debug_stack":
                exact(a,("service",));return current.stack()
            if op=="debug_close":
                exact(a,("service",));current.close();return {"closed":True}
            raise ValueError("unknown debugger operation")
        if op=="runtime_edge":
            exact(a);require(self.edge is not None,"Edge summary not configured")
            e=self.edge
            if "summary" in e:
                raw=read_bytes(self.edge_path,8192)
                result=decode(raw,e["tenant"],e["device"],e["stream"],e["epoch"])
                source="operator_summary"
            else:
                result=inspect_local(self.edge_inspector,self.edge_database,e["tenant"],e["device"],e["stream"],e["epoch"])
                raw=json.dumps(result,sort_keys=True,separators=(",",":")).encode()
                source="local_inspector"
            return {"summary":result,"sha256":digest(raw),"source":source,
                    "sourceAuthenticated":False,"remoteExecution":False}
        exact(a,("service",),("after",) if op=="runtime_logs" else ())
        label=name(a["service"]);require(label in self.spec,"service not configured")
        s=self.spec[label]; current=self.live.get(label)
        if op=="runtime_start":
            require(current is None or not current.status()["running"],"service already running")
            if current:current.close()
            self.live[label]=Service(s["argv"],self.root,s.get("lifetimeSeconds",180))
            return self.live[label].status()
        if op=="runtime_debug":
            require("debugArgv" in s,"debug target not configured")
            # Fixed commands, no user-supplied expressions or arbitrary attach.
            argv=["/usr/bin/gdb","--nx","--nh","--batch","-iex","set auto-load off","-ex","set debuginfod enabled off",
                  "-ex","set pagination off","-ex","run","-ex","thread apply all bt 12","--args",*s["debugArgv"]]
            debug=Service(argv,self.root,25)
            try:
                debug.proc.wait(timeout=22)
                debug.close()
                logs=debug.tail(0)
                return {"exitCode":debug.proc.returncode,"backtrace":logs["entries"],"truncated":logs["truncated"],
                        "debugger":"gdb","target":label,"requiresVerification":True}
            finally:debug.close()
        require(current is not None,"service not started by this session")
        if op=="runtime_status":return current.status()
        if op=="runtime_stop":current.close();return current.status()
        if op=="runtime_logs":
            after=a.get("after",0);require(type(after) is int and after>=0,"invalid log cursor")
            return current.tail(after)
        if op=="runtime_health":
            require(current.status()["running"],"service not running")
            u=loopback_url(s["health"]); conn=http.client.HTTPConnection(u.hostname,u.port,timeout=2)
            start=time.monotonic()
            try:
                conn.request("GET",u.path or "/",headers={"Connection":"close"})
                r=conn.getresponse()
                return {"status":r.status,"healthy":200<=r.status<300,"latencyMs":round((time.monotonic()-start)*1000),
                        "redirectFollowed":False}
            except (OSError,http.client.HTTPException) as exc:
                return {"healthy":False,"error":scrub(str(exc)),"latencyMs":round((time.monotonic()-start)*1000)}
            finally:conn.close()
        raise ValueError("unknown runtime operation")
    def close(self):
        errors=[]
        for resource in [*self.debuggers.values(),*self.live.values()]:
            try:resource.close()
            except Exception as exc:errors.append(scrub(str(exc)))
        if errors:raise RuntimeError("cleanup requires reconciliation: "+"; ".join(errors))
