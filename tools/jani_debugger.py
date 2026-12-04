"""Persistent, bounded GDB/MI debugger for operator-pinned local targets.

No expression evaluation, raw debugger commands, arbitrary attach, or arbitrary
file targets. A timeout ends the session rather than leaving execution ambiguous.
"""
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time
from jani_engineering_common import require, scrub


class DebugSession:
    def __init__(self, root, argv, lifetime=120):
        self.root=root
        self.state="ready"
        self.token=0
        self.breakpoints=set()
        self.lines=queue.Queue(maxsize=512)
        self.process=subprocess.Popen([
            sys.executable,str(Path(__file__).with_name("jani_process_guard.py")),
            str(lifetime),"--interactive","/usr/bin/gdb","--nx","--nh","--quiet",
            "--interpreter=mi2","-iex","set auto-load off","-iex",
            "set debuginfod enabled off","--args",*argv
        ],cwd=root,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
            env={k:v for k,v in os.environ.items() if k in ("PATH","LANG","LC_ALL","TZ","TMPDIR")},
            start_new_session=True)
        def reader():
            try:
                while True:
                    raw=self.process.stdout.readline(16385)
                    if not raw:break
                    if len(raw)>16384:
                        self.lines.put(None);return
                    try:self.lines.put(raw.decode("utf-8","replace").rstrip(),timeout=1)
                    except queue.Full:return
            finally:
                self.process.stdout.close()
                try:self.lines.put_nowait(None)
                except queue.Full:pass
        self.reader=threading.Thread(target=reader,daemon=True)
        self.reader.start()
        try:
            self.command("-gdb-set confirm off")
            self.command("-gdb-set pagination off")
            self.command("-gdb-set mi-async on")
            self.command("-gdb-set print frame-arguments none")
            self.command("-inferior-tty-set /dev/null")
        except Exception:
            self.close();raise

    def command(self, cmd, running=False):
        require(self.process.poll() is None and self.state!="closed","debugger closed")
        self.token+=1
        marker=str(self.token)
        self.process.stdin.write((marker+cmd+"\n").encode());self.process.stdin.flush()
        result=None;stopped=None;lines=[];deadline=time.monotonic()+8
        try:
            while time.monotonic()<deadline:
                line=self.lines.get(timeout=max(.01,deadline-time.monotonic()))
                if line is None:raise RuntimeError("debugger disconnected or output exceeded limit")
                # Only protocol records, not arbitrary inferior stdout, determine state.
                if line.startswith(marker+"^"):
                    result=line[len(marker)+1:]
                    if result.startswith("error"):
                        raise ValueError("GDB rejected operation: "+scrub(result)[:1000])
                if line.startswith("*stopped,"):
                    stopped=line
                    self.state="exited" if re.search(r'reason="exited(?:-normally|-signalled)?"',line) else "stopped"
                if line.startswith(("*","=")) or line.startswith(marker+"^"):
                    if len(lines)<20:lines.append(scrub(line)[:1000])
                if result is not None and (not running or stopped is not None):
                    return {"state":self.state,"result":scrub(result)[:12000],
                            "stop":scrub(stopped)[:3000] if stopped else None,"records":lines}
            raise TimeoutError("debugger operation deadline exceeded")
        except (queue.Empty,TimeoutError,RuntimeError, OSError):
            self.close()
            raise RuntimeError("debugger session ended after deadline or transport failure")

    def breakpoint(self, function=None, path=None, line=None):
        require(self.state in ("ready","stopped"),"breakpoint requires ready or stopped target")
        if function is not None:
            require(path is None and line is None and isinstance(function,str) and
                    re.fullmatch(r"[A-Za-z_][A-Za-z0-9_:]{0,119}",function),"invalid function symbol")
            location=function
        else:
            require(isinstance(path,str) and re.fullmatch(r"[A-Za-z0-9_./-]{1,240}",path)
                    and not path.startswith("/") and all(x not in ("",".","..",".git",".jani") for x in path.split("/")),
                    "invalid source path")
            full=self.root/path
            require(full.is_file() and full.resolve()==full and full.is_relative_to(self.root),"source outside workspace")
            require(type(line) is int and 1<=line<=1_000_000,"invalid source line")
            location=str(full)+":"+str(line)
        r=self.command("-break-insert "+json.dumps(location))
        m=re.search(r'number="([0-9]+)"',r["result"])
        require(m is not None,"breakpoint number missing")
        self.breakpoints.add(m.group(1))
        r["breakpoint"]=m.group(1)
        return r

    def remove(self,number):
        require(isinstance(number,str) and number in self.breakpoints,"unknown owned breakpoint")
        r=self.command("-break-delete "+number);self.breakpoints.remove(number);return r

    def resume(self,action):
        allowed={"run":"-exec-run","next":"-exec-next","step":"-exec-step","continue":"-exec-continue","finish":"-exec-finish"}
        require(action in allowed,"unsupported debugger action")
        require(self.state==("ready" if action=="run" else "stopped"),"invalid debugger state")
        self.state="running"
        try:return self.command(allowed[action],running=True)
        except Exception:self.close();raise

    def stack(self):
        require(self.state=="stopped","target not stopped")
        return self.command("-stack-list-frames 0 11")
    def close(self):
        if self.state=="closed":return
        self.state="closed"
        if self.process.stdin and not self.process.stdin.closed:
            self.process.stdin.close()
        self.process.wait(timeout=5)
        self.reader.join(timeout=1)
