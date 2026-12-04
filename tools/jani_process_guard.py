#!/usr/bin/env python3
"""Linux owned-process watchdog. The parent's pipe is a liveness lease.

The target never inherits the lease. On EOF, deadline, or exit, terminate
the owned process group while its leader is still unreaped. This is not
containment against a target deliberately escaping its process group.
"""
import os
import select
import signal
import subprocess
import sys
import time


def main():
    lifetime=float(sys.argv[1])
    argv=sys.argv[2:]
    interactive=bool(argv and argv[0]=="--interactive")
    if interactive:argv=argv[1:]
    if not 1<=lifetime<=600 or not argv or not os.path.isabs(argv[0]):
        return 2
    child=subprocess.Popen(argv,stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,start_new_session=True,
                           close_fds=True)
    deadline=time.monotonic()+lifetime
    stop=False
    def on_signal(*_):
        nonlocal stop
        stop=True
    signal.signal(signal.SIGTERM,on_signal)
    signal.signal(signal.SIGINT,on_signal)
    exited=False
    try:
        while not stop and time.monotonic()<deadline:
            # WNOWAIT keeps the group leader's PID reserved until cleanup.
            info=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
            if info is not None:
                exited=True;break
            ready,_,_=select.select([sys.stdin.buffer],[],[],0.05)
            if ready:
                raw=os.read(sys.stdin.fileno(),4096 if interactive else 1)
                if not raw:break
                if interactive:
                    child.stdin.write(raw);child.stdin.flush()
    finally:
        # Ask GDB to kill its own inferior before group termination; there
        # is no arbitrary PID attach. Kernel namespaces remain the hard boundary.
        if interactive and not exited:
            try:
                child.stdin.write(b"-gdb-exit\n");child.stdin.flush()
                until=time.monotonic()+.5
                while time.monotonic()<until:
                    if os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None:break
                    time.sleep(.02)
            except (OSError,ChildProcessError):pass
        try:os.killpg(child.pid,signal.SIGTERM)
        except ProcessLookupError:pass
        # Allow graceful termination, then end every remaining group member.
        if not exited:time.sleep(0.2)
        try:os.killpg(child.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        code=child.wait()
    return (128-code if code<0 else code) if exited else 124

if __name__=="__main__":
    sys.exit(main())
