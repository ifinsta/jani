#!/usr/bin/env python3
"""Opt-in Linux kernel confinement for the engineering MCP process.

Landlock profile is filesystem + TCP-port confinement, not address/network
namespace isolation. The strict namespace mode fails closed if unavailable.
The operator selects the trusted paths and dedicated UID; no model input.
"""
import argparse
import ctypes as C
import errno
import json
import os
from pathlib import Path
import platform
import sys

from jani_engineering_common import exact, require, operator_path, read_bytes, strict_json

# Linux x86_64 and aarch64 syscall ABI.
CREATE, ADD, RESTRICT = 444,445,446
READ=(1<<0)|(1<<2)|(1<<3) # execute, read file, read directory
WRITE=sum(1<<i for i in (1,4,5,6,7,8,9,10,11,12,13,14))
FILE_READ=(1<<0)|(1<<2)
FILE_WRITE=(1<<1)|(1<<14)
TCP_BIND=1
TCP_CONNECT=2
class Ruleset(C.Structure):
    _fields_=[("handled_access_fs",C.c_uint64),("handled_access_net",C.c_uint64)]
class PathRule(C.Structure):
    _pack_=1
    _fields_=[("allowed_access",C.c_uint64),("parent_fd",C.c_int32)]
class PortRule(C.Structure):
    _fields_=[("allowed_access",C.c_uint64),("port",C.c_uint64)]

def landlock(read_paths,write_paths,ports):
    require(platform.system()=="Linux" and platform.machine() in ("x86_64","aarch64"),"unsupported Landlock architecture")
    require(os.geteuid()!=0,"dedicated non-root UID required")
    libc=C.CDLL(None,use_errno=True); libc.syscall.restype=C.c_long
    def checked(number,*args):
        result=libc.syscall(C.c_long(number),*args)
        if result<0:raise OSError(C.get_errno(),os.strerror(C.get_errno()))
        return result
    abi=checked(CREATE,C.c_void_p(),C.c_size_t(0),C.c_uint(1))
    require(abi>=4,"Landlock ABI 4 (TCP port rules) required")
    fs=READ|WRITE
    rules=Ruleset(fs,TCP_BIND|TCP_CONNECT)
    fd=checked(CREATE,C.byref(rules),C.c_size_t(C.sizeof(rules)),C.c_uint(0))
    try:
        for path,rights in [(p,READ) for p in read_paths]+[(p,READ|WRITE) for p in write_paths]:
            path=Path(path)
            require(path.is_absolute() and path.exists() and path.resolve()==path,"noncanonical confinement path")
            parent=os.open(path,os.O_PATH|os.O_CLOEXEC)
            try:
                allowed=rights if path.is_dir() else rights&(FILE_READ|FILE_WRITE)
                rule=PathRule(allowed,parent)
                checked(ADD,C.c_int(fd),C.c_int(1),C.byref(rule),C.c_uint(0))
            finally:os.close(parent)
        for port in ports:
            require(type(port) is int and 1024<=port<=65535,"invalid permitted TCP port")
            rule=PortRule(TCP_BIND|TCP_CONNECT,port)
            checked(ADD,C.c_int(fd),C.c_int(2),C.byref(rule),C.c_uint(0))
        if libc.prctl(C.c_int(38),C.c_ulong(1),C.c_ulong(0),C.c_ulong(0),C.c_ulong(0))!=0:
            raise OSError(C.get_errno(),"no_new_privs failed")
        checked(RESTRICT,C.c_int(fd),C.c_uint(0))
    finally:os.close(fd)
    return abi

def canonical_list(items,max_items):
    require(isinstance(items,list) and len(items)<=max_items,"confinement path limit")
    result=[]
    for item in items:
        p=Path(item);require(p.is_absolute() and p.exists() and p.resolve()==p and p!=Path("/"),"noncanonical or broad confinement path")
        result.append(p)
    return result

def namespace_launch(root,config,profile,reads,writes,argv,scratch):
    # Fresh network/PID/user/mount/IPC/UTS namespaces, read-only workspace.
    # No fallback, no host network, no arbitrary model-controlled bindings.
    exe=Path("/usr/bin/bwrap")
    require(exe.is_file(),"Bubblewrap unavailable")
    require(os.geteuid()!=0,"dedicated non-root UID required")
    cmd=[str(exe),"--unshare-user","--unshare-pid","--unshare-net","--unshare-ipc","--unshare-uts","--die-with-parent","--new-session","--cap-drop","ALL",
         "--clearenv","--setenv","PATH","/usr/bin:/bin","--setenv","HOME",str(scratch),
         "--setenv","TMPDIR",str(scratch),"--proc","/proc","--dev","/dev","--tmpfs","/tmp"]
    for p in reads:
        require(not p.is_relative_to(Path("/proc")) and not p.is_relative_to(Path("/dev")),"namespace uses private proc/dev")
        cmd+=["--ro-bind",str(p),str(p)]
    for p in writes:cmd+=["--bind",str(p),str(p)]
    # Canonical /usr paths work on merged-usr Linux.
    for alias in ("/bin","/lib","/lib64","/sbin"):
        if Path(alias).is_symlink():cmd+=["--symlink",os.readlink(alias),alias]
    cmd+=["--chdir",str(root),"--",*argv]
    os.execv(str(exe),cmd)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True)
    p.add_argument("--profile",required=True)
    p.add_argument("--mode",choices=("landlock","namespace"),required=True)
    args=p.parse_args()
    root=Path.cwd().resolve()
    cfg=operator_path(args.config,root)
    path=operator_path(args.profile,root)
    config=strict_json(read_bytes(cfg,65536))
    profile=strict_json(read_bytes(path,65536))
    exact(profile,("version","workspace","readOnly","writable","tcpPorts","scratch"))
    require(profile["version"]==1 and profile["workspace"]==str(root) and config["workspace"]==str(root),"confinement scope mismatch")
    reads=canonical_list(profile["readOnly"],32)
    writes=canonical_list(profile["writable"],8)
    require(root in reads,"worktree must be explicitly read-only")
    # Prevent a writable parent/child from changing worktree or trusted config/modules.
    module_dir=Path(__file__).resolve().parent
    for w in writes:
        require(w.is_dir() and w.stat().st_uid==os.geteuid() and not w.stat().st_mode & 0o077, "writable scope must be owner-private directory")
        require(not any(w.is_relative_to(r) or r.is_relative_to(w) for r in [root,cfg,path,module_dir,*reads]),"writable scope overlaps trusted input")
    scratch=Path(profile["scratch"])
    require(scratch in writes and scratch!=Path(config["artifacts"]),"private scratch directory required")
    require(Path(config["artifacts"]) in writes,"evidence directory must be explicitly writable")
    require(isinstance(profile["tcpPorts"],list) and len(profile["tcpPorts"])<=16,"TCP port limit")
    argv=[sys.executable,str(module_dir/"jani_engineering_mcp.py"),"--config",str(cfg),"--trusted-workspace"]
    reads=list(dict.fromkeys(reads+[cfg,path,module_dir]))
    if args.mode=="namespace":
        namespace_launch(root,cfg,path,reads,writes,argv,scratch)
    else:
        # Landlock is intentionally labelled a narrower profile. Do not
        # promote its port-only network checks to address containment.
        os.environ.clear()
        os.environ.update(PATH="/usr/bin:/bin",HOME=str(scratch),TMPDIR=str(scratch),XDG_CACHE_HOME=str(scratch),XDG_CONFIG_HOME=str(scratch),LANG="C.UTF-8")
        # /dev/null is the only permitted device write, used for stdio.
        landlock(reads,writes+[Path("/dev/null")],profile["tcpPorts"])
        os.execv(sys.executable,argv)

if __name__=="__main__":
    try:main()
    except (ValueError,OSError,KeyError,TypeError) as exc:
        print(f"engineering isolation refused: {exc}",file=sys.stderr);sys.exit(1)
