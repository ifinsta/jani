#!/usr/bin/env python3
"""Operator-pinned SSH and Docker execution with a private per-target ledger."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import resource
import secrets
import shlex
import signal
import stat
import subprocess
import tempfile
import time
from jani_engineering_common import exact, name, operator_path, read_bytes, require, serve, strict_json, tool, ID, digest
from jani_runpod import WORKER,Ledger,LIMIT,integer,argv

# The same bounded worker is used by RunPod, SSH and Docker. Only the
# preapproved transport and lifecycle differ.
WORKER=WORKER.replace('else:raise ValueError("unknown operation")','''elif op=="probe":
 assert os.geteuid()!=0
 print(json.dumps({"uid":os.geteuid(),"ready":True}))
elif op=="cleanup":
 import shutil
 assert os.geteuid()!=0
 os.chdir("/tmp");shutil.rmtree(root)
 print(json.dumps({"removed":not root.exists()}))
else:raise ValueError("unknown operation")''')

def execute(command,seconds=30):
    def limits():resource.setrlimit(resource.RLIMIT_FSIZE,(512*1024,512*1024))
    with tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
        p=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,preexec_fn=limits,
                           env={"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C.UTF-8","HOME":"/nonexistent"})
        timed=False
        try:rc=p.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            timed=True
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            rc=p.wait()
        out.seek(0);err.seek(0)
        stdout=out.read(512*1024);stderr=err.read(512*1024)
        return {"exitCode":rc,"timedOut":timed,"stdout":stdout.decode("utf-8","replace"),"stderr":stderr.decode("utf-8","replace")}
def ok(r,why):
    require(r["exitCode"]==0 and not r["timedOut"],why);return r["stdout"]
def sha(v):return isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v)

class SSH:
    def __init__(self,p,root):
        exact(p,("host","port","user","identityFile","knownHosts","python"))
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",p["host"]) and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}",p["user"]) and p["user"]!="root","pinned non-root SSH target required")
        require(integer(p["port"],1,65535),"invalid SSH port")
        key=operator_path(p["identityFile"],root)
        require(not key.stat().st_mode&0o077,"private SSH key permissions")
        known=operator_path(p["knownHosts"],root)
        require(re.fullmatch(r"/[A-Za-z0-9_./-]+",p["python"]),"pinned Python executable required")
        self.python=p["python"]
        self.command=["/usr/bin/ssh","-F","/dev/null","-T","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes","-o","IdentitiesOnly=yes","-o","IdentityAgent=none","-o","ForwardAgent=no","-o","ClearAllForwardings=yes","-o","ProxyCommand=none","-o","PermitLocalCommand=no","-o","ConnectTimeout=5","-o","GlobalKnownHostsFile=/dev/null","-o","UserKnownHostsFile="+str(known),"-i",str(key),"-p",str(p["port"]),"--",p["user"]+"@"+p["host"]]
    def remote(self,e,args):
        # OpenSSH transports a shell command string; quote EVERY pinned argv
        # element, not concatenated model text. No agent-controlled host or shell.
        return execute([*self.command,shlex.join([self.python,"-c",WORKER,*args])],30)
    def create(self,e):
        r=strict_json(ok(self.remote(e,["probe",e["name"],"probe"]),"SSH host verification or readiness failed"))
        require(r["ready"] is True and integer(r["uid"],1,2**31-1),"nonroot target required")
        return {"ready":True,"uid":r["uid"]}
    def release(self,e):
        r=strict_json(ok(self.remote(e,["cleanup",e["name"],"cleanup"]),"SSH cleanup uncertain"))
        require(r["removed"] is True,"remote directory removal unconfirmed")
        return {"released":True,"remoteDirectoryRemoved":True,"hostTerminated":False}

class Docker:
    def __init__(self,p,root):
        exact(p,("socket","image","python","memoryMiB","cpus","pids"))
        socket=Path(p["socket"])
        require(socket.is_absolute() and socket.resolve()==socket and not socket.is_relative_to(root) and stat.S_ISSOCK(socket.stat().st_mode),"trusted local Docker socket required")
        require(re.fullmatch(r"(?:[a-zA-Z0-9_./:-]+@)?sha256:[0-9a-f]{64}",p["image"]),"immutable Docker image required")
        require(re.fullmatch(r"/[A-Za-z0-9_./-]+",p["python"]),"pinned Python executable required")
        require(integer(p["memoryMiB"],64,4096) and integer(p["cpus"],1,4) and integer(p["pids"],16,256),"invalid resource limits")
        self.command=["/usr/bin/docker","-H","unix://"+str(socket)];self.p=p
    def cli(self,*args):return execute([*self.command,*args],30)
    def find(self,e):
        raw=ok(self.cli("container","ls","-a","--filter","label=jani.scope="+e["name"],"--format","{{.ID}}"),"Docker reconciliation unavailable")
        ids=raw.split()
        require(len(ids)<=1,"ambiguous Docker identity")
        return ids[0] if ids else None
    def inspect(self,e,id,policy=True):
        d=strict_json(ok(self.cli("container","inspect",id),"Docker identity unconfirmed"))[0]
        require(d["Name"]=="/"+e["name"] and d["Config"]["Labels"].get("jani.scope")==e["name"] and d["Id"].startswith(id),"Docker identity mismatch")
        h=d["HostConfig"]
        if policy:
            require(h["NetworkMode"]=="none" and h["ReadonlyRootfs"] and not h["Privileged"] and h.get("CapDrop")==["ALL"] and not h.get("Binds") and all(m.get("Type")=="tmpfs" and m.get("Destination")=="/tmp" for m in d.get("Mounts",[])),"Docker isolation profile mismatch")
            require(d["Config"]["User"]=="65534:65534" and h.get("Memory")==self.p["memoryMiB"]*1024*1024 and h.get("NanoCpus")==self.p["cpus"]*1000000000 and h.get("PidsLimit")==self.p["pids"] and any(x.startswith("no-new-privileges") for x in h.get("SecurityOpt",[])),"Docker resource or privilege policy mismatch")
        return d
    def create(self,e):
        # An unavailable image is a failure, not permission to pull a mutable
        # tag or silently execute without container isolation.
        ok(self.cli("image","inspect",self.p["image"]),"approved Docker image unavailable")
        p=self.p
        r=self.cli("create","--name",e["name"],"--label","jani.scope="+e["name"],"--pull=never","--network","none","--read-only",
            "--cap-drop","ALL","--security-opt","no-new-privileges=true","--pids-limit",str(p["pids"]),"--memory",str(p["memoryMiB"])+"m","--cpus",str(p["cpus"]),
            "--user","65534:65534","--tmpfs","/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777","--entrypoint","/bin/sleep",p["image"],"1800")
        id=ok(r,"Docker create failed; reconcile before retry").strip()
        require(sha(id),"invalid container ID");self.inspect(e,id)
        ok(self.cli("start",id),"Docker start failed; reconcile")
        d=self.inspect(e,id);require(d["State"]["Running"],"container not running")
        return {"ready":True,"id":id}
    def remote(self,e,args):
        id=self.find(e);require(id is not None,"container missing")
        d=self.inspect(e,id);require(d["State"]["Running"],"container not running")
        return self.cli("exec",id,self.p["python"],"-c",WORKER,*args)
    def release(self,e):
        id=self.find(e)
        if id:
            self.inspect(e,id,policy=False)
            ok(self.cli("rm","-f",id),"container release uncertain")
        require(self.find(e) is None,"container still present")
        return {"released":True,"containerAbsent":True}

class Targets:
    def __init__(self,cfg,root):
        exact(cfg,("version","workspace","state","targets"))
        require(cfg["version"]==1 and Path(cfg["workspace"])==root,"workspace mismatch")
        state=operator_path(cfg["state"],root,directory=True)
        require(state.stat().st_uid==os.geteuid() and not state.stat().st_mode&0o077,"private state required")
        self.root=root;self.cfg=cfg;self.ledger=Ledger(state,digest(json.dumps(cfg,sort_keys=True).encode()))
        require(isinstance(cfg["targets"],dict) and 1<=len(cfg["targets"])<=8,"target limit")
        self.backends={}
        for alias,p in cfg["targets"].items():
            name(alias);exact(p,("kind","transport","leaseSeconds","inputs","jobs","outputs"))
            require(integer(p["leaseSeconds"],60,1800),"lease limit")
            require(p["kind"] in ("ssh","docker"),"unknown transport")
            self.backends[alias]=(SSH if p["kind"]=="ssh" else Docker)(p["transport"],root)
            for field in ("inputs","jobs","outputs"):require(isinstance(p[field],dict) and len(p[field])<=8,"profile limit")
            for label,v in p["inputs"].items():
                name(label);require(not label.startswith("job-"),"reserved name");exact(v,("path","sha256"))
                operator_path(v["path"],root);require(sha(v["sha256"]),"invalid input digest")
            for label,j in p["jobs"].items():
                name(label);exact(j,("argv","seconds"));argv(j["argv"]);require(integer(j["seconds"],1,18),"job duration")
            for label,path in p["outputs"].items():name(label);name(path);require(not path.endswith("-intent"),"reserved evidence")
    def tools(self):
        a={"alias":ID}
        return [tool("catalog","List approved SSH/Docker targets and operations.",{},(),True),
                tool("open","Open approved target, no arbitrary host or image.",a,("alias",)),
                tool("status","Read durable scope state.",a,("alias",),True),
                tool("upload","Transfer approved pinned input.",{**a,"label":ID},("alias","label")),
                tool("run_job","Execute approved bounded job once.",{**a,"label":ID},("alias","label")),
                tool("job_result","Recover attempted job result.",{**a,"label":ID},("alias","label")),
                tool("download","Collect approved output digest.",{**a,"label":ID},("alias","label")),
                tool("release","Release only the owned target scope.",a,("alias",))]
    def remote(self,b,e,op,label,*args):
        return strict_json(ok(b.remote(e,[op,e["name"],label,*args]),"target operation failed or uncertain"))
    def release(self,b,e):
        if e["phase"]=="released":return {"released":True}
        e["phase"]="release_intent";self.ledger.save()
        result=b.release(e);require(result["released"],"release not observed")
        e["phase"]="released";self.ledger.save();return result
    def call(self,op,a):
        with self.ledger.transaction() as entries:
            if op=="catalog":
                exact(a);return {"targets":[{"alias":k,"kind":v["kind"],"jobs":list(v["jobs"]),"inputs":list(v["inputs"]),"outputs":list(v["outputs"])} for k,v in self.cfg["targets"].items()]}
            exact(a,("alias","label") if op in ("upload","run_job","job_result","download") else ("alias",))
            alias=name(a["alias"]);require(alias in self.backends,"unapproved target");b=self.backends[alias];p=self.cfg["targets"][alias]
            if op=="open":
                require(alias not in entries,"target already reserved")
                e={"name":"jani-"+secrets.token_hex(10),"phase":"open_intent","expires":int(time.time())+p["leaseSeconds"],"jobs":{}}
                entries[alias]=e;self.ledger.save()
                r=b.create(e);e["phase"]="owned";self.ledger.save();return r
            require(alias in entries,"unknown target reservation");e=entries[alias]
            if op=="status":return {"reservation":e,"expired":time.time()>=e["expires"]}
            if op=="release":return self.release(b,e)
            require(e["phase"]=="owned" and time.time()<e["expires"],"target not ready or expired")
            label=name(a["label"])
            if op=="upload":
                require(label in p["inputs"],"unapproved input");v=p["inputs"][label]
                raw=read_bytes(operator_path(v["path"],self.root),65536 if p["kind"]=="ssh" else LIMIT);require(digest(raw)==v["sha256"],"approved input changed")
                encoded=base64.b64encode(raw).decode()
                r=self.remote(b,e,"put",label,digest(raw),*[encoded[i:i+3000] for i in range(0,len(encoded),3000)])
                require(r=={"sha256":digest(raw),"bytes":len(raw)},"upload mismatch");return r
            if op in ("run_job","job_result"):
                require(label in p["jobs"],"unapproved job")
                if op=="run_job":
                    require(label not in e["jobs"],"job already attempted")
                    e["jobs"][label]={"phase":"intent"};self.ledger.save();j=p["jobs"][label]
                    r=self.remote(b,e,"run",label,str(j["seconds"]),*j["argv"])
                else:
                    require(label in e["jobs"],"job not attempted");r=self.remote(b,e,"result",label)
                require(type(r.get("exitCode")) is int and type(r.get("timedOut")) is bool and all(sha(r.get(k)) for k in ("stdoutSha256","stderrSha256")),"invalid job result")
                e["jobs"][label]={"phase":"observed",**r};self.ledger.save();return {**r,"verifiedOutcome":False}
            require(op=="download" and label in p["outputs"],"unapproved output")
            r=self.remote(b,e,"get",p["outputs"][label]);raw=base64.b64decode(r["data"],validate=True)
            require(len(raw)<=LIMIT and len(raw)==r["bytes"] and digest(raw)==r["sha256"],"download mismatch")
            dest=self.ledger.dir/(alias+"-"+label+".artifact")
            try:
                fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
            except FileExistsError:require(read_bytes(dest,LIMIT)==raw,"existing evidence differs")
            return {"artifact":dest.name,"sha256":digest(raw),"bytes":len(raw),"untrusted":True}
    def reap(self):
        with self.ledger.transaction() as entries:
            result=[]
            for alias,e in entries.items():
                if e["phase"]!="released" and time.time()>=e["expires"]:
                    try:result.append({"alias":alias,**self.release(self.backends[alias],e)})
                    except (ValueError,OSError,KeyError) as exc:result.append({"alias":alias,"reconcileRequired":True,"error":str(exc)[:180]})
            return {"results":result}
    def close(self):pass

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true");p.add_argument("--reap",action="store_true")
    a=p.parse_args();require(a.trusted_operator,"explicit operator consent required")
    root=Path.cwd().resolve();cfg=strict_json(read_bytes(operator_path(a.config,root),65536))
    targets=Targets(cfg,root)
    if a.reap:print(json.dumps(targets.reap()))
    else:serve(targets)
if __name__=="__main__":main()
