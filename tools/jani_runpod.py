#!/usr/bin/env python3
"""Operator-owned RunPod REST v2 bridge. No model-controlled URL, command or pod ID.

A reservation is an admission estimate, not a provider hard spending limit.
The separately invoked reaper is a recovery mechanism, not a cloud TTL.
"""
import argparse
import base64
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import time
from urllib.parse import urlencode
from jani_engineering_common import exact, name, operator_path, read_bytes, require, serve, strict_json, tool, ID, digest

LIMIT=128*1024
WORKER=r'''import base64,hashlib,json,os,resource,signal,stat,subprocess,sys
from pathlib import Path
op,scope,label=sys.argv[1:4]
assert scope.startswith("jani-") and len(scope)==25 and scope[5:].isalnum()
assert label.isascii() and label.replace("-","").replace("_","").isalnum()
root=Path("/tmp")/scope
root.mkdir(mode=0o700,exist_ok=True)
st=root.lstat()
assert stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077
os.chdir(root)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,"rb") as f:
  assert stat.S_ISREG(os.fstat(f.fileno()).st_mode)
  b=f.read(131073);assert len(b)<=131072;return b
def put(p,b):
 fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
if op=="put":
 b=base64.b64decode("".join(sys.argv[5:]),validate=True)
 assert len(b)<=131072 and sha(b)==sys.argv[4]
 try:put(label,b)
 except FileExistsError:assert sha(read(label))==sha(b)
 print(json.dumps({"bytes":len(b),"sha256":sha(read(label))}))
elif op=="get":
 b=read(label);print(json.dumps({"bytes":len(b),"sha256":sha(b),"data":base64.b64encode(b).decode()}))
elif op=="run":
 # Exclusive intent: never run the same named job twice after an ambiguous reply.
 put("job-"+label+"-intent",b"intent")
 def limits():
  resource.setrlimit(resource.RLIMIT_FSIZE,(131072,131072))
 with open("job-"+label+"-stdout","xb") as out,open("job-"+label+"-stderr","xb") as err:
  p=subprocess.Popen(sys.argv[5:],stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,preexec_fn=limits,env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":str(root),"LANG":"C.UTF-8"})
  timed=False
  try:rc=p.wait(timeout=int(sys.argv[4]))
  except subprocess.TimeoutExpired:
   timed=True
   try:os.killpg(p.pid,signal.SIGKILL)
   except ProcessLookupError:pass
   rc=p.wait()
  # Even on normal exit, terminate same-group descendants; hostile setsid
  # escape is outside this helper's guarantees.
  try:os.killpg(p.pid,signal.SIGKILL)
  except ProcessLookupError:pass
 r={"exitCode":rc,"timedOut":timed,"stdoutSha256":sha(read("job-"+label+"-stdout")),"stderrSha256":sha(read("job-"+label+"-stderr"))}
 put("job-"+label+"-result",json.dumps(r).encode());print(json.dumps(r))
elif op=="result":
 print(read("job-"+label+"-result").decode())
else:raise ValueError("unknown operation")
'''

class Missing(ValueError):pass
def pod_id(v):
    require(isinstance(v,str) and re.fullmatch(r"[a-zA-Z0-9-]{1,80}",v),"invalid provider ID")
    return v
def integer(v,lo,hi):return type(v) is int and lo<=v<=hi
def argv(v):
    require(isinstance(v,list) and 1<=len(v)<=32 and all(isinstance(a,str) and 0<len(a)<=3000 and "\x00" not in a for a in v),"invalid pinned argv")
    require(v[0].startswith("/"),"absolute executable required")
    return v

class RunPod:
    def __init__(self,key):
        require(isinstance(key,str) and 16<=len(key)<=512 and re.fullmatch(r"[!-~]+",key),"operator RunPod API key required")
        self.key=key
        self.scope_identity=digest(key.encode())
    def request(self,method,path,body=None):
        c=http.client.HTTPSConnection("api.runpod.io",443,timeout=55,context=ssl.create_default_context())
        try:
            c.request(method,"/v2"+path,json.dumps(body).encode() if body is not None else None,
                      {"Authorization":"Bearer "+self.key,"Accept":"application/json","Content-Type":"application/json"})
            r=c.getresponse()
            if r.status==404:raise Missing("RunPod resource not found")
            require(r.status in (200,201,204),"RunPod HTTP "+str(r.status)+"; reconcile uncertain effects")
            if r.status==204:return {}
            raw=r.read(4*1024*1024+1)
            require(len(raw)<=4*1024*1024,"provider response limit")
            return strict_json(raw)
        except (OSError,http.client.HTTPException):raise ValueError("RunPod transport unavailable; reconcile uncertain effects") from None
        finally:c.close()
    def create(self,body):return self.request("POST","/pods",body)
    def get(self,id):return self.request("GET","/pods/"+pod_id(id))
    def delete(self,id):return self.request("DELETE","/pods/"+pod_id(id))
    def list(self,cursor=None):
        return self.request("GET","/pods?"+urlencode({"limit":100,**({"cursor":cursor} if cursor else {})}))
    def exec(self,id,command):return self.request("POST","/pods/"+pod_id(id)+"/exec",{"command":command,"timeoutSeconds":25})

class Ledger:
    def __init__(self,directory,scope):
        self.dir=directory;self.scope=scope;self.path=directory/"remote-ledger.json"
    @contextmanager
    def transaction(self):
        with os.fdopen(os.open(self.dir/"remote.lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),"w") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.state=strict_json(read_bytes(self.path,65536)) if self.path.exists() else {"scope":self.scope,"entries":{}}
            require(self.state["scope"]==self.scope,"ledger configuration mismatch")
            yield self.state["entries"]
    def save(self):
        raw=json.dumps(self.state,sort_keys=True,separators=(",",":")).encode()
        require(len(raw)<=65536,"ledger limit")
        fd=os.open(self.dir/"remote.tmp",os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(self.dir/"remote.tmp",self.path)
        fd=os.open(self.dir,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)

class Cloud:
    def __init__(self,cfg,root,provider):
        exact(cfg,("version","workspace","state","budgetMilliUsd","profiles"))
        require(cfg["version"]==1 and Path(cfg["workspace"])==root,"workspace mismatch")
        require(integer(cfg["budgetMilliUsd"],1,1000000),"invalid budget")
        require(isinstance(cfg["profiles"],dict) and 1<=len(cfg["profiles"])<=8,"profile limit")
        self.cfg=cfg;self.provider=provider;self.root=root
        state=operator_path(cfg["state"],root,directory=True)
        require(state.stat().st_uid==os.geteuid() and not state.stat().st_mode&0o077,"private operator state required")
        scope=json.dumps(cfg,sort_keys=True).encode()
        if hasattr(provider,"scope_identity"):scope+=provider.scope_identity.encode()
        self.ledger=Ledger(state,digest(scope))
        for alias,p in cfg["profiles"].items():
            name(alias);exact(p,("image","disk","cloud","maxMilliUsdPerHour","leaseSeconds","inputs","jobs","outputs"),("cpu","gpu","dataCenterIds"))
            require(("cpu" in p)!=("gpu" in p),"exactly one compute profile")
            require(re.fullmatch(r"[a-zA-Z0-9_./:@-]{1,200}",p["image"]) and integer(p["disk"],10,100) and p["cloud"] in ("SECURE","COMMUNITY"),"invalid image or cloud")
            require(integer(p["maxMilliUsdPerHour"],1,100000) and integer(p["leaseSeconds"],60,1800),"invalid reservation")
            if "cpu" in p:
                exact(p["cpu"],("id","vcpuCount"));name(p["cpu"]["id"]);require(p["cpu"]["vcpuCount"] in (2,4,8,16),"invalid CPU size")
            else:
                exact(p["gpu"],("id","count"));require(isinstance(p["gpu"]["id"],str) and 1<=len(p["gpu"]["id"])<=100 and p["gpu"]["count"]==1,"invalid GPU profile")
            if "dataCenterIds" in p:
                require(isinstance(p["dataCenterIds"],list) and len(p["dataCenterIds"])<=4,"data center limit")
                for d in p["dataCenterIds"]:name(d)
            for k in ("inputs","jobs","outputs"):
                require(isinstance(p[k],dict) and len(p[k])<=8,"operation profile limit")
            for label,v in p["inputs"].items():
                name(label);require(not label.startswith("job-"),"reserved name")
                exact(v,("path","sha256"));operator_path(v["path"],root);require(re.fullmatch(r"[0-9a-f]{64}",v["sha256"]),"invalid digest")
            for label,v in p["jobs"].items():
                name(label);exact(v,("argv","seconds"));argv(v["argv"]);require(integer(v["seconds"],1,18),"invalid job duration")
            for label,v in p["outputs"].items():
                name(label);name(v);require(not v.endswith("-intent"),"internal evidence excluded")
    def tools(self):
        a={"alias":ID}
        return [tool("catalog","Read approved cloud profiles and estimated admission budget.",{},(),True),
                tool("budget","Read reservations, expiry and unresolved effects.",{},(),True),
                tool("provision","Create exactly one approved disposable cloud workload.",a,("alias",)),
                tool("status","Observe owned workload status.",a,("alias",),True),
                tool("upload","Upload one operator-pinned file with SHA-256 verification.",{**a,"label":ID},("alias","label")),
                tool("run_job","Run one operator-pinned job once; observe bounded exit evidence.",{**a,"label":ID},("alias","label")),
                tool("job_result","Recover a previously attempted job result without rerunning.",{**a,"label":ID},("alias","label")),
                tool("download","Collect an approved output to private operator evidence.",{**a,"label":ID},("alias","label")),
                tool("release","Terminate only this ledger-owned workload; confirm absence.",a,("alias",)),
                tool("reconcile","Recover an uncertain create/delete without retrying creation.",a,("alias",))]
    def budget(self,entries):
        total=sum(e["reservedMilliUsd"] for e in entries.values())
        return {"reservedMilliUsd":total,"budgetMilliUsd":self.cfg["budgetMilliUsd"],"remainingMilliUsd":self.cfg["budgetMilliUsd"]-total,"entries":list(entries.values()),"providerHardCap":False}
    def identity(self,e,d):
        require(d["name"]==e["name"] and (e["id"] is None or d["id"]==e["id"]),"remote identity mismatch")
        p=self.cfg["profiles"][e["alias"]]
        require(d.get("image")==p["image"] and d.get("cloud")==p["cloud"] and d.get("disk")==p["disk"],"remote profile mismatch")
        if "cpu" in p:require(all(d.get("cpu",{}).get(k)==v for k,v in p["cpu"].items()),"remote CPU mismatch")
        else:require(all(d.get("gpu",{}).get(k)==v for k,v in p["gpu"].items()),"remote GPU mismatch")
        return {k:d.get(k) for k in ("id","name","image","cloud","status","cost","cpu","gpu","disk")}
    def find(self,e):
        cursor=None;found=[]
        for _ in range(10):
            page=self.provider.list(cursor)
            found.extend(d for d in page["pods"] if d.get("name")==e["name"])
            cursor=page["pagination"].get("nextCursor")
            if not cursor:break
        else:raise ValueError("incomplete provider listing; reconcile manually")
        require(len(found)<=1,"ambiguous remote identity")
        return self.identity(e,found[0]) if found else None
    def observe(self,e):
        require(e["id"] is not None and e["phase"]!="released","no owned active ID")
        return self.identity(e,self.provider.get(e["id"]))
    def terminate(self,e):
        if e["phase"]=="released":return {"released":True,"id":e["id"]}
        if e["id"] is None:
            found=self.find(e)
            require(found is not None,"unresolved create; no delete attempted")
            e["id"]=pod_id(found["id"]);self.ledger.save()
        try:self.observe(e)
        except Missing:
            e["phase"]="released";self.ledger.save();return {"released":True,"id":e["id"],"absenceObserved":True}
        e["phase"]="release_intent";self.ledger.save()
        try:self.provider.delete(e["id"])
        except Missing:pass
        try:self.provider.get(e["id"])
        except Missing:
            e["phase"]="released";self.ledger.save();return {"released":True,"id":e["id"],"absenceObserved":True}
        return {"released":False,"id":e["id"],"reconcileRequired":True}
    def check_cost(self,e,d):
        try:cost=Decimal(str(d["cost"]))*1000
        except InvalidOperation:raise ValueError("invalid reported price") from None
        require(cost.is_finite() and cost>=0,"invalid reported price")
        if cost>self.cfg["profiles"][e["alias"]]["maxMilliUsdPerHour"]:
            e["phase"]="overprice";self.ledger.save()
            self.terminate(e)
            raise ValueError("actual hourly price exceeds policy; termination attempted")
    def remote(self,e,op,label,*args):
        command=["/usr/bin/python3","-c",WORKER,op,e["name"],label,*args]
        require(len(command)<=256 and all(len(a)<=4096 for a in command),"remote command budget")
        result=self.provider.exec(e["id"],command)
        require(result.get("exitCode")==0 and not result.get("timedOut") and not result.get("truncated"),"remote operation failed or uncertain; inspect/reconcile")
        out=result["stdout"]
        require(isinstance(out,str) and len(out)<=256*1024,"remote result limit")
        return strict_json(out)
    def call(self,op,a):
        with self.ledger.transaction() as entries:
            return self.dispatch(entries,op,a)
    def dispatch(self,entries,op,a):
        if op in ("catalog","budget"):
            exact(a)
            if op=="budget":return self.budget(entries)
            return {"profiles":[{"alias":k,"image":v["image"],"leaseSeconds":v["leaseSeconds"],"maxMilliUsdPerHour":v["maxMilliUsdPerHour"],"inputs":list(v["inputs"]),"jobs":list(v["jobs"]),"outputs":list(v["outputs"])} for k,v in self.cfg["profiles"].items()],"budget":self.budget(entries)}
        exact(a,("alias","label") if op in ("upload","run_job","job_result","download") else ("alias",))
        alias=name(a["alias"]);require(alias in self.cfg["profiles"],"unapproved profile")
        p=self.cfg["profiles"][alias]
        if op=="provision":
            require(alias not in entries,"already reserved; reconcile instead")
            cost=(p["maxMilliUsdPerHour"]*p["leaseSeconds"]+3599)//3600
            require(cost<=self.budget(entries)["remainingMilliUsd"],"estimated budget exhausted")
            e={"alias":alias,"name":"jani-"+secrets.token_hex(10),"id":None,"phase":"create_intent","expires":int(time.time())+p["leaseSeconds"],"reservedMilliUsd":cost,"jobs":{},"uploads":{}}
            entries[alias]=e;self.ledger.save()
            body={k:p[k] for k in ("image","disk","cloud","cpu","gpu","dataCenterIds") if k in p}
            raw=self.provider.create({**body,"name":e["name"],"cmd":["sleep","infinity"],"ports":[]})
            require(raw.get("name")==e["name"],"remote creation identity mismatch")
            e["id"]=pod_id(raw["id"]);self.ledger.save()
            d=self.identity(e,raw)
            e["phase"]="owned";self.ledger.save();self.check_cost(e,d)
            return {"pod":d,"reservation":e}
        require(alias in entries,"unknown reservation");e=entries[alias]
        if op=="release":return self.terminate(e)
        if op=="reconcile":
            if e["phase"]=="released":return {"released":True,"id":e["id"]}
            if e["id"] is None:
                d=self.find(e)
                if d is None:return {"resolved":False,"reservationRetained":True}
                e["id"]=pod_id(d["id"]);e["phase"]="owned";self.ledger.save()
            else:
                try:d=self.observe(e)
                except Missing:
                    e["phase"]="released";self.ledger.save();return {"released":True,"absenceObserved":True}
            if e["phase"] in ("release_intent","overprice"):
                return self.terminate(e)
            self.check_cost(e,d);return {"resolved":True,"pod":d}
        if e["phase"]=="released":
            require(op=="status","workload released");return {"released":True,"id":e["id"]}
        d=self.observe(e)
        if op=="status":return {"pod":d,"expired":time.time()>=e["expires"],"phase":e["phase"]}
        require(op in ("upload","run_job","job_result","download"),"unknown operation")
        require(e["phase"]=="owned" and time.time()<e["expires"] and d["status"]=="RUNNING","workload not ready or lease expired")
        self.check_cost(e,d);label=name(a["label"])
        if op=="upload":
            require(label in p["inputs"],"unapproved input")
            v=p["inputs"][label];raw=read_bytes(operator_path(v["path"],self.root),LIMIT)
            require(digest(raw)==v["sha256"],"approved input digest changed")
            s=base64.b64encode(raw).decode()
            r=self.remote(e,"put",label,digest(raw),*[s[i:i+3000] for i in range(0,len(s),3000)])
            require(r=={"bytes":len(raw),"sha256":digest(raw)},"upload digest mismatch")
            e["uploads"][label]=r;self.ledger.save();return r
        if op in ("run_job","job_result"):
            require(label in p["jobs"],"unapproved job")
            if op=="run_job":
                require(label not in e["jobs"],"job already attempted; recover result instead")
                e["jobs"][label]={"phase":"intent"};self.ledger.save()
                j=p["jobs"][label];r=self.remote(e,"run",label,str(j["seconds"]),*j["argv"])
            else:
                require(label in e["jobs"],"job never attempted")
                r=self.remote(e,"result",label)
            require(type(r.get("exitCode")) is int and type(r.get("timedOut")) is bool and all(re.fullmatch(r"[0-9a-f]{64}",r.get(k,"")) for k in ("stdoutSha256","stderrSha256")),"invalid job evidence")
            e["jobs"][label]={"phase":"observed",**r};self.ledger.save()
            return {**r,"verifiedOutcome":False}
        require(label in p["outputs"],"unapproved output")
        r=self.remote(e,"get",p["outputs"][label])
        raw=base64.b64decode(r["data"],validate=True)
        require(len(raw)<=LIMIT and r["bytes"]==len(raw) and r["sha256"]==digest(raw),"download digest mismatch")
        dest=self.ledger.dir/(alias+"-"+label+".artifact")
        try:
            fd=os.open(dest,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        except FileExistsError:require(read_bytes(dest,LIMIT)==raw,"existing evidence differs")
        return {"artifact":dest.name,"sha256":digest(raw),"bytes":len(raw),"untrusted":True}
    def reap(self):
        with self.ledger.transaction() as entries:
            out=[]
            for e in entries.values():
                if e["phase"]!="released" and (time.time()>=e["expires"] or e["phase"] in ("overprice","release_intent")):
                    try:out.append({"alias":e["alias"],**self.terminate(e)})
                    except (ValueError,OSError,KeyError) as exc:out.append({"alias":e["alias"],"reconcileRequired":True,"error":str(exc)[:180]})
            return {"results":out,"providerHardTTL":False}
    def close(self):pass

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true");p.add_argument("--reap",action="store_true")
    a=p.parse_args();require(a.trusted_operator,"explicit operator consent required")
    root=Path.cwd().resolve();cfg=strict_json(read_bytes(operator_path(a.config,root),65536))
    cloud=Cloud(cfg,root,RunPod(os.environ.get("RUNPOD_API_KEY","")))
    if a.reap:print(json.dumps(cloud.reap()))
    else:serve(cloud)
if __name__=="__main__":main()
