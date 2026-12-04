#!/usr/bin/env python3
"""P6: commit-bound GitHub CI observations and verified local release pointer.

The operator pins an exact repo, workflow run, commit and reviewed artifact.
No git writes, arbitrary endpoint, deploy command or production mutation.
"""
import argparse
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
from urllib.parse import urlsplit
from jani_engineering_common import exact, require, name, operator_path, read_bytes, strict_json, tool, serve, digest, ID

def sha(v,n):return isinstance(v,str) and re.fullmatch("[0-9a-f]{"+str(n)+"}",v)
def number(v):return type(v) is int and 0<v<2**63
def rel(v):return isinstance(v,str) and len(v)<=200 and all(re.fullmatch(r"[A-Za-z0-9_.-]+",p) and p not in (".","..",".git") for p in v.split("/"))

class GitHub:
    def __init__(self,repo,token=None):
        require(isinstance(repo,str) and re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+",repo),"invalid repository")
        self.repo=repo;self.token=token
    def get(self,path):
        c=http.client.HTTPSConnection("api.github.com",443,timeout=20,context=ssl.create_default_context())
        try:
            headers={"Accept":"application/vnd.github+json","User-Agent":"Jani-engineering","X-GitHub-Api-Version":"2022-11-28"}
            if self.token:
                require(re.fullmatch(r"[!-~]{16,512}",self.token),"invalid read credential")
                headers["Authorization"]="Bearer "+self.token
            c.request("GET","/repos/"+self.repo+path,headers=headers)
            r=c.getresponse();require(r.status==200,"GitHub observation unavailable: HTTP "+str(r.status))
            raw=r.read(2*1024*1024+1);require(len(raw)<=2*1024*1024,"GitHub response bound")
            return strict_json(raw)
        except (OSError,http.client.HTTPException):raise ValueError("GitHub observation unavailable") from None
        finally:c.close()
    def observe(self,release):
        r=self.get("/actions/runs/"+str(release["runId"]))
        require(r["id"]==release["runId"] and r["workflow_id"]==release["workflowId"] and r["head_sha"]==release["commit"] and r["head_branch"]==release["branch"] and r["event"]=="push" and r["repository"]["full_name"].lower()==self.repo.lower(),"workflow identity mismatch")
        jobs=self.get("/actions/runs/"+str(r["id"])+"/jobs?filter=latest&per_page=100")
        require(jobs["total_count"]<=100 and len(jobs["jobs"])==jobs["total_count"],"incomplete job listing")
        observed=[{"name":j["name"],"status":j["status"],"conclusion":j.get("conclusion"),
                   "failedSteps":[s["name"][:200] for s in j.get("steps",[]) if s.get("conclusion")=="failure"][:20]} for j in jobs["jobs"]]
        required=release["requiredJobs"]
        satisfied=all(sum(j["name"]==n and j["status"]=="completed" and j["conclusion"]=="success" for j in observed)==1 and sum(j["name"]==n for j in observed)==1 for n in required)
        return {"commit":r["head_sha"],"runId":r["id"],"attempt":r["run_attempt"],"status":r["status"],"conclusion":r["conclusion"],"jobs":observed,
                "eligible":r["status"]=="completed" and r["conclusion"]=="success" and satisfied}

class Release:
    def __init__(self,cfg,root,github=None):
        exact(cfg,("version","workspace","repository","state","health","releases"),("activation",))
        require(cfg["version"]==1 and cfg["workspace"]==str(root),"workspace mismatch")
        self.cfg=cfg;self.root=root
        self.state=operator_path(cfg["state"],root,directory=True)
        require(self.state.stat().st_uid==os.geteuid() and not self.state.stat().st_mode&0o077,"private operator release directory required")
        self.gh=github or GitHub(cfg["repository"],os.environ.get("JANI_GITHUB_READ_TOKEN"))
        u=urlsplit(cfg["health"]);require(u.scheme=="http" and u.hostname=="127.0.0.1" and u.port and u.path=="/release" and not u.query and not u.fragment and not u.username,"local release observer only")
        self.health=u
        self.activation=cfg.get("activation")
        if self.activation is not None:
            exact(self.activation,("script","sha256"))
            require(sha(self.activation["sha256"],64),"activation digest required")
            operator_path(self.activation["script"],root)

        require(isinstance(cfg["releases"],dict) and 1<=len(cfg["releases"])<=8,"release limit")
        for k,r in cfg["releases"].items():
            name(k);exact(r,("commit","runId","workflowId","branch","requiredJobs","artifact","sha256"))
            require(sha(r["commit"],40) and sha(r["sha256"],64) and number(r["runId"]) and number(r["workflowId"]) and rel(r["artifact"]),"invalid release identity")
            require(isinstance(r["branch"],str) and re.fullmatch(r"[A-Za-z0-9_./-]{1,100}",r["branch"]) and ".." not in r["branch"],"invalid branch")
            require(isinstance(r["requiredJobs"],list) and 1<=len(r["requiredJobs"])<=20 and len(set(r["requiredJobs"]))==len(r["requiredJobs"]) and all(isinstance(x,str) and 1<=len(x)<=100 for x in r["requiredJobs"]),"required checks missing")
        self.lock=os.fdopen(os.open(self.state/"lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),"w")
        fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.scope=digest(json.dumps(cfg,sort_keys=True).encode())
        self.ledger=self.read("ledger.json") if (self.state/"ledger.json").exists() else {"scope":self.scope,"active":None,"previous":None,"intent":None}
        require(self.ledger["scope"]==self.scope,"release ledger scope changed")
        self.save()
    def read(self,label):return strict_json(read_bytes(self.state/label,65536))
    def write(self,label,raw):
        fd=os.open(self.state/(label+".tmp"),os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(self.state/(label+".tmp"),self.state/label)
        fd=os.open(self.state,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def save(self):self.write("ledger.json",json.dumps(self.ledger,sort_keys=True).encode())
    def source(self,r):
        # The artifact is bound to immutable Git content, not mutable worktree
        # bytes or an untrusted Actions artifact filename.
        env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_NO_REPLACE_OBJECTS":"1"}
        cmd=["/usr/bin/git","-c","core.hooksPath=/dev/null","show",r["commit"]+":"+r["artifact"]]
        p=subprocess.run(cmd,cwd=self.root,env=env,capture_output=True,timeout=15)
        require(p.returncode==0 and len(p.stdout)<=256*1024 and digest(p.stdout)==r["sha256"],"artifact digest mismatch or unavailable")
        return p.stdout
    def staged(self,alias):
        r=self.cfg["releases"][alias];raw=read_bytes(self.state/(alias+".artifact"),256*1024)
        require(digest(raw)==r["sha256"],"staged artifact digest changed")
        return r
    def point(self,alias):
        if alias is None:
            self.write("active.json",b"null")
        else:
            r=self.staged(alias);self.write("active.json",json.dumps({"alias":alias,"commit":r["commit"],"sha256":r["sha256"]}).encode())
        if self.activation is not None:
            script=operator_path(self.activation["script"],self.root)
            require(digest(read_bytes(script,65536))==self.activation["sha256"],"activation script changed")
            # Operator-reviewed hook receives only the fixed state directory.
            # It is not a model-controlled command or an OS sandbox.
            try:
                result=subprocess.run(["/usr/bin/python3","-I",str(script),str(self.state)],
                    cwd=self.state,env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    timeout=15,check=False)
            except (OSError,subprocess.TimeoutExpired):raise ValueError("activation uncertain") from None
            require(result.returncode==0,"activation failed")
    def verify(self,alias):
        c=http.client.HTTPConnection("127.0.0.1",self.health.port,timeout=5)
        try:
            c.request("GET","/release");r=c.getresponse();raw=r.read(256*1024+1)
            if alias is None:return r.status==503
            return r.status==200 and digest(raw)==self.cfg["releases"][alias]["sha256"]
        except (OSError,http.client.HTTPException):return False
        finally:c.close()
    def recover(self):
        i=self.ledger["intent"]
        if i is None:return {"resolved":True,"active":self.ledger["active"]}
        # Ambiguous promotion is conservatively reverted to prior release.
        self.point(i["from"])
        require(self.verify(i["from"]),"rollback health unconfirmed; retain intent")
        self.ledger["active"]=i["from"];self.ledger["previous"]=i.get("previous");self.ledger["intent"]=None;self.save()
        return {"resolved":True,"active":self.ledger["active"],"rolledBack":True}
    def switch(self,alias):
        old=self.ledger["active"]
        require(old!=alias and self.ledger["intent"] is None,"active or unresolved release")
        require(self.verify(old),"active release not independently observed")
        self.ledger["intent"]={"from":old,"to":alias,"previous":self.ledger["previous"]};self.save()
        try:
            self.point(alias)
            healthy=self.verify(alias)
        except (ValueError,OSError):
            healthy=False
        if not healthy:
            result=self.recover()
            return {"promoted":False,"rollbackVerified":result["resolved"],"active":result["active"]}
        self.ledger["previous"]=old;self.ledger["active"]=alias;self.ledger["intent"]=None;self.save()
        return {"promoted":True,"active":alias,"previous":old,"healthDigestVerified":True}
    def tools(self):
        a={"alias":ID}
        return [tool("catalog","List approved immutable release aliases.",{},(),True),
                tool("ci_status","Read exact GitHub workflow and failing steps.",a,("alias",),True),
                tool("stage","Stage reviewed immutable artifact after CI passes.",a,("alias",)),
                tool("promote","Atomically select staged release and verify served digest.",a,("alias",)),
                tool("rollback","Restore previous staged release and verify.",{}),
                tool("reconcile","Resolve interrupted release by verified rollback.",{}),
                tool("status","Read release ledger and live observation.",{},(),True)]
    def call(self,op,a):
        exact(a,("alias",) if op in ("ci_status","stage","promote") else ())
        if op=="catalog":return {"releases":[{"alias":k,"commit":v["commit"],"runId":v["runId"]} for k,v in self.cfg["releases"].items()]}
        if op=="status":return {**self.ledger,"activeVerified":self.verify(self.ledger["active"])}
        if op=="reconcile":return self.recover()
        require(self.ledger["intent"] is None,"unresolved release intent")
        if op=="rollback":
            require(self.ledger["previous"] is not None,"no previous release")
            return self.switch(self.ledger["previous"])
        alias=name(a["alias"]);require(alias in self.cfg["releases"],"unapproved release");r=self.cfg["releases"][alias]
        ci=self.gh.observe(r)
        if op=="ci_status":return ci
        require(ci["eligible"],"required exact-commit CI not successful")
        if op=="stage":
            raw=self.source(r);self.write(alias+".artifact",raw)
            return {"staged":True,"sha256":digest(raw),"commit":r["commit"],"runId":r["runId"]}
        require(op=="promote","unknown release operation");self.staged(alias);return self.switch(alias)
    def close(self):self.lock.close()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true")
    a=p.parse_args();require(a.trusted_operator,"operator consent required")
    root=Path.cwd().resolve();serve(Release(strict_json(read_bytes(operator_path(a.config,root),65536)),root))
if __name__=="__main__":main()
