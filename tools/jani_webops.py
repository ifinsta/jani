#!/usr/bin/env python3
"""Scoped WebOps infrastructure MCP bridge; operator-owned, not a sandbox."""
import argparse
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import time
from urllib.parse import urlsplit
from jani_engineering_common import exact, name, operator_path, read_bytes, require, serve, strict_json, tool, ID

READ = ("catalog","status","recommend","budget","logs")
WRITE = ("provision","control","probe","request_app","reconcile")
MAX_REPLY = 256*1024

class WebOps:
    def __init__(self, endpoint, token):
        u=urlsplit(endpoint)
        require(u.scheme=="https" or (u.scheme=="http" and u.hostname=="127.0.0.1"),"HTTPS or explicit local development loopback required")
        require(u.hostname and not u.username and not u.password and not u.query and not u.fragment and u.path=="/api/mcp/","exact WebOps MCP endpoint required")
        require(isinstance(token,str) and re.fullmatch(r"wops_mcp_[A-Za-z0-9_-]{20,150}",token),"operator MCP credential required")
        self.u=u;self.token=token;self.seq=0
    def call(self,method,params):
        self.seq+=1
        raw=json.dumps({"jsonrpc":"2.0","id":self.seq,"method":method,"params":params}).encode()
        require(len(raw)<=65536,"request limit")
        if self.u.scheme=="https":
            c=http.client.HTTPSConnection(self.u.hostname,self.u.port or 443,timeout=45,context=ssl.create_default_context())
        else:c=http.client.HTTPConnection(self.u.hostname,self.u.port or 80,timeout=45)
        try:
            c.request("POST",self.u.path,raw,{"Authorization":"Bearer "+self.token,"Content-Type":"application/json","MCP-Protocol-Version":"2025-06-18","Accept":"application/json"})
            r=c.getresponse()
            require(r.status==200,"WebOps HTTP status "+str(r.status))
            raw=r.read(MAX_REPLY+1)
            require(len(raw)<=MAX_REPLY,"WebOps response limit")
            data=strict_json(raw)
            require(data.get("id")==self.seq and data.get("jsonrpc")=="2.0" and "result" in data,"WebOps RPC rejected")
            return data["result"]
        except (OSError,http.client.HTTPException) as e:
            raise ValueError("WebOps transport failed; reconcile before retry") from None
        finally:c.close()
    def invoke(self,tool_,args):
        result=self.call("tools/call",{"name":tool_,"arguments":args})
        require(not result.get("isError"),"WebOps refused or could not complete operation")
        data=result.get("structuredContent")
        require(isinstance(data,dict) and data.get("success") is not False,"WebOps returned no successful structured result")
        return data

def int_range(v,lo,hi):
    return type(v) is int and lo<=v<=hi

def deployment(data):
    require(isinstance(data,dict) and int_range(data.get("id"),1,2147483647),"invalid deployment observation")
    out={k:data[k] for k in ("id","name","type","status","model","backend","static_only") if k in data}
    if isinstance(data.get("runtime"),dict):
        out["runtime"]={k:data["runtime"].get(k) for k in ("runtime","active","state")}
    return out

class Bridge:
    def __init__(self,cfg,root,token):
        exact(cfg,("version","workspace","endpoint","state","budgetMilliUsd","leaseSeconds","models","applications"))
        require(cfg["version"]==1 and Path(cfg["workspace"])==root,"workspace scope mismatch")
        require(int_range(cfg["budgetMilliUsd"],1,1000000) and int_range(cfg["leaseSeconds"],60,1800),"invalid budget or lease")
        self.cfg=cfg; self.client=WebOps(cfg["endpoint"],token)
        require(isinstance(cfg["models"],dict) and len(cfg["models"])<=8,"model catalog limit")
        for alias,v in cfg["models"].items():
            name(alias);exact(v,("model","capabilities","milliUsdPerHour"))
            require(isinstance(v["model"],str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",v["model"]),"invalid model")
            require(isinstance(v["capabilities"],list) and set(v["capabilities"])=={"text"},"WebOps reviewed CPU API is text completions only")
            require(int_range(v["milliUsdPerHour"],0,100000),"invalid estimated hourly rate")
        require(isinstance(cfg["applications"],dict) and len(cfg["applications"])<=8,"application catalog limit")
        for alias,v in cfg["applications"].items():
            name(alias);exact(v,("repository","branch"),("allowLifecycle",))
            require(type(v.get("allowLifecycle",False)) is bool,"invalid application lifecycle flag")
            require(re.fullmatch(r"https://github.com/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+",v["repository"]) and ".." not in v["repository"],"invalid pinned repository")
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,99}",v["branch"]) and ".." not in v["branch"],"invalid branch")
        directory=operator_path(cfg["state"],root,directory=True)
        require(directory.stat().st_uid==os.geteuid() and not directory.stat().st_mode&0o077,"private operator state required")
        self.directory=directory
        self.lock=os.fdopen(os.open(directory/"lock",os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),"w")
        fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.path=directory/"ledger.json"
        import hashlib
        self.scope=hashlib.sha256(json.dumps(cfg,sort_keys=True).encode()).hexdigest()
        self.state=strict_json(read_bytes(self.path,65536)) if self.path.exists() else {"scope":self.scope,"entries":{}}
        require(self.state.get("scope")==self.scope,"ledger belongs to another configuration")
        self.save()
    def save(self):
        raw=json.dumps(self.state,sort_keys=True,separators=(",",":")).encode()
        require(len(raw)<=65536,"ledger limit")
        temp=self.directory/"ledger.tmp"
        fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(temp,self.path)
        fd=os.open(self.directory,os.O_RDONLY)
        try:os.fsync(fd)
        finally:os.close(fd)
    def tools(self):
        return [
            tool("catalog","Inspect reviewed server model catalog and operator-approved aliases.",{},(),True),
            tool("recommend","Rank approved CPU text models by estimated hourly cost. No automatic provider switch.",{"capability":{"type":"string","enum":["text","vision","chat_tools"]}},("capability",),True),
            tool("budget","Inspect conservative lifetime reservations and unresolved effects; not provider billing.",{},(),True),
            tool("status","Observe one owned reservation and current WebOps status.",{"alias":ID},("alias",),True),
            tool("logs","Read bounded sanitized WebOps deployment event logs for a bridge-owned resource.",{"alias":ID},("alias",),True),
            tool("provision","Reserve budget and request one reviewed CPU model. Queued is not running.",{"alias":ID},("alias",)),
            tool("control","Start, stop or restart a bridge-owned model or explicitly lifecycle-approved application; cancel a pending review. No arbitrary deployment IDs.",{"alias":ID,"action":{"type":"string","enum":["start","stop","restart","cancel_request"]}},("alias","action")),
            tool("probe","Execute a fixed synthetic bounded completion on an owned ready model.",{"alias":ID},("alias",)),
            tool("request_app","Submit pinned application for operator review only; no executable deployment.",{"alias":ID},("alias",)),
            tool("reconcile","Find a previously reserved exact deployment name after uncertain response; never resubmit.",{"alias":ID},("alias",)),
        ]
    def entries(self):return self.state["entries"]
    def budget(self):
        total=sum(e["reservationMilliUsd"] for e in self.entries().values())
        return {"reservedMilliUsd":total,"budgetMilliUsd":self.cfg["budgetMilliUsd"],"remainingMilliUsd":self.cfg["budgetMilliUsd"]-total,
                "reservations":list(self.entries().values()),"actualBilling":False,"leaseIsAdmissionLimitNotProviderTermination":True}
    def reserve(self,alias,kind,cost):
        require(alias not in self.entries(),"alias already reserved; reconcile instead of retry")
        require(len(self.entries())<16,"reservation limit")
        require(self.budget()["reservedMilliUsd"]+cost<=self.cfg["budgetMilliUsd"],"estimated budget exhausted")
        e={"alias":alias,"kind":kind,"name":"jani-"+secrets.token_hex(10),"created":int(time.time()),"expires":int(time.time())+self.cfg["leaseSeconds"],"reservationMilliUsd":cost,"phase":"intent","id":None}
        self.entries()[alias]=e;self.save();return e
    def bind(self,e,d):
        d=deployment(d)
        require(d["name"]==e["name"] and d["type"]==("llm" if e["kind"]=="model" else "application"),"deployment identity mismatch")
        if e["kind"]=="model":require(d.get("model")==self.cfg["models"][e["alias"]]["model"],"deployment model mismatch")
        require(e["id"] is None or e["id"]==d["id"],"deployment ID changed")
        e["id"]=d["id"];e["phase"]="observed";self.save();return d
    def observe(self,e):
        require(e["id"] is not None,"unresolved create; reconcile first")
        d=deployment(self.client.invoke("get_deployment",{"deployment_id":e["id"]}))
        require(d["name"]==e["name"] and d["id"]==e["id"],"deployment ownership identity mismatch")
        require(d["type"]==("llm" if e["kind"]=="model" else "application"),"deployment type mismatch")
        if e["kind"]=="model":require(d.get("model")==self.cfg["models"][e["alias"]]["model"],"deployment model mismatch")
        return d
    def call(self,op,a):
        require(op in READ+WRITE,"unknown operation")
        if op=="budget":exact(a);return self.budget()
        if op in ("catalog","recommend"):
            exact(a,("capability",) if op=="recommend" else ())
            caps=self.client.invoke("get_capabilities",{})
            catalog=[{"alias":k,**v} for k,v in self.cfg["models"].items() if v["model"] in caps.get("cpu_model_catalog",[])]
            catalog.sort(key=lambda v:(v["milliUsdPerHour"],v["alias"]))
            if op=="recommend":
                require(a["capability"] in ("text","vision","chat_tools"),"unknown capability")
                catalog=[v for v in catalog if a["capability"] in v["capabilities"]]
            return {"models":catalog,"runtime":caps.get("runtime"),"runtimeReady":caps.get("runtime_ready"),
                    "workloadPolicy":caps.get("workload_policy"),"queueDurable":caps.get("queue_durable"),"automaticSwitch":False}
        exact(a,("alias","action") if op=="control" else ("alias",))
        alias=name(a["alias"])
        if op=="provision":
            require(alias in self.cfg["models"],"model alias not approved")
            m=self.cfg["models"][alias]
            require(alias not in self.entries(),"alias already reserved")
            cost=(m["milliUsdPerHour"]*self.cfg["leaseSeconds"]+3599)//3600
            require(self.budget()["reservedMilliUsd"]+cost<=self.cfg["budgetMilliUsd"],"estimated budget exhausted")
            caps=self.client.invoke("get_capabilities",{})
            require(m["model"] in caps.get("cpu_model_catalog",[]) and caps.get("runtime_ready") is True,"server capability unavailable")
            pre=self.client.invoke("check_model",{"model":m["model"]})
            require(pre.get("success") is True,"server preflight denied")
            e=self.reserve(alias,"model",cost)
            d=self.client.invoke("deploy_model",{"name":e["name"],"model":m["model"],"confirm":True})
            return {"deployment":self.bind(e,d["deployment"]),"reservation":e,"verifiedRunning":False}
        if op=="request_app":
            require(alias in self.cfg["applications"],"application alias not approved")
            e=self.reserve(alias,"app",0)
            v=self.cfg["applications"][alias]
            d=self.bind(e,self.client.invoke("request_application",{"name":e["name"],"repository":v["repository"],"branch":v["branch"],"static_only":False,"confirm":True})["deployment"])
            require(d["status"]=="requested","unexpected application execution state; reconcile")
            return {"deployment":d,"operatorReviewRequired":True}
        require(alias in self.entries(),"unknown reservation")
        e=self.entries()[alias]
        if op=="reconcile":
            # Only match the exact unique name recorded BEFORE request submission.
            before=None
            for _ in range(10):
                args={"limit":50}
                if before is not None:args["before_id"]=before
                data=self.client.invoke("list_deployments",args)
                rows=[d for d in data["deployments"] if d["name"]==e["name"]]
                if rows:
                    require(len(rows)==1,"ambiguous deployment identity")
                    return {"deployment":self.bind(e,rows[0]),"resubmitted":False}
                before=data.get("next_before_id")
                if before is None:break
            return {"resolved":False,"resubmitted":False,"reservationRetained":True}
        if e["phase"]=="cancelled":return {"status":"cancelled","id":e["id"],"reservationRetained":True}
        d=self.observe(e)
        if op=="status":return {"deployment":d,"expired":time.time()>=e["expires"],"reservation":e}
        if op=="logs":
            data=self.client.invoke("get_deployment_logs",{"deployment_id":e["id"],"limit":12})
            require(deployment(data["deployment"])["id"]==e["id"] and data["deployment"]["name"]==e["name"],"log identity mismatch")
            from jani_engineering_common import scrub
            rows=[]
            for item in data.get("logs",[])[:12]:
                text=str(item.get("message",""))[:2000]
                lines=["[sensitive log line omitted]" if re.search(r"(?i)password|passwd|secret|token|authorization|cookie|credential|api[_ -]?key|private[_ -]?key|database_url",line) else scrub(line)[:500] for line in text.splitlines()]
                rows.append({"level":str(item.get("level",""))[:20],"message":"\n".join(lines)})
            return {"deployment":d,"logs":rows,"untrusted":True}
        if op=="probe":
            require(e["phase"]=="observed","unresolved operation; reconcile first")
            require(e["kind"]=="model" and time.time()<e["expires"] and d["status"]=="running" and d.get("runtime",{}).get("active") is True,"model not ready or lease expired")
            start=time.monotonic()
            v=self.client.invoke("generate_text",{"deployment_id":e["id"],"prompt":"Reply with a short greeting.","max_tokens":16})
            require(v.get("model")==d["model"] and isinstance(v.get("text"),str) and v["text"].strip(),"invalid inference response")
            return {"model":v["model"],"responseCharacters":len(v["text"]),"latencyMs":round((time.monotonic()-start)*1000),"inferenceObserved":True}
        action=a["action"]
        require(e["phase"]=="observed","unresolved operation; reconcile first")
        lifecycle=e["kind"]=="model" or self.cfg["applications"].get(alias,{}).get("allowLifecycle") is True
        valid_state=(action in ("stop","restart") and d["status"]=="running") or (action=="start" and d["status"]=="stopped")
        require((lifecycle and valid_state) or (e["kind"]=="app" and action=="cancel_request" and d["status"]=="requested"),"lifecycle operation not allowed for observed state")
        require(action not in ("start","restart") or time.time()<e["expires"],"lease expired")
        e["phase"]="control_intent";e["lastControl"]=action;self.save()
        reply=self.client.invoke("control_deployment",{"deployment_id":e["id"],"action":action,"confirm":True})
        if action=="cancel_request":
            require(reply.get("id")==e["id"] and reply.get("status")=="cancelled","cancellation unconfirmed")
            e["phase"]="cancelled";self.save();return {"status":"cancelled","id":e["id"]}
        after=self.observe(e)
        if action=="stop":require(after["status"]=="stopped" and after.get("runtime",{}).get("active") is False,"stop not independently observed")
        else:require(after["status"]=="running" and after.get("runtime",{}).get("active") is True,"start/restart not independently observed")
        e["phase"]="observed";e["lastObservedStatus"]=after["status"];self.save()
        return {"deployment":after,"observed":True}
    def close(self):
        # No invisible mutation on disconnect: retained reservations require explicit reconciliation.
        self.lock.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true")
    a=p.parse_args()
    require(a.trusted_operator,"explicit operator consent required")
    root=Path.cwd().resolve()
    cfg=strict_json(read_bytes(operator_path(a.config,root),65536))
    serve(Bridge(cfg,root,os.environ.get("WEBOPS_MCP_TOKEN","")))
if __name__=="__main__":main()
