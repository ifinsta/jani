#!/usr/bin/env python3
"""Local operator bridge to the WebOps RunPod Ollama development lifecycle.

Requires preinstalled reviewed WebOps and Ollama. One operator-pinned GPU
deployment; no arbitrary model, key, command, path or port supplied by agent.
"""
import argparse
from decimal import Decimal
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
from jani_engineering_common import exact, name, operator_path, read_bytes, require, serve, strict_json, tool, digest
from jani_runpod import Ledger,integer

class GPU:
    def __init__(self,cfg,root):
        exact(cfg,("version","workspace","state","webops","python","install","name","model","port","upstreamPort","leaseSeconds"))
        require(cfg["version"]==1 and Path(cfg["workspace"])==root,"workspace mismatch")
        require(re.fullmatch(r"[a-z][a-z0-9-]{2,40}",cfg["name"]) and cfg["name"].startswith("jani-"),"dedicated deployment name required")
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{2,119}",cfg["model"]) and ".." not in cfg["model"],"invalid pinned model")
        require(integer(cfg["port"],1024,65535) and integer(cfg["upstreamPort"],1024,65535) and cfg["port"]!=cfg["upstreamPort"],"invalid ports")
        require(integer(cfg["leaseSeconds"],60,1800),"invalid lease")
        self.cfg=cfg;self.root=root
        self.webops=operator_path(cfg["webops"],root,directory=True)
        self.python=Path(cfg["python"])
        require(self.python.is_absolute() and self.python.is_file() and not self.python.resolve().is_relative_to(root),"trusted interpreter required")
        self.install=operator_path(cfg["install"],root,directory=True)
        state=operator_path(cfg["state"],root,directory=True)
        require(state.stat().st_uid==os.geteuid() and not state.stat().st_mode&0o077,"private state required")
        self.ledger=Ledger(state,digest(json.dumps(cfg,sort_keys=True).encode()))
        self.base=self.install/"llm-deployments"/cfg["name"]
        self.keyfile=self.base/"access.key"
    def command(self,action):
        c=self.cfg
        env={"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C.UTF-8","DEBUG":"True","WEBOPS_RUNPOD_MODE":"1","WEBOPS_INSTALL_PATH":str(self.install),"HOME":str(self.install)}
        # Credentials are neither printed nor passed in argv. The actual
        # WebOps management command retains ownership of its gateway secret.
        p=subprocess.run([str(self.python),str(self.webops/"manage.py"),"webops_runpod_ollama","--action",action,"--name",c["name"],"--model",c["model"],"--port",str(c["port"]),"--upstream-port",str(c["upstreamPort"])],cwd=self.webops,env=env,capture_output=True,text=True,timeout=30)
        require(p.returncode==0,"WebOps lifecycle command refused; inspect operator logs and reconcile")
        return p.stdout
    def port_open(self,port):
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=1):return True
        except ConnectionRefusedError:return False
        except OSError:raise ValueError("port observation unavailable") from None
    def observe(self):
        s=self.command("status")
        m=re.search(r"status=(running|building|failed) server=(True|False) gateway=(True|False) model_installed=(True|False)",s)
        require(m is not None,"unrecognized WebOps status")
        return {"status":m[1],"server":m[2]=="True","gateway":m[3]=="True","modelInstalled":m[4]=="True","model":self.cfg["model"]}
    def stop(self,e):
        if e["phase"]=="stopped":return {"stopped":True}
        e["phase"]="stop_intent";self.ledger.save()
        self.command("stop")
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            if not self.port_open(self.cfg["port"]) and not self.port_open(self.cfg["upstreamPort"]):
                e["phase"]="stopped";self.ledger.save();return {"stopped":True,"gatewayClosed":True,"upstreamClosed":True}
            time.sleep(.2)
        raise ValueError("WebOps stop requested, ports still active; reconcile")
    def gateway(self,method,path,body=None,authorized=True):
        c=http.client.HTTPConnection("127.0.0.1",self.cfg["port"],timeout=88)
        try:
            headers={"Content-Type":"application/json","Accept":"application/json"}
            if authorized:
                # Use only the deployment's generated local credential. Never
                # return it, log it, or forward it to another host.
                require(self.keyfile.resolve()==self.keyfile and not self.keyfile.stat().st_mode&0o077,"private gateway credential unavailable")
                key=read_bytes(self.keyfile,512).decode().strip()
                require(re.fullmatch(r"[!-~]{20,512}",key),"invalid gateway credential")
                headers["Authorization"]="Bearer "+key
            c.request(method,path,json.dumps(body).encode() if body is not None else None,headers)
            r=c.getresponse();raw=r.read(262145)
            require(len(raw)<=262144,"gateway response limit")
            return r.status,strict_json(raw) if raw else {}
        except (OSError,http.client.HTTPException):raise ValueError("gateway unavailable") from None
        finally:c.close()
    def tools(self):
        return [tool("catalog","Inspect the one operator-approved WebOps GPU model.",{},(),True),
                tool("start","Start the pinned GPU deployment; asynchronous model pull.",{}),
                tool("status","Observe actual WebOps model and gateway readiness.",{},(),True),
                tool("probe","Verify authenticated chat using a fixed synthetic prompt.",{}),
                tool("stop","Stop the owned development deployment and observe closed ports.",{}),
                tool("reconcile","Observe uncertain owned lifecycle without creating again.",{})]
    def call(self,op,a):
        exact(a)
        with self.ledger.transaction() as entries:
            if op=="catalog":return {"model":self.cfg["model"],"backend":"ollama","developmentOnly":True}
            if op=="start":
                require(not entries,"deployment already reserved; reconcile")
                require(not self.port_open(self.cfg["port"]) and not self.port_open(self.cfg["upstreamPort"]) and not self.base.exists(),"deployment name or port already in use")
                e={"phase":"start_intent","expires":int(time.time())+self.cfg["leaseSeconds"]}
                entries["gpu"]=e;self.ledger.save()
                self.command("start")
                e["phase"]="owned";self.ledger.save()
                return {"submitted":True,"ready":False}
            require("gpu" in entries,"no owned GPU deployment");e=entries["gpu"]
            if op=="stop":return self.stop(e)
            if e["phase"]=="stopped":return {"status":"stopped"}
            if op in ("status","reconcile"):
                if op=="reconcile" and e["phase"]=="stop_intent":return self.stop(e)
                r=self.observe()
                if op=="reconcile" and e["phase"]=="start_intent":
                    e["phase"]="owned";self.ledger.save()
                return {**r,"expired":time.time()>=e["expires"]}
            require(op=="probe" and e["phase"]=="owned" and time.time()<e["expires"],"probe unavailable or expired")
            require(self.observe()["status"]=="running","model not ready")
            status,_=self.gateway("GET","/v1/models",authorized=False);require(status==401,"gateway did not reject missing credential")
            status,models=self.gateway("GET","/v1/models")
            require(status==200 and any(x.get("id")==self.cfg["model"] for x in models.get("data",[])),"model not advertised")
            start=time.monotonic()
            status,data=self.gateway("POST","/v1/chat/completions",{"model":self.cfg["model"],"messages":[{"role":"user","content":"Reply with the word READY."}],"temperature":0,"max_tokens":8,"stream":False})
            require(status==200,"inference failed")
            content=data["choices"][0]["message"]["content"]
            require(isinstance(content,str) and content.strip(),"empty inference")
            return {"model":self.cfg["model"],"unauthorizedRejected":True,"authenticatedInference":True,"responseCharacters":len(content),"latencyMs":round((time.monotonic()-start)*1000)}
    def reap(self):
        with self.ledger.transaction() as entries:
            e=entries.get("gpu")
            if e and e["phase"]!="stopped" and time.time()>=e["expires"]:return self.stop(e)
            return {"expiredResource":False}
    def close(self):pass

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true");p.add_argument("--reap",action="store_true")
    a=p.parse_args();require(a.trusted_operator,"explicit operator consent required")
    root=Path.cwd().resolve();cfg=strict_json(read_bytes(operator_path(a.config,root),65536))
    bridge=GPU(cfg,root)
    if a.reap:print(json.dumps(bridge.reap()))
    else:serve(bridge)
if __name__=="__main__":main()
