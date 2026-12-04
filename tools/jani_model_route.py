#!/usr/bin/env python3
"""Operator-side selection of approved OpenAI-compatible WebOps chat gateways.

Failover is pre-session only. Once Jani starts, its provider is fixed; no
conversation or repository data is replayed to a second provider.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
from urllib.parse import urlsplit
from jani_engineering_common import exact, name, operator_path, read_bytes, require, strict_json

def select(config, capability, max_rate, environ):
    exact(config,("version","profiles"))
    require(config["version"]==1 and isinstance(config["profiles"],dict) and 1<=len(config["profiles"])<=8,"invalid provider catalog")
    require(capability in ("chat_tools","vision") and type(max_rate) is int and 0<=max_rate<=1000000,"invalid routing request")
    candidates=[]
    for alias,v in config["profiles"].items():
        name(alias)
        exact(v,("base","model","keyEnv","capabilities","milliUsdPerHour"))
        u=urlsplit(v["base"])
        require((u.scheme=="https" or u.scheme=="http" and u.hostname=="127.0.0.1") and u.hostname and not u.username and not u.password and not u.query and not u.fragment and u.path=="/v1","exact approved chat API base required")
        require(isinstance(v["model"],str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,120}",v["model"]),"invalid model")
        require(isinstance(v["keyEnv"],str) and re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}",v["keyEnv"]),"invalid credential reference")
        require(isinstance(v["capabilities"],list) and "chat_tools" in v["capabilities"] and set(v["capabilities"])<={"chat_tools","vision"},"explicit chat tool capability required")
        rate=v["milliUsdPerHour"]
        require(type(rate) is int and 0<=rate<=1000000,"invalid rate estimate")
        if capability in v["capabilities"] and rate<=max_rate:
            candidates.append((rate,alias,v,u))
    observations=[]
    for rate,alias,v,u in sorted(candidates,key=lambda x:(x[0],x[1])):
        token=environ.get(v["keyEnv"])
        if not token or len(token)>512 or not re.fullmatch(r"[!-~]+",token):
            observations.append({"alias":alias,"ready":False,"reason":"credential unavailable"});continue
        conn=None
        try:
            conn=(http.client.HTTPSConnection(u.hostname,u.port or 443,timeout=5,context=ssl.create_default_context()) if u.scheme=="https" else http.client.HTTPConnection(u.hostname,u.port or 80,timeout=5))
            conn.request("GET","/v1/models",headers={"Authorization":"Bearer "+token,"Accept":"application/json"})
            response=conn.getresponse()
            if response.status!=200:
                observations.append({"alias":alias,"ready":False,"reason":"HTTP "+str(response.status)});continue
            raw=response.read(262145)
            require(len(raw)<=262144,"catalog limit")
            data=strict_json(raw)
            require(isinstance(data.get("data"),list),"invalid catalog")
            if not any(isinstance(x,dict) and x.get("id")==v["model"] for x in data["data"]):
                observations.append({"alias":alias,"ready":False,"reason":"model not advertised"});continue
            observations.append({"alias":alias,"ready":True})
            return {"selected":alias,"model":v["model"],"estimatedMilliUsdPerHour":rate,
                    "observations":observations,"capabilitySource":"operator declaration; model listing is not inference proof",
                    "automaticMidSessionSwitch":False},v
        except (OSError,ValueError,TypeError,AttributeError,http.client.HTTPException):
            observations.append({"alias":alias,"ready":False,"reason":"unavailable or malformed catalog"})
        finally:
            if conn:conn.close()
    return {"selected":None,"observations":observations,"automaticMidSessionSwitch":False},None

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True);p.add_argument("--capability",choices=("chat_tools","vision"),required=True)
    p.add_argument("--max-milli-usd-per-hour",type=int,required=True)
    p.add_argument("--jani",type=Path);p.add_argument("jani_args",nargs=argparse.REMAINDER)
    a=p.parse_args()
    root=Path.cwd().resolve()
    config=strict_json(read_bytes(operator_path(a.config,root),65536))
    report,profile=select(config,a.capability,a.max_milli_usd_per_hour,os.environ)
    if not a.jani:
        require(not a.jani_args,"Jani executable required for launch")
        print(json.dumps(report));return 0 if profile else 1
    require(profile is not None,"no approved ready provider")
    executable=operator_path(str(a.jani.resolve(strict=True)),root)
    arguments=a.jani_args
    if arguments and arguments[0]=="--":arguments=arguments[1:]
    require(arguments and arguments[0] in ("run","deliver"),"route launcher only supports new run/deliver sessions")
    # Refuse CLI overrides to the chosen provider. The entire remaining argv
    # is supplied by the operator, not a model-controlled MCP operation.
    require(not any(x.split("=")[0] in ("--api-base","--model","--api-key","--provider") for x in arguments),"provider CLI overrides forbidden")
    env=dict(os.environ)
    for v in config["profiles"].values():env.pop(v["keyEnv"],None)
    env.pop("OPENAI_API_KEY",None)
    env.update(JANI_API_BASE=profile["base"],JANI_MODEL=profile["model"],JANI_API_KEY=os.environ[profile["keyEnv"]])
    if a.capability=="vision" and "--vision" not in arguments:arguments.append("--vision")
    print(json.dumps(report),file=sys.stderr,flush=True)
    os.execve(str(executable),[str(executable),*arguments],env)

if __name__=="__main__":
    try:sys.exit(main())
    except (ValueError,OSError,KeyError,TypeError) as e:
        print("route refused: "+str(e),file=sys.stderr);sys.exit(1)
