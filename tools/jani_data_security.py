#!/usr/bin/env python3
"""P7: operator-scoped SQLite diagnostics, transactional repair, source inventory.

No arbitrary SQL, database URI, credentials or filesystem paths from the model.
SQLite only; external database engines require separate qualification.
"""
import argparse
import ast
import http.client
import ssl
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import tomllib
from jani_engineering_common import exact, require, name, operator_path, read_bytes, strict_json, tool, serve, digest, ID, artifact

def confined(root,value):
    require(isinstance(value,str) and all(re.fullmatch(r"[A-Za-z0-9_.-]+",s) and s not in (".","..",".git") for s in value.split("/")),"invalid relative file")
    p=root/value
    require(p.resolve()==p and p.is_relative_to(root),"file outside scope")
    return p
def ident(v):
    require(isinstance(v,str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}",v),"invalid SQL identifier")
    return v
def quote(v):return '"'+ident(v)+'"'
def scalar(v):return v is None or type(v) in (int,float,bool) or isinstance(v,str) and len(v)<=512
def fields(v):
    require(isinstance(v,dict) and 1<=len(v)<=16 and all(scalar(x) for x in v.values()),"invalid fixed parameter map")
    for k in v:ident(k)
    return v
def predicate(v):
    fields(v)
    return " AND ".join(quote(k)+" IS ?" for k in v),list(v.values())

class DataSecurity:
    def __init__(self,cfg,root):
        exact(cfg,("version","workspace","artifacts","database","tables","queries","repairs","sourceFiles","lockfiles"),("advisoryLookup",))
        require(cfg["version"]==1 and cfg["workspace"]==str(root),"workspace mismatch")
        self.root=root;self.cfg=cfg
        require(type(cfg.get("advisoryLookup",False)) is bool,"explicit advisory egress flag required")
        self.art=operator_path(cfg["artifacts"],root,directory=True)
        require(self.art.stat().st_uid==os.geteuid() and not self.art.stat().st_mode&0o077,"private evidence directory required")
        self.db=operator_path(cfg["database"],root)
        require(self.db.is_file() and not self.db.stat().st_mode&0o022,"trusted database file required")
        require(isinstance(cfg["tables"],dict) and 1<=len(cfg["tables"])<=16,"table scope limit")
        for t,cols in cfg["tables"].items():
            ident(t);require(isinstance(cols,list) and 1<=len(cols)<=24 and len(set(cols))==len(cols),"column scope limit")
            for c in cols:ident(c)
        for k in ("queries","repairs"):
            require(isinstance(cfg[k],dict) and len(cfg[k])<=16,"operation scope limit")
        for label,q in cfg["queries"].items():
            name(label);exact(q,("table","where","columns"))
            self.validate_columns(q["table"],q["columns"]);self.validate_columns(q["table"],fields(q["where"]))
        for label,r in cfg["repairs"].items():
            name(label);exact(r,("table","where","set","expectedRows","postWhere"))
            for key in ("where","set","postWhere"):self.validate_columns(r["table"],fields(r[key]))
            require(type(r["expectedRows"]) is int and 1<=r["expectedRows"]<=100,"expected row bound")
            require(set(r["where"]).isdisjoint(r["set"]) or all(k in r["postWhere"] for k in r["set"]),"postcondition missing changed columns")
            require(all(r["postWhere"].get(k,object())==v for k,v in r["set"].items()),"postcondition must cover changed values")
        for k in ("sourceFiles","lockfiles"):
            require(isinstance(cfg[k],list) and len(cfg[k])<=64 and len(set(cfg[k]))==len(cfg[k]),"file catalog limit")
            for f in cfg[k]:confined(root,f)
    def validate_columns(self,t,cols):
        require(t in self.cfg["tables"] and isinstance(cols,(dict,list)) and len(cols)>0 and set(cols)<=set(self.cfg["tables"][t]),"column/table not approved")
    def connection(self,write=False):
        require(self.db.resolve()==self.db,"database identity changed")
        c=sqlite3.connect(self.db.as_uri()+"?mode="+("rw" if write else "ro"),uri=True,timeout=3,isolation_level=None)
        c.execute("PRAGMA trusted_schema=OFF");c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA query_only="+("OFF" if write else "ON"))
        deadline=time.monotonic()+4
        c.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
        # Deny trigger/view execution, attachment, DDL and unexpected columns.
        def auth(action,arg1,arg2,db,source):
            if source is not None:return sqlite3.SQLITE_DENY
            if action==sqlite3.SQLITE_READ:
                return sqlite3.SQLITE_OK if db=="main" and arg1 in self.cfg["tables"] and (arg2 in self.cfg["tables"][arg1] or arg2=="") else sqlite3.SQLITE_DENY
            if action==sqlite3.SQLITE_UPDATE:
                return sqlite3.SQLITE_OK if write and db=="main" and arg1 in self.cfg["tables"] and arg2 in self.cfg["tables"][arg1] else sqlite3.SQLITE_DENY
            if action in (sqlite3.SQLITE_SELECT,sqlite3.SQLITE_TRANSACTION):return sqlite3.SQLITE_OK
            if action==sqlite3.SQLITE_FUNCTION and arg2=="count":return sqlite3.SQLITE_OK
            return sqlite3.SQLITE_DENY
        c.set_authorizer(auth)
        return c
    def tools(self):
        return [tool("catalog","Approved diagnostic, repair and source inventory labels.",{},(),True),
                tool("query","Bounded parameterized SQLite diagnostic.",{"label":ID},("label",),True),
                tool("repair","Apply a pinned transaction with exact row count and postcondition.",{"label":ID},("label",)),
                tool("scan","Scan approved source files for bounded secret/config indicators; never returns secret values.",{},(),True),
                tool("sbom","Produce lockfile-derived dependency inventory in private evidence.",{"label":ID},("label",)),
                tool("advisories","Query OSV for approved public dependency coordinates only; explicit operator egress required.",{})]
    def call(self,op,a):
        exact(a,("label",) if op in ("query","repair","sbom") else ())
        if op=="catalog":return {"queries":list(self.cfg["queries"]),"repairs":list(self.cfg["repairs"]),"engine":"SQLite","sourceFiles":len(self.cfg["sourceFiles"])}
        if op=="query":
            q=self.cfg["queries"].get(name(a["label"]));require(q is not None,"unapproved query")
            cond,params=predicate(q["where"])
            c=self.connection()
            try:
                rows=c.execute("SELECT "+",".join(map(quote,q["columns"]))+" FROM "+quote(q["table"])+" WHERE "+cond+" LIMIT 101",params).fetchall()
                # No raw large values or BLOBs; approved columns still need data governance.
                require(len(rows)<=100 and all(all(scalar(x) for x in r) for r in rows),"query result limit")
                return {"columns":q["columns"],"rows":rows,"rowCount":len(rows),"untrusted":True}
            finally:c.close()
        if op=="repair":
            r=self.cfg["repairs"].get(name(a["label"]));require(r is not None,"unapproved repair")
            c=self.connection(True)
            try:
                c.execute("BEGIN IMMEDIATE")
                cond,params=predicate(r["where"]);post,postparams=predicate(r["postWhere"])
                before=c.execute("SELECT count(*) FROM "+quote(r["table"])+" WHERE "+cond,params).fetchone()[0]
                require(before==r["expectedRows"],"precondition row count mismatch")
                # Ensure postcondition doesn't already identify other rows.
                prepost=c.execute("SELECT count(*) FROM "+quote(r["table"])+" WHERE "+post,postparams).fetchone()[0]
                require(prepost==0,"postcondition already satisfied by other rows")
                n=c.execute("UPDATE "+quote(r["table"])+" SET "+",".join(quote(k)+"=?" for k in r["set"])+" WHERE "+cond,list(r["set"].values())+params).rowcount
                after=c.execute("SELECT count(*) FROM "+quote(r["table"])+" WHERE "+post,postparams).fetchone()[0]
                require(n==before==after,"repair postcondition mismatch")
                c.execute("COMMIT")
                return {"committed":True,"affectedRows":n,"postconditionRows":after,"verifiedOutcome":False}
            except Exception:
                if c.in_transaction:c.execute("ROLLBACK")
                raise
            finally:c.close()
        if op=="scan":
            findings=[];scanned=0
            patterns=[("credential-assignment",re.compile(r"(?i)\b(?:api[_-]?key|password|secret|token)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),("private-key-marker",re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),("debug-enabled",re.compile(r"(?i)\bDEBUG\s*=\s*(?:True|true|1)\b")),("tls-verification-disabled",re.compile(r"(?i)\bverify\s*=\s*False\b"))]
            for f in self.cfg["sourceFiles"]:
                raw=read_bytes(confined(self.root,f),256*1024);scanned+=1
                for i,line in enumerate(raw.decode("utf-8").splitlines(),1):
                    for rule,pat in patterns:
                        if pat.search(line):findings.append({"file":f,"line":i,"rule":rule})
                        require(len(findings)<=200,"finding limit")
                if f.endswith(".py"):
                    try:tree=ast.parse(raw.decode("utf-8"))
                    except SyntaxError:
                        findings.append({"file":f,"line":1,"rule":"python-syntax-unavailable"});continue
                    for node in ast.walk(tree):
                        if not isinstance(node,ast.Call):continue
                        func=node.func
                        method=func.attr if isinstance(func,ast.Attribute) else func.id if isinstance(func,ast.Name) else ""
                        if method in ("execute","executemany","executescript") and node.args and isinstance(node.args[0],(ast.JoinedStr,ast.BinOp)):
                            findings.append({"file":f,"line":node.lineno,"rule":"dynamic-sql"})
                        if method in ("run","Popen","call","check_call","check_output") and any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords):
                            findings.append({"file":f,"line":node.lineno,"rule":"shell-enabled"})
                        require(len(findings)<=200,"finding limit")
            return {"scanned":scanned,"findings":findings,"completeSecurityAssessment":False}
        require(op in ("sbom","advisories"),"unknown security operation")
        components=[]
        for f in self.cfg["lockfiles"]:
            raw=read_bytes(confined(self.root,f),1024*1024)
            if f.endswith("Cargo.lock"):
                for p in tomllib.loads(raw.decode()).get("package",[]):
                    components.append({"type":"library","name":p["name"],"version":p["version"],"purl":"pkg:cargo/"+p["name"]+"@"+p["version"],"ecosystem":"crates.io"})
            elif f.endswith("package-lock.json"):
                for k,p in strict_json(raw).get("packages",{}).items():
                    if k and "version" in p:components.append({"type":"library","name":p.get("name",k.rsplit("node_modules/",1)[-1]),"version":p["version"],"ecosystem":"npm"})
            else:raise ValueError("unsupported lockfile")
            require(len(components)<=4000,"inventory limit")
        if op=="advisories":
            require(self.cfg.get("advisoryLookup") is True,"advisory egress not approved")
            require(1<=len(components)<=100,"OSV query batch limit")
            queries=[]
            for c in components:
                require(re.fullmatch(r"[@A-Za-z0-9_.+/-]{1,160}",c["name"]) and re.fullmatch(r"[A-Za-z0-9_.+!-]{1,100}",c["version"]),"unreviewed dependency coordinate")
                queries.append({"package":{"name":c["name"],"ecosystem":c["ecosystem"]},"version":c["version"]})
            conn=http.client.HTTPSConnection("api.osv.dev",443,timeout=30,context=ssl.create_default_context())
            try:
                conn.request("POST","/v1/querybatch",json.dumps({"queries":queries}).encode(),{"Content-Type":"application/json","Accept":"application/json"})
                r=conn.getresponse();require(r.status==200,"OSV unavailable: HTTP "+str(r.status))
                raw=r.read(512*1024+1);require(len(raw)<=512*1024,"OSV response bound")
                results=strict_json(raw)["results"];require(len(results)==len(queries),"incomplete OSV response")
                require(not any(x.get("next_page_token") for x in results),"OSV result incomplete; query narrower inventory")
                findings=[]
                for q,x in zip(queries,results):
                    for v in x.get("vulns",[]):
                        require(isinstance(v.get("id"),str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,100}",v["id"]),"invalid advisory identity")
                        findings.append({**q,"advisory":v["id"]});require(len(findings)<=200,"advisory result limit")
                return {"queried":len(queries),"findings":findings,"source":"OSV","completeSecurityAssessment":False}
            except (OSError,http.client.HTTPException):raise ValueError("OSV unavailable") from None
            finally:conn.close()
        raw=json.dumps({"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{k:v for k,v in c.items() if k!="ecosystem"} for c in components]},sort_keys=True).encode()
        return {**artifact(self.art,name(a["label"]),"json",raw),"components":len(components),"vulnerabilityAssessment":False}
    def close(self):pass

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true")
    a=p.parse_args();require(a.trusted_operator,"operator consent required")
    root=Path.cwd().resolve();serve(DataSecurity(strict_json(read_bytes(operator_path(a.config,root),65536)),root))
if __name__=="__main__":main()
