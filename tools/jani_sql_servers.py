#!/usr/bin/env python3
"""Scoped local PostgreSQL / MySQL-family engineering adapter.

Operator-reviewed schema and least-privilege local accounts are required.
Model arguments are aliases, never SQL, credentials or connection details.
"""
import argparse
import os
from pathlib import Path
import re
from jani_engineering_common import exact, require, name, operator_path, read_bytes, strict_json, tool, serve, ID

def ident(s):
    require(isinstance(s,str) and re.fullmatch(r"[a-z][a-z0-9_]{0,62}",s),"invalid SQL identifier")
    return s

def value(v):
    return type(v) is int and -(2**31)<=v<2**31 or isinstance(v,str) and len(v)<=256

class Database:
    def __init__(self,cfg,root):
        exact(cfg,("version","workspace","engine","socket","database","user","tables","queries","repairs"),("passwordFile",))
        require(cfg["version"]==1 and cfg["workspace"]==str(root),"workspace mismatch")
        require(cfg["engine"] in ("postgresql","mysql"),"unsupported engine")
        self.cfg=cfg;self.pg=cfg["engine"]=="postgresql"
        self.socket=Path(cfg["socket"])
        require(self.socket.is_absolute() and self.socket.resolve()==self.socket and not self.socket.is_relative_to(root),"operator socket required")
        require(self.socket.is_dir() if self.pg else self.socket.is_socket(),"local database socket unavailable")
        for k in ("database","user"):ident(cfg[k])
        require(cfg["user"] not in ("root","postgres","mysql"),"dedicated database principal required")
        self.password=None
        if "passwordFile" in cfg:
            p=operator_path(cfg["passwordFile"],root)
            require(p.stat().st_uid==os.geteuid() and not p.stat().st_mode&0o077,"private credential file required")
            self.password=read_bytes(p,512).decode().strip()
            require(bool(self.password),"empty credential")
        require(isinstance(cfg["tables"],dict) and 1<=len(cfg["tables"])<=8,"table limit")
        for t,p in cfg["tables"].items():
            ident(t);exact(p,("key","columns"));ident(p["key"])
            require(isinstance(p["columns"],list) and 1<=len(p["columns"])<=16 and len(set(p["columns"]))==len(p["columns"]) and p["key"] in p["columns"],"column limit")
            for c in p["columns"]:ident(c)
        for field in ("queries","repairs"):
            require(isinstance(cfg[field],dict) and len(cfg[field])<=16,"operation limit")
            for label,r in cfg[field].items():
                name(label)
                exact(r,("table","key","columns") if field=="queries" else ("table","key","column","before","after"))
                require(r["table"] in cfg["tables"] and value(r["key"]),"unapproved table/key")
                p=cfg["tables"][r["table"]]
                if field=="queries":
                    require(isinstance(r["columns"],list) and 1<=len(r["columns"])<=16 and set(r["columns"])<=set(p["columns"]),"column scope")
                else:
                    require(r["column"] in p["columns"] and r["column"]!=p["key"] and value(r["before"]) and value(r["after"]) and r["before"]!=r["after"],"repair scope")
    def q(self,v):
        delim='"' if self.pg else "\x60"
        return delim+ident(v)+delim
    def table(self,t):
        return self.q("public" if self.pg else self.cfg["database"])+"."+self.q(t)
    def connect(self,write):
        c=self.cfg
        if self.pg:
            import psycopg2
            conn=psycopg2.connect(host=str(self.socket),dbname=c["database"],user=c["user"],password=self.password,connect_timeout=5,options="-c statement_timeout=4000 -c lock_timeout=2000 -c search_path=pg_catalog")
            conn.set_session(readonly=not write,isolation_level="SERIALIZABLE")
        else:
            import pymysql
            conn=pymysql.connect(unix_socket=str(self.socket),user=c["user"],password=self.password or "",database=c["database"],connect_timeout=5,read_timeout=5,write_timeout=5,autocommit=False)
            with conn.cursor() as cur:
                cur.execute("SET SESSION innodb_lock_wait_timeout=2")
                cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE")
                cur.execute("START TRANSACTION READ WRITE" if write else "START TRANSACTION READ ONLY")
        return conn
    def guard(self,cur,t,write):
        key=self.cfg["tables"][t]["key"]
        if self.pg:
            if write:cur.execute("LOCK TABLE "+self.table(t)+" IN SHARE ROW EXCLUSIVE MODE")
            cur.execute("""SELECT c.relkind,c.relrowsecurity,c.relhasrules,c.relhassubclass,c.relispartition,
                EXISTS(SELECT 1 FROM pg_catalog.pg_trigger x WHERE x.tgrelid=c.oid),
                EXISTS(SELECT 1 FROM pg_catalog.pg_constraint x WHERE (x.conrelid=c.oid OR x.confrelid=c.oid) AND x.contype='f'),
                ARRAY(SELECT a.attname::text FROM pg_catalog.pg_index i JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid AND a.attnum=ANY(i.indkey) WHERE i.indrelid=c.oid AND i.indisprimary)
                FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=%s""",(t,))
            row=cur.fetchone()
            require(row and row[0]=="r" and not any(row[1:7]) and row[7]==[key],"unsupported schema: plain single-key table required")
        else:
            # Acquire the metadata lock before inspecting schema; InnoDB
            # transaction retains it. Principal must see trigger metadata.
            cur.execute("SELECT "+self.q(key)+" FROM "+self.table(t)+" LIMIT 0")
            db=self.cfg["database"]
            # MySQL-family INFORMATION_SCHEMA.TRIGGERS hides rows without
            # TRIGGER privilege. Require an explicit database/table grant
            # instead of treating an invisible trigger as absent.
            cur.execute("SHOW GRANTS")
            grants=[row[0] for row in cur.fetchall()]
            allowed_targets={self.q(db)+".*",self.q(db)+"."+self.q(t)}
            visible=False
            for grant in grants:
                m=re.fullmatch(r"GRANT (.+?) ON (.+?) TO .+",grant)
                if m and m[2] in allowed_targets and "TRIGGER" in m[1].split(", "):visible=True
            require(visible,"explicit trigger metadata visibility required")
            cur.execute("SELECT ENGINE,TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s",(db,t))
            require(cur.fetchone()==("InnoDB","BASE TABLE"),"InnoDB base table required")
            cur.execute("SELECT COLUMN_NAME FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA=%s AND TABLE_NAME=%s AND CONSTRAINT_NAME='PRIMARY' ORDER BY ORDINAL_POSITION",(db,t))
            require(cur.fetchall()==((key,),),"single approved primary key required")
            cur.execute("SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE EVENT_OBJECT_SCHEMA=%s AND EVENT_OBJECT_TABLE=%s",(db,t))
            require(cur.fetchone()[0]==0,"triggers unsupported")
            cur.execute("SELECT COUNT(*) FROM information_schema.KEY_COLUMN_USAGE WHERE (TABLE_SCHEMA=%s AND TABLE_NAME=%s AND REFERENCED_TABLE_NAME IS NOT NULL) OR (REFERENCED_TABLE_SCHEMA=%s AND REFERENCED_TABLE_NAME=%s)",(db,t,db,t))
            require(cur.fetchone()[0]==0,"foreign keys unsupported")
    def tools(self):
        return [tool("catalog","List approved local database operations.",{},(),True),
                tool("query","Inspect exactly one approved primary key.",{"label":ID},("label",),True),
                tool("repair","Repair one approved row with locked precondition and postcondition.",{"label":ID},("label",))]
    def call(self,op,a):
        exact(a,() if op=="catalog" else ("label",))
        if op=="catalog":return {"engine":self.cfg["engine"],"queries":list(self.cfg["queries"]),"repairs":list(self.cfg["repairs"])}
        require(op in ("query","repair"),"unknown operation")
        write=op=="repair"
        r=self.cfg["repairs" if write else "queries"].get(name(a["label"]))
        require(r is not None,"unapproved operation")
        t=r["table"];key=self.cfg["tables"][t]["key"];columns=[r["column"]] if write else r["columns"]
        select="SELECT "+self.q(key)+","+",".join(map(self.q,columns))+" FROM "+self.table(t)+" WHERE "+self.q(key)+"=%s LIMIT 2"
        conn=None
        try:
            conn=self.connect(write)
            with conn.cursor() as cur:
                self.guard(cur,t,write)
                cur.execute(select+(" FOR UPDATE" if write else ""),(r["key"],))
                raw=cur.fetchall()
                require(len(raw)<=1 and all(type(row[0]) is type(r["key"]) and row[0]==r["key"] for row in raw),"primary key identity mismatch")
                rows=[row[1:] for row in raw]
                require(all(all(x is None or value(x) for x in row) for row in rows),"unexpected result")
                if not write:
                    conn.rollback()
                    return {"columns":columns,"rows":[list(row) for row in rows],"rowCount":len(rows),"untrusted":True}
                require(len(rows)==1 and type(rows[0][0]) is type(r["before"]) and rows[0][0]==r["before"],"precondition mismatch")
                cur.execute("UPDATE "+self.table(t)+" SET "+self.q(r["column"])+"=%s WHERE "+self.q(key)+"=%s",(r["after"],r["key"]))
                require(cur.rowcount==1,"affected row mismatch")
                cur.execute(select,(r["key"],))
                after=cur.fetchall()
                require(len(after)==1 and type(after[0][0]) is type(r["key"]) and after[0][0]==r["key"] and type(after[0][1]) is type(r["after"]) and after[0][1]==r["after"],"postcondition mismatch")
                conn.commit()
                return {"committed":True,"affectedRows":1,"verifiedOutcome":False}
        except Exception as e:
            if conn:
                try:conn.rollback()
                except Exception:pass
            # Driver diagnostics can contain credentials or row data.
            if type(e) is ValueError:raise
            raise ValueError("database operation failed or commit uncertain; inspect independently before retry") from None
        finally:
            if conn:conn.close()
    def close(self):pass

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True);p.add_argument("--trusted-operator",action="store_true")
    a=p.parse_args();require(a.trusted_operator,"operator consent required")
    root=Path.cwd().resolve()
    serve(Database(strict_json(read_bytes(operator_path(a.config,root),65536)),root))

if __name__=="__main__":main()
