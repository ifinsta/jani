#!/usr/bin/env python3
"""Disposable Linux PostgreSQL/MariaDB broker qualification.

Operator setup creates database jani_fixture, role jani_fixture, tables
requests and blocked with id primary key and state, password files supplied
out of band. This script does not create accounts or modify server settings.
"""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
from p58_fixture_driver import run,config
from jani_sql_servers import Database

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--jani",type=Path,required=True);p.add_argument("--engine",choices=("postgresql","mysql"),required=True)
    p.add_argument("--socket",required=True);p.add_argument("--password-file",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True);p.add_argument("--disposable",action="store_true")
    a=p.parse_args();assert a.disposable and __debug__
    tools=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="jani-sql-fixture-") as tmp:
        outer=Path(tmp);root=outer/"work";root.mkdir()
        cfg={"version":1,"workspace":str(root),"engine":a.engine,"socket":str(Path(a.socket).resolve(strict=True)),
             "database":"jani_fixture","user":"jani_fixture","passwordFile":str(a.password_file.resolve(strict=True)),
             "tables":{t:{"key":"id","columns":["id","state"]} for t in ("requests","blocked")},
             "queries":{"inspect":{"table":"requests","key":1,"columns":["id","state"]},"coerce":{"table":"requests","key":"1","columns":["id","state"]}},
             "repairs":{"fix":{"table":"requests","key":1,"column":"state","before":"bad","after":"ok"},
                        "wrong":{"table":"requests","key":1,"column":"state","before":"other","after":"ok"},
                        "trigger":{"table":"blocked","key":1,"column":"state","before":"bad","after":"ok"}}}
        adapter=Database(cfg,root)
        mcp=config(outer,"sql",tools/"jani_sql_servers.py",cfg,["catalog","query"],["repair"])
        seq=[("catalog",{}),("query",{"label":"inspect"}),("query",{"label":"private"}),
             ("repair",{"label":"wrong"}),("repair",{"label":"trigger"}),("query",{"label":"coerce"}),("repair",{"label":"fix"}),
             ("repair",{"label":"fix"}),("query",{"label":"inspect"})]
        def validate(i,e):
            if i in (2,3,4,5,7):assert e["status"]!="ok",e;return
            assert e["status"]=="ok",e
            if i==1:assert e["data"]["rows"]==[[1,"bad"]]
            if i==6:assert e["data"]["committed"] and e["data"]["affectedRows"]==1
            if i==8:assert e["data"]["rows"]==[[1,"ok"]]
        result=run(a.jani.resolve(strict=True),root,outer,[("mcp__sql__"+n,v) for n,v in seq],mcp,validate=validate)
        conn=adapter.connect(False)
        try:
            with conn.cursor() as c:
                for t,expected in [("requests",[(1,"ok"),(2,"unchanged")]),("blocked",[(1,"bad")])]:
                    c.execute("SELECT id,state FROM "+adapter.table(t)+" ORDER BY id")
                    assert list(c.fetchall())==expected
                c.execute("SELECT VERSION()")
                version=c.fetchone()[0]
        finally:conn.close()
        result.update(passed=True,engine=a.engine,serverVersion=version,independentRowsVerified=True,negativeChecks=5)
        a.out.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({"passed":True,"engine":a.engine,"serverVersion":version,"negativeChecks":5,"toolCalls":len(result["events"])}))
if __name__=="__main__":main()
