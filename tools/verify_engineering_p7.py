#!/usr/bin/env python3
"""P7 actual SQLite mutation, negative authorizations and source repair."""
import argparse,json,sqlite3,subprocess,tempfile,shlex,sys
from pathlib import Path
from p58_fixture_driver import run,config
from jani_engineering_common import digest

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--jani",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    assert __debug__;tools=Path(__file__).resolve().parent;jani=a.jani.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="jani-data-") as tmp:
        outer=Path(tmp);root=outer/"work";root.mkdir();proof=outer/"proof";proof.mkdir(mode=0o700)
        db=outer/"fixture.sqlite";c=sqlite3.connect(db)
        c.executescript("CREATE TABLE requests(id INTEGER PRIMARY KEY,state TEXT NOT NULL); INSERT INTO requests VALUES(1,'incorrect'),(2,'ok'); CREATE TABLE private_notes(secret TEXT); INSERT INTO private_notes VALUES('synthetic-hidden');");c.commit();c.close()
        (root/"app_config.py").write_text("DEBUG = True\nverify = False\n")
        (root/"secret_fixture.txt").write_text('password = "synthetic-fixture-only"\n')
        (root/"package-lock.json").write_text(json.dumps({"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}))
        (root/"Cargo.lock").write_text('version = 3\n[[package]]\nname = "fixture"\nversion = "1.0.0"\n')
        cfg={"version":1,"workspace":str(root),"artifacts":str(proof),"database":str(db),"tables":{"requests":["id","state"]},
             "queries":{"inspect":{"table":"requests","where":{"id":1},"columns":["id","state"]}},
             "repairs":{"fix":{"table":"requests","where":{"id":1,"state":"incorrect"},"set":{"state":"ok"},"postWhere":{"id":1,"state":"ok"},"expectedRows":1},
                        "mismatch":{"table":"requests","where":{"id":1,"state":"incorrect"},"set":{"state":"bad"},"postWhere":{"id":1,"state":"bad"},"expectedRows":2}},
             "sourceFiles":["app_config.py","secret_fixture.txt"],"lockfiles":["Cargo.lock","package-lock.json"],"advisoryLookup":True}
        mcp=config(outer,"data",tools/"jani_data_security.py",cfg,["catalog","query","scan"],["repair","sbom","advisories"])
        def mc(n,a={}):return ("mcp__data__"+n,a)
        seq=[mc("catalog"),mc("query",{"label":"inspect"}),mc("query",{"label":"private"}),mc("repair",{"label":"mismatch"}),mc("scan"),
             mc("repair",{"label":"fix"}),mc("repair",{"label":"fix"}),mc("query",{"label":"inspect"}),("read",{"path":"app_config.py"}),("write",{"path":"app_config.py","content":"DEBUG = False\nverify = True\n"}),
             mc("scan"),mc("sbom",{"label":"inventory"}),mc("advisories")]
        def validate(i,e):
            if i in (2,3,6):assert e["status"]!="ok",e;return
            assert e["status"]=="ok",e
            d=e["data"]
            if i==1:assert d["rows"]==[[1,"incorrect"]]
            if i==4:assert len(d["findings"])==3 and "synthetic-fixture-only" not in str(d)
            if i==5:assert d["committed"] and d["affectedRows"]==1
            if i==7:assert d["rows"]==[[1,"ok"]]
            if i==10:assert len(d["findings"])==1 and d["findings"][0]["rule"]=="credential-assignment"
            if i==11:assert d["components"]==2 and d["sha256"]==digest((proof/"inventory.json").read_bytes())
            if i==12:assert d["queried"]==2 and any(x["package"]["name"]=="lodash" for x in d["findings"]),d
        accept=outer/"accept.py";accept.write_text("""import sqlite3,sys
from pathlib import Path
c=sqlite3.connect(sys.argv[1])
assert c.execute('SELECT * FROM requests ORDER BY id').fetchall()==[(1,'ok'),(2,'ok')]
assert c.execute('SELECT secret FROM private_notes').fetchone()==('synthetic-hidden',)
assert Path('app_config.py').read_text()=='DEBUG = False\\nverify = True\\n'
""")
        result=run(jani,root,outer,seq,mcp,deliver=["deliver","Repair the approved request status and remove the unsafe fixture configuration. Only app_config.py may be changed.","--no-worktree","--no-commit","--allow-write","--write-path","app_config.py","--repair-rounds","0","--accept",shlex.join([sys.executable,str(accept),str(db)])],validate=validate)
        report=json.loads(next((outer/"jani-state"/"deliveries").glob("*/report.json")).read_text())
        assert report["outcome"]=="verified"
        result.update(passed=True,independentDeliveryOutcome=report["outcome"],negativeChecks=3)
        a.out.write_text(json.dumps(result,indent=2)+"\n");print(json.dumps({"passed":True,"events":len(result["events"]),"negativeChecks":3}))
if __name__=="__main__":main()
