"""Independent local policy tests for P5-P8 adapters; no external services."""
import copy,json,sqlite3,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from jani_data_security import DataSecurity
from jani_release import GitHub,Release
from jani_android import Android,relative

class DataTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.outer=Path(self.tmp.name);self.root=self.outer/"work";self.root.mkdir()
        self.art=self.outer/"art";self.art.mkdir(mode=0o700);self.db=self.outer/"db"
        c=sqlite3.connect(self.db);c.executescript("CREATE TABLE a(id INTEGER PRIMARY KEY,v TEXT); INSERT INTO a VALUES(1,'bad'),(2,'ok'); CREATE TABLE b(secret TEXT); INSERT INTO b VALUES('fixture');");c.commit();c.close()
        (self.root/"code.py").write_text('DEBUG=True\npassword="synthetic-fixture"\nc.execute(f"SELECT {name}")\nsubprocess.run("x", shell=True)\n')
        (self.root/"Cargo.lock").write_text('version=3\n[[package]]\nname="x"\nversion="1.0.0"\n')
        self.cfg={"version":1,"workspace":str(self.root),"artifacts":str(self.art),"database":str(self.db),"tables":{"a":["id","v"]},"queries":{"read":{"table":"a","where":{"id":1},"columns":["v"]}},"repairs":{"fix":{"table":"a","where":{"id":1,"v":"bad"},"set":{"v":"ok"},"expectedRows":1,"postWhere":{"id":1,"v":"ok"}}},"sourceFiles":["code.py"],"lockfiles":["Cargo.lock"]}
        self.adapter=DataSecurity(self.cfg,self.root)
    def tearDown(self):self.tmp.cleanup()
    def test_pinned_mutation_and_duplicate_denied(self):
        self.assertEqual(self.adapter.call("query",{"label":"read"})["rows"],[("bad",)])
        self.assertTrue(self.adapter.call("repair",{"label":"fix"})["committed"])
        with self.assertRaises(ValueError):self.adapter.call("repair",{"label":"fix"})
        with sqlite3.connect(self.db) as c:self.assertEqual(c.execute("SELECT * FROM a ORDER BY id").fetchall(),[(1,"ok"),(2,"ok")])
    def test_unapproved_table_and_injection_arguments(self):
        with self.assertRaises(ValueError):self.adapter.call("query",{"label":"read","sql":"SELECT * FROM b"})
        cfg=copy.deepcopy(self.cfg);cfg["queries"]["forbidden"]={"table":"b","where":{"secret":"fixture"},"columns":["secret"]}
        with self.assertRaises(ValueError):DataSecurity(cfg,self.root)
    def test_trigger_is_denied_and_transaction_rolled_back(self):
        with sqlite3.connect(self.db) as c:c.execute("CREATE TRIGGER side AFTER UPDATE ON a BEGIN UPDATE b SET secret='changed'; END")
        with self.assertRaises(sqlite3.DatabaseError):self.adapter.call("repair",{"label":"fix"})
        with sqlite3.connect(self.db) as c:
            self.assertEqual(c.execute("SELECT v FROM a WHERE id=1").fetchone(),("bad",))
            self.assertEqual(c.execute("SELECT secret FROM b").fetchone(),("fixture",))
    def test_bounded_source_scan_and_sbom_and_egress_default(self):
        r=self.adapter.call("scan",{})
        self.assertEqual({f["rule"] for f in r["findings"]},{"debug-enabled","credential-assignment","dynamic-sql","shell-enabled"})
        self.assertNotIn("synthetic-fixture",str(r));self.assertEqual(self.adapter.call("sbom",{"label":"inventory"})["components"],1)
        with self.assertRaises(ValueError):self.adapter.call("advisories",{})

class ReleaseTests(unittest.TestCase):
    def test_exact_workflow_and_required_jobs(self):
        gh=GitHub("ifinsta/jani")
        release={"runId":1,"workflowId":2,"commit":"a"*40,"branch":"main","requiredJobs":["build"]}
        r={"id":1,"workflow_id":2,"head_sha":"a"*40,"head_branch":"main","event":"push","repository":{"full_name":"ifinsta/jani"},"status":"completed","conclusion":"success","run_attempt":1}
        jobs={"total_count":1,"jobs":[{"name":"build","status":"completed","conclusion":"success"}]}
        with patch.object(gh,"get",side_effect=[r,jobs]):self.assertTrue(gh.observe(release)["eligible"])
        jobs["jobs"][0]["conclusion"]="skipped"
        with patch.object(gh,"get",side_effect=[r,jobs]):self.assertFalse(gh.observe(release)["eligible"])
        r["head_sha"]="b"*40
        with patch.object(gh,"get",return_value=r):
            with self.assertRaises(ValueError):gh.observe(release)

class AndroidTests(unittest.TestCase):
    def test_relative_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            for s in ("../x","/x","a/../x","a\\x",".git/../x"):
                with self.assertRaises(ValueError):relative(p,s)
            self.assertEqual(relative(p,"build/app.apk"),p/"build/app.apk")
    def test_focus_overlay_denied(self):
        # A real device was separately qualified. This unit test exercises
        # the guard without requiring Android tooling in CI.
        a=object.__new__(Android);a.cfg={"package":"org.jani.fixture","deviceActions":True}
        a.observed=lambda:{"ready":True}
        a.adb_call=lambda *args,**kwargs:(0,False,b"mCurrentFocus=Window{abc u0 Application Not Responding: system}\n",b"")
        with self.assertRaisesRegex(ValueError,"not focused"):a.call("capture",{"label":"overlay"})

if __name__=="__main__":unittest.main()
