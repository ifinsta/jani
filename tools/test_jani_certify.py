import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock
import jani_certify as c

def result(ids, bad=()):
    return {"meta":{"model":c.MODEL,"sandbox":"bwrap","exec":"smart","repeat":1,"maxSteps":18,"repairRounds":1},
            "runs":[{"case":i,"rep":1,"outcome":"verified","solved":True,"solvedClean":True,
                     "visiblePassed":True,"hiddenPassed":i not in bad,"testsTouched":False,"error":None,
                     "tokensIn":10,"tokensOut":2,"toolCalls":1,"denials":0,
                     "refusedForLackOfConsent":0,"rounds":1,"seconds":0.1} for i in ids]}

class CertificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.suite=self.root/"suite";self.suite.mkdir()
        self.binary=self.root/"jani";self.binary.write_bytes(b"fixture binary")
        self.m={"version":1,"commit":"a"*40,"binarySha256":c.sha(self.binary.read_bytes()),
                "model":c.MODEL,"reviewId":"review-1","cases":[]}
    def tearDown(self):self.tmp.cleanup()
    def add(self,i,cat):
        p=self.suite/i;p.mkdir()
        (p/"case.json").write_text(json.dumps({"prompt":"Distinct fixture "+i,"accept":["check"],"hidden":["hidden"],"writePaths":["app.py"]}))
        for d in ("repo","hidden","reference"):
            (p/d).mkdir();(p/d/"app.py").write_text(i+d)
        self.m["cases"].append({"id":i,"category":cat,"sha256":c.case_digest(p),"originId":"origin-"+i})
    def evidence(self,ids,bad=(),name="receipt",modify=None):
        r=result(ids,bad)
        if modify:modify(r)
        p=self.root/(name+".json")
        p.write_bytes(c.canonical({"manifestSha256":c.sha(c.canonical(self.m)),"result":r,"resultSha256":c.sha(c.canonical(r))}))
        return p
    def test_partial_never_passes(self):
        self.add("x","feature")
        p=self.evidence(["x"])
        d=c.aggregate(self.m,self.suite,self.binary,[p])
        self.assertEqual(d["cleanPassAt1"],1)
        self.assertFalse(d["performanceGatePassed"])
        self.assertFalse(d["fullCertification"])
    def test_200_distinct_quota_accounting_only(self):
        for cat,n in c.CATEGORIES.items():
            for i in range(n):self.add(f"{cat}-{i}",cat)
        ids=[x["id"] for x in self.m["cases"]]
        # Synthetic scorer stress test, NOT a live model benchmark.
        receipts=[self.evidence(ids[i:i+10],name=f"batch-{i}") for i in range(0,len(ids),10)]
        self.assertTrue(c.aggregate(self.m,self.suite,self.binary,receipts)["performanceGatePassed"])
        self.assertFalse(c.aggregate(self.m,self.suite,self.binary,receipts[:-1])["performanceGatePassed"])
        self.assertFalse(c.aggregate(self.m,self.suite,self.binary,receipts)["fullCertification"])
        # 90% overall is insufficient when a category is below its floor.
        bad=[x["id"] for x in self.m["cases"] if x["category"]=="cross-repository"]
        receipts=[self.evidence(ids[i:i+10],bad,name=f"imbalanced-{i}") for i in range(0,len(ids),10)]
        d=c.aggregate(self.m,self.suite,self.binary,receipts)
        self.assertEqual(d["cleanPassAt1"],.95);self.assertFalse(d["performanceGatePassed"])
    def test_tampered_case_binary_and_duplicate_shard(self):
        self.add("x","feature")
        p=self.evidence(["x"])
        with self.assertRaises(ValueError):c.aggregate(self.m,self.suite,self.binary,[p,p])
        self.binary.write_bytes(b"changed")
        with self.assertRaises(ValueError):c.aggregate(self.m,self.suite,self.binary,[p])
        self.binary.write_bytes(b"fixture binary")
        (self.suite/"x"/"hidden"/"app.py").write_text("changed")
        with self.assertRaises(ValueError):c.aggregate(self.m,self.suite,self.binary,[p])
    def test_hidden_failure_and_wrong_meta(self):
        self.add("x","feature")
        p=self.evidence(["x"],["x"])
        self.assertEqual(c.aggregate(self.m,self.suite,self.binary,[p])["solved"],0)
        for k,v in (("repeat",2),("sandbox","off"),("model","other"),("maxSteps",99)):
            p=self.evidence(["x"],modify=lambda r:r["meta"].update({k:v}))
            with self.assertRaises(ValueError):c.aggregate(self.m,self.suite,self.binary,[p])
    def test_symlink_and_duplicate_origin(self):
        self.add("x","feature");self.add("y","feature")
        self.m["cases"][1]["originId"]=self.m["cases"][0]["originId"]
        with self.assertRaises(ValueError):c.manifest_check(self.m,self.suite)
        self.m["cases"][1]["originId"]="different"
        (self.suite/"x"/"repo"/"link").symlink_to(self.binary)
        with self.assertRaises(ValueError):c.manifest_check(self.m,self.suite)
    def test_authentication_contract_without_live_key(self):
        with patch.object(c.http.client,"HTTPSConnection") as conn:
            with self.assertRaises(ValueError):c.authenticate(None)
            conn.assert_not_called()
            client=conn.return_value
            response=client.getresponse.return_value
            response.status=200;response.read.return_value=json.dumps({"data":[{"id":c.MODEL}]}).encode()
            self.assertTrue(c.authenticate("synthetic-test-key")["authenticated"])
            self.assertEqual(conn.call_args.args[:2],("api.deepseek.com",443))
            self.assertEqual(client.request.call_args.args,("GET","/models"))
            response.status=401
            with self.assertRaises(ValueError):c.authenticate("synthetic-test-key")
            response.status=200;response.read.return_value=b'{"data":[]}'
            with self.assertRaises(ValueError):c.authenticate("synthetic-test-key")
    def test_shard_requires_operator_key_and_fresh_output(self):
        self.add("x","feature")
        out=self.root/"output"
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(ValueError):c.run_shard(self.m,self.suite,self.binary,["x"],out)
        self.assertFalse(out.exists())
        with patch.dict(os.environ,{"JANI_DEEPSEEK_API_KEY":"synthetic-test-key"},clear=True),patch.object(c,"authenticate") as auth,patch.object(c.subprocess,"run") as run:
            def execute(argv,**kwargs):
                if argv[2]=="validate":
                    self.assertNotIn("JANI_API_KEY",kwargs["env"])
                else:
                    self.assertEqual(kwargs["env"]["JANI_API_KEY"],"synthetic-test-key")
                    self.assertNotIn("synthetic-test-key",str(argv))
                    dest=Path(argv[argv.index("--out")+1]);dest.mkdir()
                    (dest/"results.json").write_text(json.dumps(result(["x"])))
                return MagicMock(returncode=0)
            run.side_effect=execute
            d=c.run_shard(self.m,self.suite,self.binary,["x"],out)
            self.assertEqual(d["solved"],1);auth.assert_called_once()
            self.assertEqual(c.aggregate(self.m,self.suite,self.binary,[out/"envelope.json"])["observed"],1)
            with self.assertRaises(ValueError):c.run_shard(self.m,self.suite,self.binary,["x"],out)

if __name__=="__main__":unittest.main()
