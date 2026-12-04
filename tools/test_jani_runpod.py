"""Phase 4 remote policy and recovery tests (no billable resources)."""
import copy,json,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from jani_engineering_common import digest
from jani_runpod import Cloud,Missing,RunPod
from jani_remote_targets import SSH,Docker

class Provider:
    def __init__(self):self.rows={};self.calls=[];self.lost=False;self.cost=.12
    def create(self,b):
        self.calls.append(("create",b))
        d={**b,"id":"pod-fixture","status":"RUNNING","cost":self.cost}
        self.rows[d["id"]]=d
        if self.lost:raise ValueError("response lost")
        return copy.deepcopy(d)
    def get(self,id):
        self.calls.append(("get",id))
        if id not in self.rows:raise Missing("not found")
        return copy.deepcopy(self.rows[id])
    def list(self,cursor=None):return {"pods":list(self.rows.values()),"pagination":{"nextCursor":None}}
    def delete(self,id):self.calls.append(("delete",id));self.rows.pop(id,None)
    def exec(self,id,cmd):self.calls.append(("exec",id));raise ValueError("uncertain job")

class CloudTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)/"work";self.root.mkdir()
        self.state=Path(self.tmp.name)/"state";self.state.mkdir(mode=0o700)
        self.input=Path(self.tmp.name)/"approved";self.input.write_text("fixture")
        p={"image":"rust:1.95-bookworm","cloud":"SECURE","disk":20,"cpu":{"id":"cpu3c","vcpuCount":2},
           "maxMilliUsdPerHour":150,"leaseSeconds":60,"inputs":{"input":{"path":str(self.input),"sha256":digest(self.input.read_bytes())}},
           "jobs":{"job":{"argv":["/usr/bin/true"],"seconds":2}},"outputs":{}}
        self.cfg={"version":1,"workspace":str(self.root),"state":str(self.state),"budgetMilliUsd":10,"profiles":{"one":p,"expensive":{**p,"maxMilliUsdPerHour":10000}}}
        self.provider=Provider();self.cloud=Cloud(self.cfg,self.root,self.provider)
    def tearDown(self):self.tmp.cleanup()
    def test_budget_before_create(self):
        with self.assertRaises(ValueError):self.cloud.call("provision",{"alias":"expensive"})
        self.assertEqual(self.provider.calls,[])
    def test_lost_create_reconcile_no_retry(self):
        self.provider.lost=True
        with self.assertRaises(ValueError):self.cloud.call("provision",{"alias":"one"})
        cloud=Cloud(self.cfg,self.root,self.provider)
        with self.assertRaises(ValueError):cloud.call("provision",{"alias":"one"})
        self.assertTrue(cloud.call("reconcile",{"alias":"one"})["resolved"])
        self.assertTrue(cloud.call("release",{"alias":"one"})["absenceObserved"])
        self.assertEqual(sum(n=="create" for n,_ in self.provider.calls),1)
    def test_expired_reaper_and_retained_reservation(self):
        self.cloud.call("provision",{"alias":"one"})
        with patch("jani_runpod.time.time",return_value=time.time()+61):
            with self.assertRaises(ValueError):self.cloud.call("run_job",{"alias":"one","label":"job"})
            self.assertTrue(self.cloud.reap()["results"][0]["released"])
        self.assertEqual(self.cloud.call("budget",{})["reservedMilliUsd"],3)
    def test_overprice_terminates(self):
        self.provider.cost=.50
        with self.assertRaises(ValueError):self.cloud.call("provision",{"alias":"one"})
        self.assertFalse(self.provider.rows)
        self.assertTrue(self.cloud.call("status",{"alias":"one"})["released"])
    def test_wrong_identity_refuses_delete(self):
        self.cloud.call("provision",{"alias":"one"});self.provider.rows["pod-fixture"]["name"]="other"
        with self.assertRaises(ValueError):self.cloud.call("release",{"alias":"one"})
        self.assertFalse(any(n=="delete" for n,_ in self.provider.calls))
    def test_pinned_input_and_job_replay(self):
        self.cloud.call("provision",{"alias":"one"})
        self.input.write_text("changed")
        with self.assertRaises(ValueError):self.cloud.call("upload",{"alias":"one","label":"input"})
        self.assertFalse(any(n=="exec" for n,_ in self.provider.calls))
        with self.assertRaises(ValueError):self.cloud.call("run_job",{"alias":"one","label":"job"})
        with self.assertRaises(ValueError):self.cloud.call("run_job",{"alias":"one","label":"job"})
        self.assertEqual(sum(n=="exec" for n,_ in self.provider.calls),1)
    def test_credential_scope_changes_fail_closed(self):
        self.provider.scope_identity="first"
        c=Cloud(self.cfg,self.root,self.provider);c.call("provision",{"alias":"one"})
        self.provider.scope_identity="second"
        with self.assertRaises(ValueError):Cloud(self.cfg,self.root,self.provider).call("budget",{})
    def test_provider_api_paths_and_no_arbitrary_id(self):
        r=RunPod("fixture-"+"x"*24)
        with patch.object(r,"request",return_value={}) as req:
            r.exec("abc",["/bin/true"]);req.assert_called_once_with("POST","/pods/abc/exec",{"command":["/bin/true"],"timeoutSeconds":25})
            with self.assertRaises(ValueError):r.get("../foreign")

if __name__=="__main__":unittest.main()
