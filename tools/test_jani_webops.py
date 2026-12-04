#!/usr/bin/env python3
"""Policy and recovery tests; no external network or billable resources."""
import copy
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from jani_webops import Bridge, WebOps
from jani_model_route import select

MODEL="HuggingFaceTB/SmolLM2-135M-Instruct"

class Provider:
    def __init__(self):self.rows=[];self.calls=[];self.lose=False
    def invoke(self,n,a):
        self.calls.append((n,a))
        if n=="get_capabilities":return {"cpu_model_catalog":[MODEL],"runtime_ready":True}
        if n=="check_model":return {"success":True}
        if n=="deploy_model":
            d={"id":1,"name":a["name"],"type":"llm","model":a["model"],"status":"running","runtime":{"active":True}}
            self.rows.append(d)
            if self.lose:raise ValueError("lost reply")
            return {"deployment":d}
        if n=="list_deployments":return {"deployments":self.rows,"next_before_id":None}
        if n=="get_deployment":return copy.deepcopy(self.rows[0])
        if n=="control_deployment":
            d=self.rows[0];d["status"]="stopped" if a["action"]=="stop" else "running";d["runtime"]["active"]=d["status"]=="running"
            return {"deployment":d}
        if n=="generate_text":return {"model":MODEL,"text":"hello"}
        if n=="get_deployment_logs":return {"deployment":self.rows[0],"logs":[{"level":"info","message":"password=synthetic\nready"}]}
        raise AssertionError(n)

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.outer=Path(self.tmp.name);self.root=self.outer/"work";self.root.mkdir()
        self.state=self.outer/"state";self.state.mkdir(mode=0o700)
        self.cfg={"version":1,"workspace":str(self.root),"endpoint":"http://127.0.0.1:1234/api/mcp/","state":str(self.state),
                  "budgetMilliUsd":10,"leaseSeconds":60,"models":{"small":{"model":MODEL,"capabilities":["text"],"milliUsdPerHour":300},
                  "expensive":{"model":MODEL,"capabilities":["text"],"milliUsdPerHour":1200}},"applications":{}}
        self.provider=Provider();self.bridge=self.open()
    def open(self):
        b=Bridge(self.cfg,self.root,"wops_mcp_"+"x"*32);b.client=self.provider;return b
    def tearDown(self):
        self.bridge.close();self.tmp.cleanup()
    def test_budget_refused_before_provider_call(self):
        with self.assertRaises(ValueError):self.bridge.call("provision",{"alias":"expensive"})
        self.assertEqual(self.provider.calls,[])
        self.assertEqual(self.bridge.budget()["reservedMilliUsd"],0)
    def test_lost_reply_reconciles_without_duplicate_and_persists(self):
        self.provider.lose=True
        with self.assertRaises(ValueError):self.bridge.call("provision",{"alias":"small"})
        self.assertEqual(self.bridge.budget()["reservedMilliUsd"],5)
        self.bridge.close();self.bridge=self.open()
        with self.assertRaises(ValueError):self.bridge.call("provision",{"alias":"small"})
        with self.assertRaises(ValueError):self.bridge.call("probe",{"alias":"small"})
        self.assertFalse(self.bridge.call("reconcile",{"alias":"small"})["resubmitted"])
        self.assertEqual(sum(n=="deploy_model" for n,_ in self.provider.calls),1)
        self.assertTrue(self.bridge.call("probe",{"alias":"small"})["inferenceObserved"])
        self.assertEqual(self.bridge.call("control",{"alias":"small","action":"stop"})["deployment"]["status"],"stopped")
        self.assertEqual(self.bridge.budget()["reservedMilliUsd"],5)
    def test_wrong_remote_identity_and_unknown_fields(self):
        self.bridge.call("provision",{"alias":"small"})
        self.provider.rows[0]["name"]="foreign"
        with self.assertRaises(ValueError):self.bridge.call("control",{"alias":"small","action":"stop"})
        with self.assertRaises(ValueError):self.bridge.call("status",{"alias":"small","deployment_id":2})
    def test_expired_lease_stop_allowed_start_denied(self):
        self.bridge.call("provision",{"alias":"small"})
        self.bridge.entries()["small"]["expires"]=int(time.time())-1
        with self.assertRaises(ValueError):self.bridge.call("probe",{"alias":"small"})
        self.bridge.call("control",{"alias":"small","action":"stop"})
        with self.assertRaises(ValueError):self.bridge.call("control",{"alias":"small","action":"start"})
    def test_logs_and_unsupported_vision(self):
        self.bridge.call("provision",{"alias":"small"})
        self.assertNotIn("synthetic",str(self.bridge.call("logs",{"alias":"small"})))
        self.assertEqual(self.bridge.call("recommend",{"capability":"vision"})["models"],[])
    def test_no_remote_plain_http_or_embedded_credentials(self):
        for url in ("http://example.com/api/mcp/","https://user:pass@example.com/api/mcp/","https://example.com/redirect"):
            with self.assertRaises(ValueError):WebOps(url,"wops_mcp_"+"x"*32)
    def test_router_refuses_unapproved_caps_budget_and_secretless(self):
        cfg={"version":1,"profiles":{"one":{"base":"http://127.0.0.1:9/v1","model":"x","keyEnv":"MODEL_KEY","capabilities":["chat_tools"],"milliUsdPerHour":10}}}
        for cap,rate in [("vision",10),("chat_tools",1),("chat_tools",10)]:
            r,v=select(cfg,cap,rate,{})
            self.assertIsNone(v);self.assertIsNone(r["selected"])
        cfg["profiles"]["one"]["base"]="http://example.com/v1"
        with self.assertRaises(ValueError):select(cfg,"chat_tools",10,{})

if __name__=="__main__":unittest.main()
