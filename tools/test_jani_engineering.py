#!/usr/bin/env python3
"""Negative and lifecycle coverage for the opt-in engineering adapters."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from jani_engineering_common import artifact, load_config, strict_json
from jani_runtime import Runtime, Service, loopback_url
from jani_browser import Browser


class EngineeringTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="jani-engineering-unit-")
        self.outer=Path(self.temp.name)
        self.root=self.outer/"work"
        self.root.mkdir()
        self.proof=self.outer/"proof"
        self.proof.mkdir()
    def tearDown(self):
        self.temp.cleanup()
    def test_config_and_artifact_refusals(self):
        config=self.outer/"config.json"
        config.write_text(json.dumps({"version":1,"workspace":str(self.root),"artifacts":str(self.proof)}))
        # The caller's worktree is authoritative; another scope fails closed.
        with self.assertRaises(ValueError):
            load_config(str(config))
        with self.assertRaises(ValueError):
            strict_json(b'{"x":1,"x":2}')
        with self.assertRaises(ValueError):
            artifact(self.proof,"../escape","png",b"x")
        first=artifact(self.proof,"first","png",b"x")
        self.assertEqual(first["bytes"],1)
        with self.assertRaises(FileExistsError):
            artifact(self.proof,"first","png",b"y")
    def test_runtime_restricts_target_and_arguments(self):
        runtime=Runtime(self.root,self.proof,{"services":{}})
        try:
            for op,args in [("runtime_start",{"service":"unknown"}),
                            ("runtime_stop",{"service":"unknown","pid":1}),
                            ("runtime_edge",{"tenant":"different"})]:
                with self.assertRaises(ValueError):
                    runtime.call(op,args)
            for url in ("http://localhost:80/","http://192.168.0.1:80/","file:///etc/passwd",
                        "http://127.0.0.1:80@other.invalid/","http://127.0.0.1:80/#x"):
                with self.assertRaises(ValueError):
                    loopback_url(url)
        finally:runtime.close()
    def test_runtime_logs_and_natural_exit(self):
        svc=Service([sys.executable,"-c","print('password=example',flush=True);raise SystemExit(7)"],self.root,10)
        try:
            svc.proc.wait(timeout=5)
            svc.close()
            result=svc.tail(0)
            self.assertEqual(svc.status()["exitCode"],7)
            self.assertIn("[redacted]",str(result))
            self.assertNotIn("example",str(result))
        finally:svc.close()
    def test_runtime_watchdog_cleans_after_parent_dies(self):
        # The lease writer disappears on SIGKILL; only our spawned process
        # and its own process-group members are observed.
        guard=Path(__file__).with_name("jani_process_guard.py")
        script=("import subprocess,sys,time; "
                "p=subprocess.Popen([sys.executable,sys.argv[1],'10',sys.executable,'-c',"
                "'import os,time; print(os.getpid(),flush=True);time.sleep(30)'],"
                "stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,start_new_session=True);"
                "print(p.pid,p.stdout.readline().strip(),flush=True);time.sleep(30)")
        parent=subprocess.Popen([sys.executable,"-c",script,str(guard)],stdout=subprocess.PIPE,text=True)
        try:
            raw=parent.stdout.readline().strip()
            guard_pid,target_pid=map(int,raw.split())
            self.assertTrue(Path(f"/proc/{target_pid}").exists())
            parent.kill();parent.wait(timeout=5)
            for _ in range(100):
                if not Path(f"/proc/{target_pid}").exists():break
                time.sleep(.05)
            self.assertFalse(Path(f"/proc/{target_pid}").exists(),"owned target survived lost lease")
        finally:
            if parent.poll() is None:parent.kill();parent.wait()
            parent.stdout.close()
    def test_runtime_deadline(self):
        svc=Service([sys.executable,"-c","import time;time.sleep(30)"],self.root,1)
        try:
            svc.proc.wait(timeout=5)
            self.assertEqual(svc.status()["exitCode"],124)
        finally:svc.close()
    def test_edge_wrong_scope_refused(self):
        path=self.outer/"summary.json"
        path.write_text(json.dumps({"schema":"edge.telemetry.summary/1","scope":{"tenant":"different","device":"d","stream":"s","epoch":1},"accepted":2,"last_sequence":2}))
        runtime=Runtime(self.root,self.proof,{"edge":{"summary":str(path),"tenant":"expected","device":"d","stream":"s","epoch":1}})
        try:
            with self.assertRaises(ValueError):runtime.call("runtime_edge",{})
        finally:runtime.close()
    def test_browser_closed_and_unknown_capture_refused(self):
        browser=Browser(self.root,self.proof,{})
        try:
            with self.assertRaises(ValueError):browser.call("browser_navigate",{"path":"/"})
            with self.assertRaises(ValueError):browser.call("browser_compare",{"capture":"x","baseline":"y","label":"z"})
        finally:browser.close()

if __name__=="__main__":
    unittest.main()
