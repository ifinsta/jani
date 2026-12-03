import json
import subprocess
import sys
import unittest
import tempfile
from pathlib import Path

from edge_telemetry_summary import decode

ROOT = Path(__file__).resolve().parent
GOOD = {"schema": "edge.telemetry.summary/1", "scope": {"tenant": "tenant", "device": "device", "stream": "metrics", "epoch": 1}, "accepted": 2, "last_sequence": 2}

def read(obj):
    return decode(json.dumps(obj).encode(), "tenant", "device", "metrics", 1)

class SummaryTests(unittest.TestCase):
    def test_exact_scope(self):
        self.assertEqual(read(GOOD), GOOD)
        for field, value in [("tenant", "other"), ("device", "other"), ("stream", "other"), ("epoch", 2), ("epoch", True)]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                read({**GOOD, "scope": {**GOOD["scope"], field: value}})
    def test_no_authority_or_commands(self):
        for field in ["execute", "permission", "authorized", "receipt"]:
            with self.assertRaises(ValueError):
                read({**GOOD, field: True})
    def test_counts_and_types(self):
        for a, b in [(1, 2), (-1, -1), (True, True), (2.0, 2), (2**63, 2**63)]:
            with self.assertRaises(ValueError):
                read({**GOOD, "accepted": a, "last_sequence": b})
    def test_duplicate_fields_and_bounds(self):
        raw = json.dumps(GOOD).replace('"tenant": "tenant"', '"tenant":"other","tenant":"tenant"')
        for payload in [raw.encode(), b" " * 8193, b"{}"]:
            with self.assertRaises(ValueError):
                decode(payload, "tenant", "device", "metrics", 1)
    def test_inspector_rejects_unpaired_and_relative_path(self):
        cmd=[sys.executable,str(ROOT/"edge_telemetry_summary.py"),"tenant","device","metrics","1"]
        for args in [["--inspect","relative"],["--db","relative"],["--inspect","relative","--db","relative"]]:
            r=subprocess.run(cmd+args,capture_output=True,timeout=5)
            self.assertNotEqual(r.returncode,0)
            self.assertFalse(r.stdout)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            db=root/"db";db.write_bytes(b"not a database")
            bad=root/"absent"
            r=subprocess.run(cmd+["--inspect",str(bad),"--db",str(db)],capture_output=True,timeout=5)
            self.assertNotEqual(r.returncode,0)
            self.assertFalse(r.stdout)

    def test_cli(self):
        cmd = [sys.executable, str(ROOT / "edge_telemetry_summary.py"), "tenant", "device", "metrics", "1"]
        good = subprocess.run(cmd, input=json.dumps(GOOD).encode(), capture_output=True)
        self.assertEqual(good.returncode, 0)
        self.assertEqual(json.loads(good.stdout), GOOD)
        bad = subprocess.run(cmd, input=b"{}", capture_output=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertEqual(bad.stdout, b"")

if __name__ == "__main__":
    unittest.main()
