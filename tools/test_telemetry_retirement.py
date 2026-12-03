"""Fail closed if a retired telemetry service re-enters Jani main."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
RETIRED = {"jani-jsmt", "jani-probe", "jani-gateway", "jani-monitoring"}
class Retirement(unittest.TestCase):
    def test_no_legacy_runtime(self):
        for path in ("backend/jsmt","backend/probe","backend/monitoring",
                     "protocol/jsmt/v1/reference","deployment/systemd/jani-probe.service",
                     "deployment/systemd/jani-gateway.service","tools/sentinel_registry.py"):
            self.assertFalse((ROOT/path).exists(),path)
        data=json.loads(subprocess.run(["cargo","metadata","--locked","--no-deps","--format-version","1"],cwd=ROOT,check=True,capture_output=True).stdout)
        self.assertTrue(RETIRED.isdisjoint({p["name"] for p in data["packages"]}))
        self.assertTrue(RETIRED.isdisjoint({t["name"] for p in data["packages"] for t in p["targets"]}))
        self.assertTrue((ROOT/"protocol/jsmt/v1/SPEC.md").is_file())

    def test_release_surface(self):
        contract=json.loads((ROOT/"contract/releases.json").read_text())
        self.assertEqual(contract["types"],{"agent":"jani"})
        self.assertTrue((ROOT/"tools/edge_telemetry_summary.py").is_file())

if __name__=="__main__":unittest.main()
