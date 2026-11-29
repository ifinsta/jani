"""Real subprocess trials and Ed25519 signing on a trusted data-only fixture."""
import json
from pathlib import Path
from contextlib import closing
import tempfile
import unittest
from unittest.mock import Mock
import subprocess
import os

import lab_execution as lab
import lab_protocol_v2 as protocol
import lab_registry as registry

ADAPTER = '''import json,sys
from pathlib import Path
actual=json.loads((Path(sys.argv[1])/"data.json").read_text())
expected=json.loads((Path(sys.argv[2])/"data.json").read_text())
print(json.dumps({k: "pass" if actual[k]==v else "fail" for k,v in expected.items()}))
'''


@unittest.skipUnless(os.name == "posix", "POSIX trusted adapter")
class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = lab.connect(self.root/"execution.db", True)
        self.addCleanup(self.db.close)
        self.discovery = registry.connect(self.root/"discovery.db", True)
        self.addCleanup(self.discovery.close)
        self.key = self.root/"private.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)], check=True, capture_output=True)
        self.pub = subprocess.check_output(["openssl", "pkey", "-in", str(self.key), "-pubout", "-outform", "DER"])
        self.ids = [f"test{i:02}" for i in range(10)]
        expected = dict.fromkeys(self.ids, 1)
        values = {"baseline": json.dumps(dict(expected, test00=0)), "candidate": json.dumps(expected), "suite": json.dumps(expected), "adapter": ADAPTER, "environment": "trusted local fixture; no isolation attestation"}
        self.inputs = {}
        for name, value in values.items():
            self.inputs[name] = self.root/name
            if name in ("baseline", "candidate", "suite"):
                self.inputs[name].mkdir()
                (self.inputs[name]/"data.json").write_text(value)
            else:
                self.inputs[name].write_text(value)
        self.plan = dict(version=protocol.VERSION, experimentId="1"*64, discoveryEvidenceSha256="2"*64, discoverySuiteSha256="3"*64, verifierKeySha256=protocol.sha(self.pub), seed="9"*64, pairs=6, timeoutMs=2000, budgetMs=24000, familySize=1, objective="regression", thresholdBps=0, targetTest="test00", testIds=self.ids)
        for name, field in (("baseline", "baselineSha256"), ("candidate", "candidateSha256"), ("suite", "suiteSha256"), ("adapter", "evaluatorSha256"), ("environment", "environmentSha256")):
            self.plan[field] = lab.runner.copy_and_digest(self.inputs[name], self.root/(name+"-pin")) if self.inputs[name].is_dir() else protocol.sha(self.inputs[name].read_bytes())
        p = self.plan
        original = dict(version="jani-lab/plan/v1", tenantId="local", scenarioLabel="discovery", hypothesis="fix test00", objective="stable_regression_fixed", sourceRunId="run-1", findingId="mir-"+"a"*24, keyId="verifier", image="rust@sha256:"+"e"*64, expectedTests=10, timeoutSeconds=60, baselineSha256=p["baselineSha256"], candidateSha256=p["candidateSha256"], suiteSha256=p["discoverySuiteSha256"], runnerSha256="d"*64)
        raw = registry.encode(original)
        pin = registry.sha(raw)
        registry.register(self.discovery, raw, pin)
        receipt = registry.encode({kind: [{"signature": ch*128} for ch in chars] for kind, chars in (("baseline", "abc"), ("candidate", "def"))})
        self.discovery_result = dict(version="jani-lab/v1", tenantId="local", sourceRunId="run-1", findingId=original["findingId"], scenarioId=pin, baselineRevision=p["baselineSha256"], candidateRevision=p["candidateSha256"], suiteSha256=p["discoverySuiteSha256"], evaluatorSha256="d"*64, environmentSha256=registry.sha((original["image"]+"|network=none|readonly|no-new-privileges|pids=256|mem=2g|cpus=2").encode()), verifierKeyId="verifier", expectedTestsPerTrial=10, repetitions=3, signatureVerified=True, requiresHumanApproval=True, autoApplied=False, decision="review_candidate", reason="stable_regression_fixed", evidenceDigest=p["discoveryEvidenceSha256"])
        registry.record(self.discovery, pin, receipt, "f"*64, Mock(return_value=self.discovery_result))

    def check(self, plan):
        lab.discovery_check(self.discovery, plan, Mock(return_value=self.discovery_result))

    def launch(self, execute=lab.child, check=None):
        raw = registry.encode(self.plan)
        return lab.run(self.db, raw, protocol.sha(raw), self.inputs, self.key, self.pub, check or self.check, execute)

    def test_real_trials_sign_persist_reopen_and_generate(self):
        result = self.launch()
        self.assertEqual(result["wins"], 6)
        self.assertTrue(result["conditionalThresholdEvidence"])
        self.assertFalse(result["statisticalConfirmation"])
        self.assertEqual(self.db.execute("SELECT count(*) FROM trials").fetchone()[0], 12)
        with closing(lab.connect(self.root/"execution.db")) as reopened:
            rows = lab.history(reopened)
            self.assertEqual(rows[0]["result"], result)
            proposals = lab.hypotheses(rows)
            self.assertEqual(proposals, lab.hypotheses(rows))
            self.assertEqual(proposals[0]["code"], "independent_replication")
            self.assertFalse(proposals[0]["autoApplied"])
        with self.assertRaisesRegex(lab.ExecutionError, "already claimed"):
            self.launch()

    def test_changed_input_refused_before_claim(self):
        (self.inputs["candidate"]/"data.json").write_text("changed")
        with self.assertRaisesRegex(lab.ExecutionError, "pinned"):
            self.launch()
        self.assertEqual(lab.history(self.db), [])

    def test_discovery_mismatch_refused_before_claim(self):
        self.plan["discoverySuiteSha256"] = "8"*64
        with self.assertRaisesRegex(lab.ExecutionError, "does not match"):
            self.launch()
        self.assertEqual(lab.history(self.db), [])

    def test_abort_is_retained_and_no_automatic_retry(self):
        execute = Mock(side_effect=lab.ExecutionError("trial failure"))
        with self.assertRaises(lab.ExecutionError):
            self.launch(execute)
        self.assertEqual(lab.history(self.db)[0]["status"], "aborted")
        self.assertEqual(lab.hypotheses(lab.history(self.db))[0]["code"], "investigate_interruption")
        with self.assertRaisesRegex(lab.ExecutionError, "already claimed"):
            self.launch(execute)
        execute.assert_called_once()

    def test_actual_subprocess_timeout(self):
        adapter = self.root/"slow.py"
        adapter.write_text("import time; time.sleep(10)")
        with self.assertRaisesRegex(lab.ExecutionError, "timeout"):
            lab.child(adapter, self.inputs["baseline"], self.inputs["suite"], .05)

    def test_cumulative_budget_refused(self):
        self.plan["budgetMs"] = 12
        with self.assertRaises(lab.ExecutionError):
            self.launch()
        self.assertEqual(lab.history(self.db)[0]["status"], "aborted")

    def test_corrupted_bundle_refused_on_history(self):
        self.launch()
        self.db.execute("UPDATE experiments SET signature=?", (bytes(64),))
        with self.assertRaises(protocol.ProtocolError):
            lab.history(self.db)

    def test_hypothesis_rules_distinguish_inconclusive_and_regressions(self):
        row = dict(id="a"*64, planSha256="b"*64, objective="performance", status="completed", result={"bundleSha256":"c"*64,"conditionalThresholdEvidence":False,"comparisons":[{"comparable":True}]})
        self.assertEqual(lab.hypotheses([row])[0]["code"], "investigate_variation")
        row["result"]["comparisons"][0]["comparable"] = False
        self.assertEqual(lab.hypotheses([row])[0]["code"], "restore_comparability")


if __name__ == "__main__":
    unittest.main()
